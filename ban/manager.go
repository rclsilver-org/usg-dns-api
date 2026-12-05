// Package ban manages temporary bans of IP addresses at the gateway: who is
// banned, why, until when, and keeping the gateway set in step with it.
package ban

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/rclsilver-org/usg-dns-api/db"
)

var (
	// ErrNotBannable is an address that must never be banned: private,
	// loopback, link-local, carrier-grade NAT, multicast, documentation...
	// Banning one of those could cut the LAN off, never an attacker.
	ErrNotBannable = errors.New("address cannot be banned")
	// ErrAllowlisted is an address covered by the allowlist.
	ErrAllowlisted = errors.New("address is allowlisted")
	// ErrTooMany is the cap on simultaneous bans being reached.
	ErrTooMany = errors.New("too many active bans")
	// ErrNotBanned is an unban or extension of an address that is not banned.
	ErrNotBanned = errors.New("address is not banned")
	// ErrInvalidDuration is a duration that is not positive.
	ErrInvalidDuration = errors.New("the duration must be positive")
)

// Store is what the manager needs from the database.
type Store interface {
	Bans() []db.Ban
	AddBan(db.Ban) (db.Ban, error)
	UpdateBans(func(*db.Ban) bool) ([]db.Ban, error)
	PruneBans(before time.Time) (int, error)
	Allowlist() []db.AllowEntry
}

// Config tunes the manager.
type Config struct {
	// Durations by offence: the first ban lasts Durations[0], a repeat within
	// Lookback lasts Durations[1], and so on; the last one applies beyond.
	Durations []time.Duration
	// Lookback is how far back previous bans count as repeats.
	Lookback time.Duration
	// MaxActive caps simultaneous bans, a fuse against a detection gone wrong.
	MaxActive int
	// Retention is how long lifted bans are kept in the history.
	Retention time.Duration
}

// DefaultConfig is one hour, then a day, then a week.
func DefaultConfig() Config {
	return Config{
		Durations: []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour},
		Lookback:  30 * 24 * time.Hour,
		MaxActive: 1000,
		Retention: 90 * 24 * time.Hour,
	}
}

// Manager applies bans to the database and to the gateway set.
type Manager struct {
	store Store
	set   IPSet
	cfg   Config
	now   func() time.Time

	// mu serialises the read-decide-write sequences, so two alerts for the
	// same address cannot both create a ban.
	mu sync.Mutex

	metrics *metrics
}

// NewManager builds a manager.
func NewManager(store Store, set IPSet, cfg Config) *Manager {
	m := &Manager{store: store, cfg: cfg, now: time.Now, metrics: newMetrics()}
	m.set = &countingSet{IPSet: set, errors: m.metrics.ipsetErrors}
	return m
}

// WithClock fixes the notion of time, for tests.
func (m *Manager) WithClock(now func() time.Time) *Manager {
	m.now = now
	return m
}

// Request describes a ban to apply.
type Request struct {
	IP     string
	Reason string
	Rule   string
	Source string
	// Duration overrides the escalation when positive.
	Duration time.Duration
}

var nonBannable = mustParseNetworks(
	"0.0.0.0/8",       // "this" network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // carrier-grade NAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation (TEST-NET-1): the set's placeholder lives here
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation (TEST-NET-2)
	"203.0.113.0/24",  // documentation (TEST-NET-3)
	"224.0.0.0/3",     // multicast and reserved
)

func mustParseNetworks(cidrs ...string) []*net.IPNet {
	networks := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(err)
		}
		networks = append(networks, network)
	}
	return networks
}

// ParseBannable returns the canonical form of a public IPv4 address, or an
// error for anything that must not be banned.
func ParseBannable(value string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("%q is not an IPv4 address: %w", value, ErrNotBannable)
	}
	ip = ip.To4()
	for _, network := range nonBannable {
		if network.Contains(ip) {
			return "", fmt.Errorf("%s is in %s: %w", ip, network, ErrNotBannable)
		}
	}
	return ip.String(), nil
}

func (m *Manager) allowlisted(ip string) (db.AllowEntry, bool) {
	parsed := net.ParseIP(ip)
	for _, entry := range m.store.Allowlist() {
		if _, network, err := net.ParseCIDR(entry.CIDR); err == nil && network.Contains(parsed) {
			return entry, true
		}
	}
	return db.AllowEntry{}, false
}

func activeFor(bans []db.Ban, ip string) (db.Ban, bool) {
	for _, ban := range bans {
		if ban.IP == ip && !ban.IsLifted() {
			return ban, true
		}
	}
	return db.Ban{}, false
}

// doBan bans an address. An address already banned keeps its ban unchanged and
// created is false: an alert repeated while the attacker is already cut off
// must not escalate it.
func (m *Manager) doBan(ctx context.Context, req Request) (ban db.Ban, created bool, err error) {
	ip, err := ParseBannable(req.IP)
	if err != nil {
		return db.Ban{}, false, err
	}
	if entry, ok := m.allowlisted(ip); ok {
		return db.Ban{}, false, fmt.Errorf("%s is covered by %s: %w", ip, entry.CIDR, ErrAllowlisted)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	bans := m.store.Bans()
	if existing, ok := activeFor(bans, ip); ok {
		return existing, false, nil
	}

	active, previous := 0, 0
	for _, b := range bans {
		if !b.IsLifted() {
			active++
		}
		if b.IP == ip && now.Sub(b.CreatedAt) <= m.cfg.Lookback {
			previous++
		}
	}
	if m.cfg.MaxActive > 0 && active >= m.cfg.MaxActive {
		return db.Ban{}, false, fmt.Errorf("%d bans already active: %w", active, ErrTooMany)
	}

	offence := previous + 1
	duration := req.Duration
	if duration <= 0 {
		duration = m.durationFor(offence)
	}

	source := req.Source
	if source == "" {
		source = "manual"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = req.Rule
	}

	ban, err = m.store.AddBan(db.Ban{
		IP:        ip,
		Reason:    reason,
		Rule:      req.Rule,
		Source:    source,
		Offence:   offence,
		CreatedAt: now,
		ExpiresAt: now.Add(duration),
	})
	if err != nil {
		return db.Ban{}, false, fmt.Errorf("recording the ban: %w", err)
	}

	// Recorded first, applied second: if the gateway refuses now, the next
	// reconciliation applies it, whereas the reverse could block an address
	// nobody knows about.
	if err := m.set.Add(ctx, ip); err != nil {
		logrus.WithContext(ctx).WithError(err).WithField("ip", ip).
			Error("unable to add the address to the gateway set, the reconciliation will retry")
	}

	logrus.WithContext(ctx).WithFields(logrus.Fields{
		"ip": ip, "rule": req.Rule, "offence": offence, "until": ban.ExpiresAt,
	}).Info("address banned")
	return ban, true, nil
}

func (m *Manager) durationFor(offence int) time.Duration {
	if len(m.cfg.Durations) == 0 {
		return time.Hour
	}
	index := offence - 1
	if index >= len(m.cfg.Durations) {
		index = len(m.cfg.Durations) - 1
	}
	return m.cfg.Durations[index]
}

// doUnban lifts the active ban of an address.
func (m *Manager) doUnban(ctx context.Context, ip, by string) (db.Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	changed, err := m.store.UpdateBans(func(b *db.Ban) bool {
		if b.IP != ip || b.IsLifted() {
			return false
		}
		b.LiftedAt, b.LiftedBy = &now, by
		return true
	})
	if err != nil {
		return db.Ban{}, err
	}
	if len(changed) == 0 {
		return db.Ban{}, ErrNotBanned
	}

	if err := m.set.Del(ctx, ip); err != nil {
		logrus.WithContext(ctx).WithError(err).WithField("ip", ip).
			Error("unable to remove the address from the gateway set, the reconciliation will retry")
	}
	logrus.WithContext(ctx).WithFields(logrus.Fields{"ip": ip, "by": by}).Info("address unbanned")
	return changed[0], nil
}

// Extend moves the end of an active ban to duration from now.
func (m *Manager) Extend(ctx context.Context, ip string, duration time.Duration) (db.Ban, error) {
	if duration <= 0 {
		return db.Ban{}, ErrInvalidDuration
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	until := m.now().UTC().Add(duration)
	changed, err := m.store.UpdateBans(func(b *db.Ban) bool {
		if b.IP != ip || b.IsLifted() {
			return false
		}
		b.ExpiresAt = until
		return true
	})
	if err != nil {
		return db.Ban{}, err
	}
	if len(changed) == 0 {
		return db.Ban{}, ErrNotBanned
	}
	return changed[0], nil
}

// doLiftCovered lifts the active bans an allowlist entry now covers.
func (m *Manager) doLiftCovered(ctx context.Context, cidr string) ([]db.Ban, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	changed, err := m.store.UpdateBans(func(b *db.Ban) bool {
		if b.IsLifted() || !network.Contains(net.ParseIP(b.IP)) {
			return false
		}
		b.LiftedAt, b.LiftedBy = &now, "allowlist"
		return true
	})
	if err != nil {
		return nil, err
	}
	for _, b := range changed {
		if err := m.set.Del(ctx, b.IP); err != nil {
			logrus.WithContext(ctx).WithError(err).WithField("ip", b.IP).
				Error("unable to remove the address from the gateway set, the reconciliation will retry")
		}
	}
	return changed, nil
}

// doExpire lifts the bans whose time is up. It is the only expiry there is: the
// set the controller creates has no timeout of its own.
func (m *Manager) doExpire(ctx context.Context) ([]db.Ban, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	changed, err := m.store.UpdateBans(func(b *db.Ban) bool {
		if b.IsLifted() || now.Before(b.ExpiresAt) {
			return false
		}
		at := b.ExpiresAt
		b.LiftedAt, b.LiftedBy = &at, "expired"
		return true
	})
	if err != nil {
		return nil, err
	}
	for _, b := range changed {
		if err := m.set.Del(ctx, b.IP); err != nil {
			logrus.WithContext(ctx).WithError(err).WithField("ip", b.IP).
				Error("unable to remove the address from the gateway set, the reconciliation will retry")
		}
		logrus.WithContext(ctx).WithField("ip", b.IP).Info("ban expired")
	}

	if m.cfg.Retention > 0 {
		if _, err := m.store.PruneBans(now.Add(-m.cfg.Retention)); err != nil {
			logrus.WithContext(ctx).WithError(err).Warn("unable to prune the ban history")
		}
	}
	return changed, nil
}

// doReconcile brings the gateway set in line with the database: active bans
// missing from it are added (after a reboot of the gateway, a failed add, or
// a provisioning that rebuilt the group), addresses of lifted bans still in it
// are removed. Anything else in the set — the placeholder the controller
// requires, an address added by hand — is left alone.
func (m *Manager) doReconcile(ctx context.Context) (added, removed []string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	members, err := m.set.Members(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the gateway set: %w", err)
	}
	present := make(map[string]bool, len(members))
	for _, member := range members {
		present[strings.TrimSuffix(member, "/32")] = true
	}

	active := map[string]bool{}
	known := map[string]bool{}
	for _, b := range m.store.Bans() {
		known[b.IP] = true
		if !b.IsLifted() {
			active[b.IP] = true
		}
	}

	for ip := range active {
		if present[ip] {
			continue
		}
		if err := m.set.Add(ctx, ip); err != nil {
			return added, removed, fmt.Errorf("adding %s: %w", ip, err)
		}
		added = append(added, ip)
	}
	for ip := range present {
		if !known[ip] || active[ip] {
			continue
		}
		if err := m.set.Del(ctx, ip); err != nil {
			return added, removed, fmt.Errorf("removing %s: %w", ip, err)
		}
		removed = append(removed, ip)
	}

	sort.Strings(added)
	sort.Strings(removed)
	if len(added)+len(removed) > 0 {
		logrus.WithContext(ctx).WithFields(logrus.Fields{"added": added, "removed": removed}).
			Warn("gateway set was out of step, reconciled")
	}
	return added, removed, nil
}

// Run expires and reconciles on a ticker until the context ends.
func (m *Manager) Run(ctx context.Context, every time.Duration) {
	tick := func() {
		if _, err := m.Expire(ctx); err != nil {
			logrus.WithContext(ctx).WithError(err).Error("unable to expire the bans")
		}
		if _, _, err := m.Reconcile(ctx); err != nil {
			logrus.WithContext(ctx).WithError(err).Error("unable to reconcile the gateway set")
		}
	}

	tick()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}
