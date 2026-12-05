package ban

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/rclsilver-org/usg-dns-api/db"
)

// memStore is an in-memory Store.
type memStore struct {
	mu    sync.Mutex
	bans  []db.Ban
	allow []db.AllowEntry
	ids   int
}

func (s *memStore) Bans() []db.Ban {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]db.Ban(nil), s.bans...)
}

func (s *memStore) AddBan(b db.Ban) (db.Ban, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids++
	b.ID = string(rune('a' + s.ids))
	s.bans = append(s.bans, b)
	return b, nil
}

func (s *memStore) UpdateBans(change func(*db.Ban) bool) ([]db.Ban, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var changed []db.Ban
	for i := range s.bans {
		if change(&s.bans[i]) {
			changed = append(changed, s.bans[i])
		}
	}
	return changed, nil
}

func (s *memStore) PruneBans(before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.bans[:0:0]
	for _, b := range s.bans {
		if b.LiftedAt != nil && b.LiftedAt.Before(before) {
			continue
		}
		kept = append(kept, b)
	}
	removed := len(s.bans) - len(kept)
	s.bans = kept
	return removed, nil
}

func (s *memStore) Allowlist() []db.AllowEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]db.AllowEntry(nil), s.allow...)
}

// memSet is an in-memory IPSet, optionally failing.
type memSet struct {
	mu      sync.Mutex
	members map[string]bool
	fail    error
}

func newMemSet(members ...string) *memSet {
	s := &memSet{members: map[string]bool{}}
	for _, m := range members {
		s.members[m] = true
	}
	return s
}

func (s *memSet) Add(_ context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.members[ip] = true
	return nil
}

func (s *memSet) Del(_ context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	delete(s.members, ip)
	return nil
}

func (s *memSet) Members(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	var out []string
	for m := range s.members {
		out = append(out, m)
	}
	sort.Strings(out)
	return out, nil
}

func (s *memSet) has(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.members[ip]
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newManager(t *testing.T, set *memSet) (*Manager, *memStore, *clock) {
	t.Helper()
	store := &memStore{}
	c := &clock{t: time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)}
	return NewManager(store, set, DefaultConfig()).WithClock(c.now), store, c
}

const attacker = "185.177.72.41"

func TestBanAddsToTheSetAndRecordsTheReason(t *testing.T) {
	set := newMemSet("192.0.2.1")
	m, _, c := newManager(t, set)

	ban, created, err := m.Ban(context.Background(), Request{
		IP: attacker, Reason: "Scan de vulnérabilités", Rule: "TraefikScanVulnerabilites", Source: "alertmanager",
	})
	if err != nil || !created {
		t.Fatalf("ban: %v, created=%v", err, created)
	}
	if !set.has(attacker) {
		t.Fatal("address not in the gateway set")
	}
	if ban.Offence != 1 || !ban.ExpiresAt.Equal(c.t.Add(time.Hour)) || ban.Reason != "Scan de vulnérabilités" ||
		ban.Rule != "TraefikScanVulnerabilites" || ban.Source != "alertmanager" {
		t.Fatalf("ban = %+v", ban)
	}
}

func TestRepeatedAlertDoesNotEscalateAnActiveBan(t *testing.T) {
	m, store, _ := newManager(t, newMemSet())
	first, _, _ := m.Ban(context.Background(), Request{IP: attacker, Rule: "TraefikScanMassif"})

	again, created, err := m.Ban(context.Background(), Request{IP: attacker, Rule: "TraefikScanMassif"})
	if err != nil || created || again.ID != first.ID || !again.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("again = %+v, created=%v, err=%v", again, created, err)
	}
	if n := len(store.Bans()); n != 1 {
		t.Fatalf("%d bans recorded", n)
	}
}

func TestRepeatOffencesEscalate(t *testing.T) {
	set := newMemSet()
	m, _, c := newManager(t, set)
	want := []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 7 * 24 * time.Hour}

	for i, duration := range want {
		ban, created, err := m.Ban(context.Background(), Request{IP: attacker, Rule: "TraefikForceBrute"})
		if err != nil || !created {
			t.Fatalf("offence %d: %v", i+1, err)
		}
		if ban.Offence != i+1 || !ban.ExpiresAt.Equal(c.t.Add(duration)) {
			t.Fatalf("offence %d: %+v, want %v", i+1, ban, duration)
		}
		c.advance(duration + time.Minute)
		if _, err := m.Expire(context.Background()); err != nil {
			t.Fatal(err)
		}
		if set.has(attacker) {
			t.Fatalf("offence %d: still in the set after expiry", i+1)
		}
	}
}

func TestOffencesOutsideTheLookbackDoNotCount(t *testing.T) {
	m, _, c := newManager(t, newMemSet())
	m.Ban(context.Background(), Request{IP: attacker})
	c.advance(31 * 24 * time.Hour)
	m.Expire(context.Background())

	ban, _, err := m.Ban(context.Background(), Request{IP: attacker})
	if err != nil || ban.Offence != 1 || !ban.ExpiresAt.Equal(c.t.Add(time.Hour)) {
		t.Fatalf("ban after a month = %+v, %v", ban, err)
	}
}

func TestManualDurationOverridesEscalation(t *testing.T) {
	m, _, c := newManager(t, newMemSet())
	ban, _, err := m.Ban(context.Background(), Request{IP: attacker, Duration: 3 * time.Hour, Reason: "à la main"})
	if err != nil || !ban.ExpiresAt.Equal(c.t.Add(3*time.Hour)) || ban.Source != "manual" {
		t.Fatalf("ban = %+v, %v", ban, err)
	}
}

func TestNonPublicAddressesAreNeverBanned(t *testing.T) {
	set := newMemSet()
	m, store, _ := newManager(t, set)
	for _, ip := range []string{
		"192.168.0.10", "192.168.255.1", "10.244.1.2", "172.16.0.5", "127.0.0.1", "100.64.1.1",
		"169.254.1.1", "192.0.2.1", "198.51.100.7", "203.0.113.9", "224.0.0.1", "0.0.0.0",
		"2001:db8::1", "not-an-ip", "",
	} {
		if _, _, err := m.Ban(context.Background(), Request{IP: ip}); !errors.Is(err, ErrNotBannable) {
			t.Errorf("%q: err = %v", ip, err)
		}
	}
	if len(store.Bans()) != 0 || len(set.members) != 0 {
		t.Fatalf("something was banned: %+v", store.Bans())
	}
}

func TestAllowlistedAddressesAreNeverBanned(t *testing.T) {
	m, store, _ := newManager(t, newMemSet())
	store.allow = []db.AllowEntry{{CIDR: "185.177.72.0/24"}}

	if _, _, err := m.Ban(context.Background(), Request{IP: attacker}); !errors.Is(err, ErrAllowlisted) {
		t.Fatalf("err = %v", err)
	}
}

func TestLiftCoveredUnbansWhatAnAllowlistEntryNowCovers(t *testing.T) {
	set := newMemSet()
	m, store, _ := newManager(t, set)
	m.Ban(context.Background(), Request{IP: attacker})
	m.Ban(context.Background(), Request{IP: "179.237.102.116"})

	lifted, err := m.LiftCovered(context.Background(), "185.177.72.0/24")
	if err != nil || len(lifted) != 1 || lifted[0].IP != attacker || lifted[0].LiftedBy != "allowlist" {
		t.Fatalf("lifted = %+v, %v", lifted, err)
	}
	if set.has(attacker) || !set.has("179.237.102.116") {
		t.Fatalf("set = %v", set.members)
	}
	if _, ok := activeFor(store.Bans(), "179.237.102.116"); !ok {
		t.Fatal("unrelated ban lifted")
	}
}

func TestUnbanAndExtend(t *testing.T) {
	set := newMemSet()
	m, _, c := newManager(t, set)
	m.Ban(context.Background(), Request{IP: attacker})

	extended, err := m.Extend(context.Background(), attacker, 48*time.Hour)
	if err != nil || !extended.ExpiresAt.Equal(c.t.Add(48*time.Hour)) {
		t.Fatalf("extend = %+v, %v", extended, err)
	}
	if _, err := m.Extend(context.Background(), attacker, 0); !errors.Is(err, ErrInvalidDuration) {
		t.Fatalf("zero duration: %v", err)
	}

	lifted, err := m.Unban(context.Background(), attacker, "manual")
	if err != nil || lifted.LiftedBy != "manual" || lifted.LiftedAt == nil || set.has(attacker) {
		t.Fatalf("unban = %+v, %v", lifted, err)
	}
	if _, err := m.Unban(context.Background(), attacker, "manual"); !errors.Is(err, ErrNotBanned) {
		t.Fatalf("second unban: %v", err)
	}
	if _, err := m.Extend(context.Background(), attacker, time.Hour); !errors.Is(err, ErrNotBanned) {
		t.Fatalf("extend unbanned: %v", err)
	}
}

func TestMaxActiveIsAFuse(t *testing.T) {
	store := &memStore{}
	cfg := DefaultConfig()
	cfg.MaxActive = 2
	m := NewManager(store, newMemSet(), cfg)

	for i, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		if _, _, err := m.Ban(context.Background(), Request{IP: ip}); err != nil {
			t.Fatalf("ban %d: %v", i, err)
		}
	}
	if _, _, err := m.Ban(context.Background(), Request{IP: "9.9.9.9"}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("third ban: %v", err)
	}
}

func TestBanIsRecordedEvenWhenTheGatewayRefusesAndReconciliationAppliesIt(t *testing.T) {
	set := newMemSet("192.0.2.1")
	m, store, _ := newManager(t, set)
	set.fail = errors.New("gateway busy")

	if _, created, err := m.Ban(context.Background(), Request{IP: attacker}); err != nil || !created {
		t.Fatalf("ban: %v", err)
	}
	if len(store.Bans()) != 1 {
		t.Fatal("ban not recorded")
	}

	set.fail = nil
	added, removed, err := m.Reconcile(context.Background())
	if err != nil || len(added) != 1 || added[0] != attacker || len(removed) != 0 {
		t.Fatalf("reconcile: added=%v removed=%v err=%v", added, removed, err)
	}
	if !set.has(attacker) || !set.has("192.0.2.1") {
		t.Fatalf("set = %v", set.members)
	}
}

func TestReconcileRemovesLiftedBansButLeavesForeignMembers(t *testing.T) {
	set := newMemSet("192.0.2.1", "203.0.113.50")
	m, store, _ := newManager(t, set)
	m.Ban(context.Background(), Request{IP: attacker})
	now := time.Now()
	store.UpdateBans(func(b *db.Ban) bool { b.LiftedAt = &now; return true })
	// The lifted ban's address lingers in the set (a failed delete, say).

	_, removed, err := m.Reconcile(context.Background())
	if err != nil || len(removed) != 1 || removed[0] != attacker {
		t.Fatalf("removed = %v, %v", removed, err)
	}
	if !set.has("192.0.2.1") || !set.has("203.0.113.50") {
		t.Fatalf("foreign members touched: %v", set.members)
	}
}

func TestReconcileReadsHostRoutesWithoutTheirSlash32(t *testing.T) {
	set := newMemSet(attacker + "/32")
	m, _, _ := newManager(t, set)
	m.Ban(context.Background(), Request{IP: attacker})
	set.members = map[string]bool{attacker + "/32": true}

	added, _, err := m.Reconcile(context.Background())
	if err != nil || len(added) != 0 {
		t.Fatalf("added = %v, %v", added, err)
	}
}

func TestExpirePrunesOldHistory(t *testing.T) {
	m, store, c := newManager(t, newMemSet())
	m.Ban(context.Background(), Request{IP: attacker})
	c.advance(2 * time.Hour)
	m.Expire(context.Background())
	if len(store.Bans()) != 1 {
		t.Fatal("history lost too early")
	}
	c.advance(91 * 24 * time.Hour)
	m.Expire(context.Background())
	if len(store.Bans()) != 0 {
		t.Fatalf("history not pruned: %+v", store.Bans())
	}
}

func TestParseMembers(t *testing.T) {
	out := []byte(`Name: 6b13e2bab5581d38f4e11611
Type: hash:net
Revision: 3
Header: family inet hashsize 1024 maxelem 65536
Size in memory: 16792
References: 1
Members:
192.0.2.1
185.177.72.41
`)
	got := parseMembers(out)
	if len(got) != 2 || got[0] != "192.0.2.1" || got[1] != "185.177.72.41" {
		t.Fatalf("members = %v", got)
	}
}

func TestExecIPSetCommands(t *testing.T) {
	var calls [][]string
	s := NewExecIPSet("/sbin/ipset", "traefik-bans")
	s.run = func(_ context.Context, bin string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{bin}, args...))
		return []byte("Members:\n1.2.3.4\n"), nil
	}
	s.Add(context.Background(), "1.2.3.4")
	s.Del(context.Background(), "1.2.3.4")
	members, _ := s.Members(context.Background())

	want := [][]string{
		{"/sbin/ipset", "-exist", "add", "traefik-bans", "1.2.3.4"},
		{"/sbin/ipset", "-exist", "del", "traefik-bans", "1.2.3.4"},
		{"/sbin/ipset", "list", "traefik-bans"},
	}
	for i := range want {
		if len(calls[i]) != len(want[i]) {
			t.Fatalf("call %d = %v", i, calls[i])
		}
		for j := range want[i] {
			if calls[i][j] != want[i][j] {
				t.Fatalf("call %d = %v, want %v", i, calls[i], want[i])
			}
		}
	}
	if len(members) != 1 || members[0] != "1.2.3.4" {
		t.Fatalf("members = %v", members)
	}
}

func TestMetricsCountBansRefusalsLiftsAndGatewayErrors(t *testing.T) {
	set := newMemSet("192.0.2.1")
	m, store, c := newManager(t, set)
	store.allow = []db.AllowEntry{{CIDR: "8.8.8.0/24"}}
	ctx := context.Background()

	m.Ban(ctx, Request{IP: attacker, Rule: "TraefikScanMassif", Source: "alertmanager"})
	m.Ban(ctx, Request{IP: attacker, Rule: "TraefikScanMassif", Source: "alertmanager"}) // kept, not counted
	m.Ban(ctx, Request{IP: "192.168.0.10"})
	m.Ban(ctx, Request{IP: "8.8.8.8"})
	m.Ban(ctx, Request{IP: "1.1.1.1", Reason: "test"})
	m.Unban(ctx, "1.1.1.1", "manual")
	c.advance(2 * time.Hour)
	m.Expire(ctx)

	set.fail = errors.New("gateway busy")
	m.Ban(ctx, Request{IP: "9.9.9.9"})
	if _, _, err := m.Reconcile(ctx); err == nil {
		t.Fatal("reconcile should fail while the gateway refuses")
	}

	checks := []struct {
		name string
		got  float64
		want float64
	}{
		{"created alertmanager", testutil.ToFloat64(m.metrics.created.WithLabelValues("alertmanager", "TraefikScanMassif")), 1},
		{"created manual", testutil.ToFloat64(m.metrics.created.WithLabelValues("manual", "")), 2},
		{"refused private", testutil.ToFloat64(m.metrics.refused.WithLabelValues("not_bannable")), 1},
		{"refused allowlisted", testutil.ToFloat64(m.metrics.refused.WithLabelValues("allowlisted")), 1},
		{"lifted manual", testutil.ToFloat64(m.metrics.lifted.WithLabelValues("manual")), 1},
		{"lifted expired", testutil.ToFloat64(m.metrics.lifted.WithLabelValues("expired")), 1},
		{"ipset add errors", testutil.ToFloat64(m.metrics.ipsetErrors.WithLabelValues("add")), 1},
		{"ipset list errors", testutil.ToFloat64(m.metrics.ipsetErrors.WithLabelValues("list")), 1},
		{"no successful reconcile yet", testutil.ToFloat64(m.metrics.reconciled), 0},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s = %v, want %v", check.name, check.got, check.want)
		}
	}

	set.fail = nil
	if _, _, err := m.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.ToFloat64(m.metrics.repairs.WithLabelValues("added")) != 1 || testutil.ToFloat64(m.metrics.reconciled) == 0 {
		t.Fatalf("repairs=%v reconciled=%v", testutil.ToFloat64(m.metrics.repairs.WithLabelValues("added")), testutil.ToFloat64(m.metrics.reconciled))
	}
}
