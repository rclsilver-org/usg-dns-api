package ban

import (
	"context"
	"errors"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/rclsilver-org/usg-dns-api/db"
)

const namespace = "usg_dns_api"

// metrics are the manager's counters. They are not registered globally: the
// server collects them in its own registry (see Collectors), so several
// managers — in tests — never clash.
type metrics struct {
	created     *prometheus.CounterVec
	lifted      *prometheus.CounterVec
	refused     *prometheus.CounterVec
	ipsetErrors *prometheus.CounterVec
	repairs     *prometheus.CounterVec
	reconciled  prometheus.Gauge
}

func newMetrics() *metrics {
	return &metrics{
		created: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "bans_created_total",
			Help: "Bans created, by source (alertmanager, manual) and triggering rule.",
		}, []string{"source", "rule"}),
		lifted: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "bans_lifted_total",
			Help: "Bans lifted, by cause (expired, manual, allowlist).",
		}, []string{"by"}),
		refused: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "bans_refused_total",
			Help: "Ban requests refused, by reason (not_bannable, allowlisted, too_many).",
		}, []string{"reason"}),
		ipsetErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "ipset_errors_total",
			Help: "Failed operations on the gateway set, by operation (add, del, list).",
		}, []string{"op"}),
		repairs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "reconcile_repairs_total",
			Help: "Gateway set members put back (added) or taken out (removed) by the reconciliation.",
		}, []string{"action"}),
		reconciled: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "reconcile_last_success_timestamp_seconds",
			Help: "When the gateway set was last successfully reconciled with the database.",
		}),
	}
}

// Collectors returns the metrics to expose: the counters, and gauges read from
// the database at scrape time.
func (m *Manager) Collectors() []prometheus.Collector {
	return []prometheus.Collector{
		m.metrics.created, m.metrics.lifted, m.metrics.refused,
		m.metrics.ipsetErrors, m.metrics.repairs, m.metrics.reconciled,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: namespace, Name: "bans_active",
			Help: "Addresses currently banned.",
		}, func() float64 {
			active := 0
			for _, b := range m.store.Bans() {
				if !b.IsLifted() {
					active++
				}
			}
			return float64(active)
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: namespace, Name: "allowlist_entries",
			Help: "Entries on the ban allowlist.",
		}, func() float64 { return float64(len(m.store.Allowlist())) }),
	}
}

// countingSet counts the failures of the gateway set, whichever call made them.
type countingSet struct {
	IPSet
	errors *prometheus.CounterVec
}

func (s *countingSet) Add(ctx context.Context, ip string) error {
	err := s.IPSet.Add(ctx, ip)
	if err != nil {
		s.errors.WithLabelValues("add").Inc()
	}
	return err
}

func (s *countingSet) Del(ctx context.Context, ip string) error {
	err := s.IPSet.Del(ctx, ip)
	if err != nil {
		s.errors.WithLabelValues("del").Inc()
	}
	return err
}

func (s *countingSet) Members(ctx context.Context) ([]string, error) {
	members, err := s.IPSet.Members(ctx)
	if err != nil {
		s.errors.WithLabelValues("list").Inc()
	}
	return members, err
}

// Ban bans an address. An address already banned keeps its ban unchanged and
// created is false: an alert repeated while the attacker is already cut off
// must not escalate it.
func (m *Manager) Ban(ctx context.Context, req Request) (db.Ban, bool, error) {
	ban, created, err := m.doBan(ctx, req)
	switch {
	case errors.Is(err, ErrNotBannable):
		m.metrics.refused.WithLabelValues("not_bannable").Inc()
	case errors.Is(err, ErrAllowlisted):
		m.metrics.refused.WithLabelValues("allowlisted").Inc()
	case errors.Is(err, ErrTooMany):
		m.metrics.refused.WithLabelValues("too_many").Inc()
	case err == nil && created:
		m.metrics.created.WithLabelValues(ban.Source, ban.Rule).Inc()
	}
	return ban, created, err
}

// Unban lifts the active ban of an address.
func (m *Manager) Unban(ctx context.Context, ip, by string) (db.Ban, error) {
	ban, err := m.doUnban(ctx, ip, by)
	if err == nil {
		m.metrics.lifted.WithLabelValues(by).Inc()
	}
	return ban, err
}

// LiftCovered lifts the active bans an allowlist entry now covers.
func (m *Manager) LiftCovered(ctx context.Context, cidr string) ([]db.Ban, error) {
	lifted, err := m.doLiftCovered(ctx, cidr)
	m.metrics.lifted.WithLabelValues("allowlist").Add(float64(len(lifted)))
	return lifted, err
}

// Expire lifts the bans whose time is up. It is the only expiry there is: the
// set the controller creates has no timeout of its own.
func (m *Manager) Expire(ctx context.Context) ([]db.Ban, error) {
	expired, err := m.doExpire(ctx)
	m.metrics.lifted.WithLabelValues("expired").Add(float64(len(expired)))
	return expired, err
}

// Reconcile brings the gateway set in line with the database: active bans
// missing from it are added (after a reboot of the gateway, a failed add, or
// a provisioning that rebuilt the group), addresses of lifted bans still in it
// are removed. Anything else in the set — the placeholder the controller
// requires, an address added by hand — is left alone.
func (m *Manager) Reconcile(ctx context.Context) ([]string, []string, error) {
	added, removed, err := m.doReconcile(ctx)
	m.metrics.repairs.WithLabelValues("added").Add(float64(len(added)))
	m.metrics.repairs.WithLabelValues("removed").Add(float64(len(removed)))
	if err == nil {
		m.metrics.reconciled.SetToCurrentTime()
	}
	return added, removed, err
}
