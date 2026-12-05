package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/rclsilver-org/usg-dns-api/ban"
	"github.com/rclsilver-org/usg-dns-api/db"
)

type fakeSet struct {
	mu      sync.Mutex
	members map[string]bool
}

func (s *fakeSet) Add(_ context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members[ip] = true
	return nil
}

func (s *fakeSet) Del(_ context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.members, ip)
	return nil
}

func (s *fakeSet) Members(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for m := range s.members {
		out = append(out, m)
	}
	sort.Strings(out)
	return out, nil
}

func (s *fakeSet) has(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.members[ip]
}

type harness struct {
	t       *testing.T
	handler http.Handler
	token   string
	set     *fakeSet
}

func newHarness(t *testing.T, withBans bool) *harness {
	t.Helper()
	database, err := db.OpenDatabase(filepath.Join(t.TempDir(), "usg-dns-api.db"))
	if err != nil {
		t.Fatal(err)
	}
	token := database.GenerateMasterToken()

	set := &fakeSet{members: map[string]bool{"192.0.2.1": true}}
	var options []ServerOptions
	if withBans {
		options = append(options, WithBans(ban.NewManager(database, set, ban.DefaultConfig())))
	}
	s, err := NewServer(context.Background(), database, nil, options...)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, handler: s.router, token: token, set: set}
}

func (h *harness) do(method, path, auth string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	var reader *bytes.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			h.t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	} else {
		reader = bytes.NewReader(nil)
	}
	request := httptest.NewRequest(method, path, reader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		request.Header.Set("Authorization", auth)
	}
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, request)
	return recorder
}

func (h *harness) call(method, path string, body any) *httptest.ResponseRecorder {
	return h.do(method, path, h.token, body)
}

func decodeAs[T any](t *testing.T, r *httptest.ResponseRecorder) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(r.Body.Bytes(), &value); err != nil {
		t.Fatalf("decoding %q: %v", r.Body.String(), err)
	}
	return value
}

func alertmanager(status, ip, name string) map[string]any {
	return map[string]any{
		"status": status,
		"labels": map[string]string{"alertname": name, "ClientHost": ip, "severity": "warning"},
		"annotations": map[string]string{
			"summary": "Scan de vulnérabilités depuis " + ip,
		},
	}
}

func TestBanEndpointsRequireTheToken(t *testing.T) {
	h := newHarness(t, true)
	for _, path := range []string{"/bans", "/allowlist"} {
		if r := h.do(http.MethodGet, path, "", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token: %d", path, r.Code)
		}
		if r := h.do(http.MethodGet, path, "Bearer wrong", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("%s wrong token: %d", path, r.Code)
		}
	}
	if r := h.do(http.MethodPost, "/webhooks/alertmanager", "", map[string]any{"alerts": []any{}}); r.Code != http.StatusUnauthorized {
		t.Fatalf("webhook without token: %d", r.Code)
	}
	// Both forms of the header are accepted: the existing clients send the
	// bare token, Alertmanager sends "Bearer <token>".
	if r := h.do(http.MethodGet, "/bans", h.token, nil); r.Code != http.StatusOK {
		t.Fatalf("bare token: %d %s", r.Code, r.Body)
	}
	if r := h.do(http.MethodGet, "/bans", "Bearer "+h.token, nil); r.Code != http.StatusOK {
		t.Fatalf("bearer token: %d %s", r.Code, r.Body)
	}
}

func TestAlertmanagerWebhookBansFiringClientHosts(t *testing.T) {
	h := newHarness(t, true)
	payload := map[string]any{"alerts": []any{
		alertmanager("firing", "185.177.72.41", "TraefikScanVulnerabilites"),
		alertmanager("firing", "192.168.255.1", "TraefikScanMassif"),
		alertmanager("resolved", "34.79.33.202", "TraefikScanMassif"),
		map[string]any{"status": "firing", "labels": map[string]string{"alertname": "Watchdog"}},
	}}

	r := h.do(http.MethodPost, "/webhooks/alertmanager", "Bearer "+h.token, payload)
	if r.Code != http.StatusOK {
		t.Fatalf("webhook: %d %s", r.Code, r.Body)
	}
	out := decodeAs[alertmanagerOut](t, r)
	if len(out.Banned) != 1 || out.Banned[0] != "185.177.72.41" || len(out.Refused) != 1 ||
		out.Refused[0] != "192.168.255.1" || out.Ignored != 2 {
		t.Fatalf("out = %+v", out)
	}
	if !h.set.has("185.177.72.41") || h.set.has("192.168.255.1") || h.set.has("34.79.33.202") {
		t.Fatalf("set = %v", h.set.members)
	}

	// Alertmanager repeats a firing alert: the ban is kept, not escalated.
	r = h.do(http.MethodPost, "/webhooks/alertmanager", "Bearer "+h.token, map[string]any{"alerts": []any{
		alertmanager("firing", "185.177.72.41", "TraefikScanVulnerabilites"),
	}})
	if out := decodeAs[alertmanagerOut](t, r); len(out.Kept) != 1 || len(out.Banned) != 0 {
		t.Fatalf("repeat = %+v", out)
	}

	bans := decodeAs[[]banOut](t, h.call(http.MethodGet, "/bans", nil))
	if len(bans) != 1 || !bans[0].Active || bans[0].Rule != "TraefikScanVulnerabilites" ||
		!strings.HasPrefix(bans[0].Reason, "Scan de vulnérabilités") || bans[0].Offence != 1 ||
		bans[0].RemainingSeconds <= 0 || bans[0].Source != "alertmanager" {
		t.Fatalf("bans = %+v", bans)
	}
}

func TestManualBanExtendAndUnban(t *testing.T) {
	h := newHarness(t, true)

	r := h.call(http.MethodPost, "/bans", map[string]string{"ip": "45.138.12.215", "reason": "à la main", "duration": "6h"})
	if r.Code != http.StatusCreated {
		t.Fatalf("ban: %d %s", r.Code, r.Body)
	}
	created := decodeAs[banOut](t, r)
	if created.Source != "manual" || created.RemainingSeconds < 6*3600-5 {
		t.Fatalf("created = %+v", created)
	}
	if r := h.call(http.MethodPost, "/bans", map[string]string{"ip": "45.138.12.215"}); r.Code != http.StatusConflict {
		t.Fatalf("second ban: %d %s", r.Code, r.Body)
	}
	if r := h.call(http.MethodPost, "/bans", map[string]string{"ip": "192.168.0.10"}); r.Code != http.StatusBadRequest {
		t.Fatalf("private ban: %d %s", r.Code, r.Body)
	}
	if r := h.call(http.MethodPost, "/bans", map[string]string{"ip": "45.138.12.216", "duration": "forever"}); r.Code != http.StatusBadRequest {
		t.Fatalf("bad duration: %d %s", r.Code, r.Body)
	}

	r = h.call(http.MethodPut, "/bans/45.138.12.215", map[string]string{"duration": "7d"})
	if r.Code != http.StatusOK || decodeAs[banOut](t, r).RemainingSeconds < 7*24*3600-5 {
		t.Fatalf("extend: %d %s", r.Code, r.Body)
	}

	if r := h.call(http.MethodDelete, "/bans/45.138.12.215", nil); r.Code != http.StatusNoContent {
		t.Fatalf("unban: %d %s", r.Code, r.Body)
	}
	if h.set.has("45.138.12.215") {
		t.Fatal("still in the set")
	}
	if r := h.call(http.MethodDelete, "/bans/45.138.12.215", nil); r.Code != http.StatusNotFound {
		t.Fatalf("second unban: %d %s", r.Code, r.Body)
	}

	if bans := decodeAs[[]banOut](t, h.call(http.MethodGet, "/bans", nil)); len(bans) != 0 {
		t.Fatalf("active = %+v", bans)
	}
	all := decodeAs[[]banOut](t, h.call(http.MethodGet, "/bans?all=true", nil))
	if len(all) != 1 || all[0].Active || all[0].LiftedBy != "manual" {
		t.Fatalf("history = %+v", all)
	}
}

func TestAllowlistLiftsCoveredBansAndBlocksNewOnes(t *testing.T) {
	h := newHarness(t, true)
	h.call(http.MethodPost, "/bans", map[string]string{"ip": "179.237.102.116"})

	r := h.call(http.MethodPost, "/allowlist", map[string]string{"cidr": "179.237.102.116", "comment": "chlorine"})
	if r.Code != http.StatusCreated {
		t.Fatalf("allow: %d %s", r.Code, r.Body)
	}
	out := decodeAs[allowAddOut](t, r)
	if out.Entry.CIDR != "179.237.102.116/32" || len(out.Lifted) != 1 || out.Lifted[0].LiftedBy != "allowlist" {
		t.Fatalf("allow = %+v", out)
	}
	if h.set.has("179.237.102.116") {
		t.Fatal("allowlisted address still in the set")
	}

	r = h.do(http.MethodPost, "/webhooks/alertmanager", "Bearer "+h.token, map[string]any{"alerts": []any{
		alertmanager("firing", "179.237.102.116", "TraefikScanMassif"),
	}})
	if got := decodeAs[alertmanagerOut](t, r); len(got.Refused) != 1 || len(got.Banned) != 0 {
		t.Fatalf("allowlisted alert = %+v", got)
	}

	entries := decodeAs[[]db.AllowEntry](t, h.call(http.MethodGet, "/allowlist", nil))
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if r := h.call(http.MethodDelete, "/allowlist/"+entries[0].ID, nil); r.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.Code, r.Body)
	}
	if r := h.call(http.MethodPost, "/allowlist", map[string]string{"cidr": "not-a-network"}); r.Code != http.StatusBadRequest {
		t.Fatalf("bad cidr: %d %s", r.Code, r.Body)
	}
}

func TestBanEndpointsWithoutBansConfigured(t *testing.T) {
	h := newHarness(t, false)
	if r := h.call(http.MethodGet, "/bans", nil); r.Code != http.StatusNotImplemented {
		t.Fatalf("bans disabled: %d %s", r.Code, r.Body)
	}
}

func TestConsolePageIsServedWithoutToken(t *testing.T) {
	h := newHarness(t, true)
	r := h.do(http.MethodGet, "/ui", "", nil)
	if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "Bans de la porte d") ||
		!strings.HasPrefix(r.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("ui: %d %s", r.Code, r.Header())
	}
	if r := h.do(http.MethodGet, "/", "", nil); r.Code != http.StatusFound || r.Header().Get("Location") != "/ui" {
		t.Fatalf("root: %d %v", r.Code, r.Header())
	}
}

func TestMetricsEndpoint(t *testing.T) {
	h := newHarness(t, true)
	h.call(http.MethodPost, "/bans", map[string]string{"ip": "45.138.12.215", "duration": "1h"})

	r := h.do(http.MethodGet, "/metrics", "", nil)
	if r.Code != http.StatusOK {
		t.Fatalf("metrics: %d", r.Code)
	}
	body := r.Body.String()
	for _, want := range []string{
		"usg_dns_api_bans_active 1",
		`usg_dns_api_bans_created_total{rule="",source="manual"} 1`,
		"usg_dns_api_allowlist_entries 0",
		"go_goroutines",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}

	// Without bans configured, the endpoint still answers, with the process
	// metrics only.
	h = newHarness(t, false)
	if r := h.do(http.MethodGet, "/metrics", "", nil); r.Code != http.StatusOK || strings.Contains(r.Body.String(), "usg_dns_api_bans_active") {
		t.Fatalf("metrics without bans: %d", r.Code)
	}
}
