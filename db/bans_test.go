package db

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openTemp(t *testing.T) (*Database, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "usg-dns-api.db")
	db, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	return db, path
}

func TestBansSurviveAReopen(t *testing.T) {
	db, path := openTemp(t)
	if _, err := db.AddRecord("nas", "192.168.0.11"); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)
	ban, err := db.AddBan(Ban{IP: "185.177.72.41", Reason: "scan", Rule: "TraefikScanMassif",
		Source: "alertmanager", Offence: 1, CreatedAt: created, ExpiresAt: created.Add(time.Hour)})
	if err != nil || ban.ID == "" {
		t.Fatalf("add: %+v, %v", ban, err)
	}
	if _, err := db.AddAllow("179.237.102.116", "chlorine", created); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	bans := reopened.Bans()
	if len(bans) != 1 || bans[0].IP != "185.177.72.41" || !bans[0].ExpiresAt.Equal(created.Add(time.Hour)) {
		t.Fatalf("bans = %+v", bans)
	}
	if allow := reopened.Allowlist(); len(allow) != 1 || allow[0].CIDR != "179.237.102.116/32" || allow[0].Comment != "chlorine" {
		t.Fatalf("allowlist = %+v", allow)
	}
	if records := reopened.GetRecords(); len(records) != 1 || records[0].Name != "nas" {
		t.Fatalf("records lost: %+v", records)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind: %v", err)
	}
}

func TestAnOldDatabaseWithoutBansStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usg-dns-api.db")
	old := `{"master-token":"abc","records":[{"id":"6f1c4f3e-1b8e-4a4f-9d2e-0c1b2a3d4e5f","name":"nas","target":"192.168.0.11"}]}`
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	if db.GetMasterToken() != "abc" || len(db.GetRecords()) != 1 || len(db.Bans()) != 0 || len(db.Allowlist()) != 0 {
		t.Fatalf("loaded: token=%q records=%d bans=%d", db.GetMasterToken(), len(db.GetRecords()), len(db.Bans()))
	}
}

func TestUpdateAndPruneBans(t *testing.T) {
	db, _ := openTemp(t)
	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)
	db.AddBan(Ban{IP: "1.1.1.1", CreatedAt: old, ExpiresAt: old.Add(time.Hour), LiftedAt: &old, LiftedBy: "expired"})
	db.AddBan(Ban{IP: "8.8.8.8", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})

	changed, err := db.UpdateBans(func(b *Ban) bool {
		if b.IP != "8.8.8.8" {
			return false
		}
		b.LiftedAt, b.LiftedBy = &now, "manual"
		return true
	})
	if err != nil || len(changed) != 1 || changed[0].LiftedBy != "manual" {
		t.Fatalf("update = %+v, %v", changed, err)
	}

	removed, err := db.PruneBans(now.Add(-90 * 24 * time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("prune removed %d, %v", removed, err)
	}
	if bans := db.Bans(); len(bans) != 1 || bans[0].IP != "8.8.8.8" {
		t.Fatalf("bans = %+v", bans)
	}
}

func TestAllowlistNormalisesAndRejects(t *testing.T) {
	db, _ := openTemp(t)
	entry, err := db.AddAllow(" 10.20.30.40/8 ", "", time.Now())
	if err != nil || entry.CIDR != "10.0.0.0/8" {
		t.Fatalf("entry = %+v, %v", entry, err)
	}
	if _, err := db.AddAllow("10.0.0.0/8", "", time.Now()); err != ErrAlreadyExists {
		t.Fatalf("duplicate: %v", err)
	}
	for _, bad := range []string{"", "nope", "2001:db8::/32", "1.2.3.4/33"} {
		if _, err := db.AddAllow(bad, "", time.Now()); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := db.DeleteAllow(entry.ID); err != nil || len(db.Allowlist()) != 0 {
		t.Fatalf("delete: %v, %+v", err, db.Allowlist())
	}
	if err := db.DeleteAllow(entry.ID); err != ErrNotFound {
		t.Fatalf("second delete: %v", err)
	}
}
