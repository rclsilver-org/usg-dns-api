package db

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/juju/errors"
)

// Bans returns a copy of every ban, lifted ones included.
func (db *Database) Bans() []Ban {
	db.mut.Lock()
	defer db.mut.Unlock()

	bans := make([]Ban, len(db.data.Bans))
	copy(bans, db.data.Bans)
	return bans
}

// AddBan records a new ban and gives it an ID.
func (db *Database) AddBan(ban Ban) (Ban, error) {
	db.mut.Lock()
	defer db.mut.Unlock()

	ban.ID = uuid.NewString()
	db.data.Bans = append(db.data.Bans, ban)

	if err := db.save(); err != nil {
		db.data.Bans = db.data.Bans[:len(db.data.Bans)-1]
		return Ban{}, err
	}
	return ban, nil
}

// UpdateBans applies change to every ban for which it returns true, and saves
// once. The returned slice holds the bans as changed.
func (db *Database) UpdateBans(change func(*Ban) bool) ([]Ban, error) {
	db.mut.Lock()
	defer db.mut.Unlock()

	var changed []Ban
	previous := make([]Ban, len(db.data.Bans))
	copy(previous, db.data.Bans)

	for i := range db.data.Bans {
		if change(&db.data.Bans[i]) {
			changed = append(changed, db.data.Bans[i])
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}

	if err := db.save(); err != nil {
		db.data.Bans = previous
		return nil, err
	}
	return changed, nil
}

// PruneBans forgets the lifted bans that ended before the given instant. They
// no longer count towards escalation and only make the history longer.
func (db *Database) PruneBans(before time.Time) (int, error) {
	db.mut.Lock()
	defer db.mut.Unlock()

	kept := db.data.Bans[:0:0]
	for _, ban := range db.data.Bans {
		if ban.LiftedAt != nil && ban.LiftedAt.Before(before) {
			continue
		}
		kept = append(kept, ban)
	}

	removed := len(db.data.Bans) - len(kept)
	if removed == 0 {
		return 0, nil
	}

	previous := db.data.Bans
	db.data.Bans = kept
	if err := db.save(); err != nil {
		db.data.Bans = previous
		return 0, err
	}
	return removed, nil
}

// Allowlist returns a copy of the allowlist.
func (db *Database) Allowlist() []AllowEntry {
	db.mut.Lock()
	defer db.mut.Unlock()

	entries := make([]AllowEntry, len(db.data.Allowlist))
	copy(entries, db.data.Allowlist)
	return entries
}

// NormalizeCIDR turns an address or a network into its canonical network form:
// "1.2.3.4" becomes "1.2.3.4/32", "10.0.0.7/8" becomes "10.0.0.0/8". IPv4 only,
// like the gateway set it feeds.
func NormalizeCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "/") {
		value += "/32"
	}

	ip, network, err := net.ParseCIDR(value)
	if err != nil || ip.To4() == nil {
		return "", errors.NewBadRequest(err, fmt.Sprintf("%q is not an IPv4 address or network", value))
	}
	return network.String(), nil
}

// AddAllow adds an address or a network to the allowlist.
func (db *Database) AddAllow(cidr, comment string, at time.Time) (AllowEntry, error) {
	normalized, err := NormalizeCIDR(cidr)
	if err != nil {
		return AllowEntry{}, err
	}

	db.mut.Lock()
	defer db.mut.Unlock()

	for _, entry := range db.data.Allowlist {
		if entry.CIDR == normalized {
			return AllowEntry{}, ErrAlreadyExists
		}
	}

	entry := AllowEntry{
		Base:      Base{ID: uuid.NewString()},
		CIDR:      normalized,
		Comment:   strings.TrimSpace(comment),
		CreatedAt: at.UTC(),
	}
	db.data.Allowlist = append(db.data.Allowlist, entry)

	if err := db.save(); err != nil {
		db.data.Allowlist = db.data.Allowlist[:len(db.data.Allowlist)-1]
		return AllowEntry{}, err
	}
	return entry, nil
}

// DeleteAllow removes an allowlist entry.
func (db *Database) DeleteAllow(id string) error {
	if err := validateID(id); err != nil {
		return err
	}

	db.mut.Lock()
	defer db.mut.Unlock()

	for i, entry := range db.data.Allowlist {
		if entry.ID == id {
			previous := db.data.Allowlist
			db.data.Allowlist = append(append([]AllowEntry{}, previous[:i]...), previous[i+1:]...)
			if err := db.save(); err != nil {
				db.data.Allowlist = previous
				return err
			}
			return nil
		}
	}
	return ErrNotFound
}
