package db

import "time"

// Ban is one temporary block of an IP address at the gateway. Lifted bans are
// kept as history: the number of recent offences decides the next duration.
type Ban struct {
	Base

	IP string `json:"ip"`
	// Reason is the human explanation shown in the interface (the alert summary
	// for an automatic ban, free text for a manual one).
	Reason string `json:"reason"`
	// Rule is the alert that triggered the ban, empty for a manual one.
	Rule string `json:"rule,omitempty"`
	// Source is "alertmanager" or "manual".
	Source string `json:"source"`
	// Offence numbers the bans of this IP over the escalation window: 1 for the
	// first, 2 for a repeat, and so on.
	Offence int `json:"offence"`

	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`

	// LiftedAt is set once the ban no longer applies; LiftedBy says why:
	// "expired", "manual" or "allowlist".
	LiftedAt *time.Time `json:"lifted_at,omitempty"`
	LiftedBy string     `json:"lifted_by,omitempty"`
}

// IsLifted reports whether the ban was ended, by expiry or by somebody.
func (b Ban) IsLifted() bool { return b.LiftedAt != nil }

// AllowEntry is an address or a network that is never banned.
type AllowEntry struct {
	Base

	// CIDR is always stored in network form: a single address is a /32.
	CIDR      string    `json:"cidr"`
	Comment   string    `json:"comment,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}
