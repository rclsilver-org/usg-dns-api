package server

import (
	"fmt"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/juju/errors"
	"github.com/sirupsen/logrus"

	"github.com/rclsilver-org/usg-dns-api/ban"
	"github.com/rclsilver-org/usg-dns-api/db"
)

// banOut is a ban as the API shows it: the stored fields plus whether it still
// applies and for how long.
type banOut struct {
	db.Ban
	Active           bool  `json:"active"`
	RemainingSeconds int64 `json:"remaining_seconds,omitempty"`
}

func toBanOut(b db.Ban, now time.Time) banOut {
	out := banOut{Ban: b, Active: !b.IsLifted()}
	if out.Active {
		if remaining := b.ExpiresAt.Sub(now); remaining > 0 {
			out.RemainingSeconds = int64(remaining.Seconds())
		}
	}
	return out
}

// banError turns the manager's errors into the API's.
func banError(err error) error {
	switch {
	case errors.Is(err, ban.ErrNotBannable), errors.Is(err, ban.ErrAllowlisted),
		errors.Is(err, ban.ErrInvalidDuration), errors.Is(err, ban.ErrTooMany):
		return errors.NewBadRequest(err, err.Error())
	case errors.Is(err, ban.ErrNotBanned):
		return errors.NewNotFound(err, err.Error())
	}
	return err
}

func (s *Server) requireBans() error {
	if s.bans == nil {
		return errors.NewNotImplemented(nil, "bans are not configured (BAN_IPSET)")
	}
	return nil
}

type banListIn struct {
	// All includes the lifted bans, most recent first, after the active ones.
	All bool `query:"all" default:"false"`
}

func (s *Server) banList(c *gin.Context, in *banListIn) ([]banOut, error) {
	if err := s.requireBans(); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var active, lifted []banOut
	for _, b := range s.db.Bans() {
		if b.IsLifted() {
			if in.All {
				lifted = append(lifted, toBanOut(b, now))
			}
			continue
		}
		active = append(active, toBanOut(b, now))
	}

	sort.Slice(active, func(i, j int) bool { return active[i].ExpiresAt.After(active[j].ExpiresAt) })
	sort.Slice(lifted, func(i, j int) bool { return lifted[i].LiftedAt.After(*lifted[j].LiftedAt) })

	out := append([]banOut{}, active...)
	return append(out, lifted...), nil
}

type banAddIn struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
	// Duration such as "6h" or "7d"; empty follows the escalation.
	Duration string `json:"duration"`
}

func (s *Server) banAdd(c *gin.Context, in *banAddIn) (*banOut, error) {
	if err := s.requireBans(); err != nil {
		return nil, err
	}

	var duration time.Duration
	if in.Duration != "" {
		d, err := ban.ParseDuration(in.Duration)
		if err != nil {
			return nil, errors.NewBadRequest(err, err.Error())
		}
		duration = d
	}

	b, created, err := s.bans.Ban(c.Request.Context(), ban.Request{
		IP: in.IP, Reason: in.Reason, Source: "manual", Duration: duration,
	})
	if err != nil {
		return nil, banError(err)
	}
	if !created {
		return nil, errors.NewAlreadyExists(nil, fmt.Sprintf("%s is already banned until %s", b.IP, b.ExpiresAt.Format(time.RFC3339)))
	}

	out := toBanOut(b, time.Now().UTC())
	return &out, nil
}

type banIPIn struct {
	IP string `path:"ip"`
}

func (s *Server) banDelete(c *gin.Context, in *banIPIn) error {
	if err := s.requireBans(); err != nil {
		return err
	}
	_, err := s.bans.Unban(c.Request.Context(), in.IP, "manual")
	return banError(err)
}

type banExtendIn struct {
	IP       string `path:"ip"`
	Duration string `json:"duration"`
}

func (s *Server) banExtend(c *gin.Context, in *banExtendIn) (*banOut, error) {
	if err := s.requireBans(); err != nil {
		return nil, err
	}

	duration, err := ban.ParseDuration(in.Duration)
	if err != nil {
		return nil, errors.NewBadRequest(err, err.Error())
	}

	b, err := s.bans.Extend(c.Request.Context(), in.IP, duration)
	if err != nil {
		return nil, banError(err)
	}
	out := toBanOut(b, time.Now().UTC())
	return &out, nil
}

func (s *Server) allowList(c *gin.Context) ([]db.AllowEntry, error) {
	if err := s.requireBans(); err != nil {
		return nil, err
	}
	return s.db.Allowlist(), nil
}

type allowAddIn struct {
	CIDR    string `json:"cidr"`
	Comment string `json:"comment"`
}

type allowAddOut struct {
	Entry db.AllowEntry `json:"entry"`
	// Lifted are the active bans the new entry covered, now lifted.
	Lifted []db.Ban `json:"lifted"`
}

func (s *Server) allowAdd(c *gin.Context, in *allowAddIn) (*allowAddOut, error) {
	if err := s.requireBans(); err != nil {
		return nil, err
	}

	entry, err := s.db.AddAllow(in.CIDR, in.Comment, time.Now())
	if err != nil {
		if err == db.ErrAlreadyExists {
			return nil, errors.NewAlreadyExists(err, "this entry already exists")
		}
		return nil, err
	}

	// An address put on the allowlist is not left banned.
	lifted, err := s.bans.LiftCovered(c.Request.Context(), entry.CIDR)
	if err != nil {
		return nil, fmt.Errorf("lifting the covered bans: %w", err)
	}
	if lifted == nil {
		lifted = []db.Ban{}
	}
	return &allowAddOut{Entry: entry, Lifted: lifted}, nil
}

type allowIDIn struct {
	ID string `path:"allow_id"`
}

func (s *Server) allowDelete(c *gin.Context, in *allowIDIn) error {
	if err := s.requireBans(); err != nil {
		return err
	}
	if err := s.db.DeleteAllow(in.ID); err != nil {
		if err == db.ErrNotFound {
			return errors.NewNotFound(err, "no allowlist entry with this ID")
		}
		return err
	}
	return nil
}

// alertmanagerIn is the Alertmanager v4 webhook. Only what a ban needs is read.
type alertmanagerIn struct {
	Alerts []struct {
		Status      string            `json:"status"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"alerts"`
}

type alertmanagerOut struct {
	// Banned are the addresses newly banned by this delivery.
	Banned []string `json:"banned"`
	// Kept are addresses already banned: the ban is left as it is.
	Kept []string `json:"kept"`
	// Refused are addresses that cannot be banned (private, allowlisted...).
	Refused []string `json:"refused"`
	// Ignored counts the alerts with nothing to act on: resolved, or without
	// a ClientHost label.
	Ignored int `json:"ignored"`
}

// banAlertmanager bans the ClientHost of every firing alert it receives. Which
// alerts reach it is decided by the Alertmanager route, not here. A resolved
// alert changes nothing: the ban runs its course, and lifting it early is a
// human decision.
func (s *Server) banAlertmanager(c *gin.Context, in *alertmanagerIn) (*alertmanagerOut, error) {
	if err := s.requireBans(); err != nil {
		return nil, err
	}

	out := &alertmanagerOut{Banned: []string{}, Kept: []string{}, Refused: []string{}}
	ctx := c.Request.Context()

	for _, alert := range in.Alerts {
		ip := alert.Labels["ClientHost"]
		if alert.Status != "firing" || ip == "" {
			out.Ignored++
			continue
		}

		reason := alert.Annotations["summary"]
		b, created, err := s.bans.Ban(ctx, ban.Request{
			IP: ip, Reason: reason, Rule: alert.Labels["alertname"], Source: "alertmanager",
		})
		switch {
		case err != nil:
			logrus.WithContext(ctx).WithError(err).WithField("ip", ip).Warn("alert not turned into a ban")
			out.Refused = append(out.Refused, ip)
		case created:
			out.Banned = append(out.Banned, b.IP)
		default:
			out.Kept = append(out.Kept, b.IP)
		}
	}
	return out, nil
}
