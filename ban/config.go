package ban

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ovh/configstore"
)

const (
	keyIPSet     = "BAN_IPSET"
	keyIPSetBin  = "BAN_IPSET_BIN"
	keyDurations = "BAN_DURATIONS"
	keyMaxActive = "BAN_MAX_ACTIVE"

	defaultIPSetBin = "/sbin/ipset"
)

// Settings is the ban configuration read from the configuration store.
type Settings struct {
	// IPSet is the name of the gateway set the firewall rule drops. Empty
	// disables the bans altogether.
	IPSet string
	// IPSetBin is the ipset command.
	IPSetBin string

	Config
}

// Enabled reports whether bans are configured.
func (s Settings) Enabled() bool { return s.IPSet != "" }

// LoadSettings reads the ban settings. All of them are optional.
func LoadSettings() (Settings, error) {
	settings := Settings{IPSetBin: defaultIPSetBin, Config: DefaultConfig()}

	name, err := optional(keyIPSet)
	if err != nil {
		return Settings{}, err
	}
	settings.IPSet = name

	if bin, err := optional(keyIPSetBin); err != nil {
		return Settings{}, err
	} else if bin != "" {
		settings.IPSetBin = bin
	}

	if raw, err := optional(keyDurations); err != nil {
		return Settings{}, err
	} else if raw != "" {
		durations, err := ParseDurations(raw)
		if err != nil {
			return Settings{}, fmt.Errorf("%s: %w", keyDurations, err)
		}
		settings.Durations = durations
	}

	if raw, err := optional(keyMaxActive); err != nil {
		return Settings{}, err
	} else if raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			return Settings{}, fmt.Errorf("%s: %q is not a positive number", keyMaxActive, raw)
		}
		settings.MaxActive = value
	}

	return settings, nil
}

func optional(key string) (string, error) {
	value, err := configstore.GetItemValue(key)
	if err != nil {
		if _, ok := err.(configstore.ErrItemNotFound); ok {
			return "", nil
		}
		return "", fmt.Errorf("unable to read %s: %w", key, err)
	}
	return strings.TrimSpace(value), nil
}

// ParseDuration accepts Go durations ("90m", "24h") and whole days ("7d").
func ParseDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if days, ok := strings.CutSuffix(value, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q is not a duration", value)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("%q is not a duration", value)
	}
	return duration, nil
}

// ParseDurations reads a comma-separated escalation, such as "1h,24h,7d".
func ParseDurations(value string) ([]time.Duration, error) {
	var durations []time.Duration
	for _, part := range strings.Split(value, ",") {
		duration, err := ParseDuration(part)
		if err != nil {
			return nil, err
		}
		durations = append(durations, duration)
	}
	return durations, nil
}
