package ban

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// IPSet is the gateway set the firewall rule drops. Only membership is
// managed here: the set itself and the WAN_IN rule matching it are created in
// the UniFi controller, which persists them across provisioning and reboots.
type IPSet interface {
	Add(ctx context.Context, ip string) error
	Del(ctx context.Context, ip string) error
	Members(ctx context.Context) ([]string, error)
}

// ExecIPSet drives the set with the ipset command.
type ExecIPSet struct {
	Bin  string
	Name string

	// run is replaced in tests.
	run func(ctx context.Context, bin string, args ...string) ([]byte, error)
}

// NewExecIPSet returns a driver for the named set.
func NewExecIPSet(bin, name string) *ExecIPSet {
	return &ExecIPSet{Bin: bin, Name: name, run: runCommand}
}

func runCommand(ctx context.Context, bin string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// Add puts an address in the set. -exist makes it idempotent.
func (s *ExecIPSet) Add(ctx context.Context, ip string) error {
	_, err := s.run(ctx, s.Bin, "-exist", "add", s.Name, ip)
	return err
}

// Del takes an address out of the set. -exist makes it idempotent.
func (s *ExecIPSet) Del(ctx context.Context, ip string) error {
	_, err := s.run(ctx, s.Bin, "-exist", "del", s.Name, ip)
	return err
}

// Members lists the addresses in the set.
func (s *ExecIPSet) Members(ctx context.Context) ([]string, error) {
	out, err := s.run(ctx, s.Bin, "list", s.Name)
	if err != nil {
		return nil, err
	}
	return parseMembers(out), nil
}

// parseMembers reads the "Members:" section of `ipset list`. A hash:net set
// shows a lone address without its /32, so entries are kept as printed.
func parseMembers(out []byte) []string {
	var members []string
	inMembers := false

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "Members:" {
			inMembers = true
			continue
		}
		if !inMembers || line == "" {
			continue
		}
		// Options such as "timeout 60" may follow the address.
		members = append(members, strings.Fields(line)[0])
	}
	return members
}
