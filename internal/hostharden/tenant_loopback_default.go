package hostharden

// The tenant loopback and metadata block is on by default: the daemon applies
// it at every start. An operator opts out per host with a marker file, which
// survives upgrades and reboots and can be created before the first start of a
// daemon that has this default.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// TenantLoopbackOptOutPath is the marker that turns the default block off on
// this host. Its content is not read.
const TenantLoopbackOptOutPath = "/etc/containarium/tenant-loopback-block.disabled"

// DefaultBlockResult is what ApplyTenantLoopbackDefault did.
type DefaultBlockResult struct {
	BlockResult
	// OptedOut is true when the marker is present and nothing was changed.
	OptedOut bool
}

// tenantDefault holds what the default, disable and enable paths touch, so
// tests can redirect it.
type tenantDefault struct {
	optOutPath string
	unitPath   string
	run        runner
	block      func() (BlockResult, error)
}

func hostTenantDefault(xtWait int) tenantDefault {
	return tenantDefault{
		optOutPath: TenantLoopbackOptOutPath,
		unitPath:   TenantLoopbackUnitPath,
		run:        defaultRunner,
		block: func() (BlockResult, error) {
			return blockTenantLoopback(defaultRunner, time.Sleep, "/etc/passwd", "/proc", xtWait)
		},
	}
}

// TenantLoopbackOptedOut reports whether this host has opted out. A marker
// that cannot be checked is an error, not an answer.
func TenantLoopbackOptedOut() (bool, error) {
	return hostTenantDefault(DefaultXtablesWait).optedOut()
}

// ApplyTenantLoopbackDefault applies the block and installs its boot unit,
// unless this host has opted out. The unit is installed whenever the IPv4 rule
// is in place, even if a later step failed.
func ApplyTenantLoopbackDefault(containariumBin string) (DefaultBlockResult, error) {
	return hostTenantDefault(DefaultXtablesWait).apply(containariumBin)
}

// DisableTenantLoopbackBlock opts this host out: it writes the marker, then
// removes the boot unit and the rules. Tenant accounts stay in TenantGroup.
func DisableTenantLoopbackBlock() error {
	return hostTenantDefault(DefaultXtablesWait).disable()
}

// UndoTenantLoopbackBlockIfOptedOut removes the block again when the host was
// opted out while it was being applied, and reports whether it did.
func UndoTenantLoopbackBlockIfOptedOut() (bool, error) {
	return hostTenantDefault(DefaultXtablesWait).undoIfOptedOut()
}

// EnableTenantLoopbackBlock removes the opt-out marker. It does not insert the
// rules; the caller does.
func EnableTenantLoopbackBlock() error {
	return hostTenantDefault(DefaultXtablesWait).enable()
}

func (d tenantDefault) optedOut() (bool, error) {
	_, err := os.Stat(d.optOutPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check %s: %w", d.optOutPath, err)
	}
	return true, nil
}

func (d tenantDefault) apply(bin string) (DefaultBlockResult, error) {
	out, err := d.optedOut()
	if err != nil || out {
		return DefaultBlockResult{OptedOut: out}, err
	}
	res, err := d.block()
	if res.RuleInPlace && !d.unitCurrent(bin) {
		if ierr := installTenantLoopbackUnit(d.run, d.unitPath, bin); ierr != nil {
			err = errors.Join(err, ierr)
		}
	}
	// --disable may have run meanwhile. It writes the marker before it removes
	// anything, so looking again here is enough: no lock, which the unit this
	// just started would deadlock on.
	undone, uerr := d.undoIfOptedOut()
	return DefaultBlockResult{BlockResult: res, OptedOut: undone}, errors.Join(err, uerr)
}

// undoIfOptedOut removes the block again when the host is opted out.
func (d tenantDefault) undoIfOptedOut() (bool, error) {
	out, err := d.optedOut()
	if err != nil || !out {
		return false, err
	}
	return true, d.disable()
}

// unitCurrent reports whether the installed unit is the one that would be
// written and is enabled, so a restart does not reload systemd for nothing.
func (d tenantDefault) unitCurrent(bin string) bool {
	have, err := os.ReadFile(d.unitPath)
	if err != nil || string(have) != tenantLoopbackUnit(bin) {
		return false
	}
	_, err = d.run("systemctl", "is-enabled", "--quiet", filepath.Base(tenantLoopbackUnitName))
	return err == nil
}

func (d tenantDefault) disable() error {
	// The marker comes first: whatever fails below, the next daemon start
	// does not put the block back.
	if err := os.MkdirAll(filepath.Dir(d.optOutPath), 0o750); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(d.optOutPath), err)
	}
	if err := os.WriteFile(d.optOutPath, []byte("tenant loopback and metadata block disabled by an operator\n"), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", d.optOutPath, err)
	}
	var errs []error
	if _, err := os.Stat(d.unitPath); err == nil {
		if out, err := d.run("systemctl", "disable", tenantLoopbackUnitName); err != nil {
			errs = append(errs, fmt.Errorf("systemctl disable %s: %w: %s", tenantLoopbackUnitName, err, strings.TrimSpace(string(out))))
		}
		if err := os.Remove(d.unitPath); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", d.unitPath, err))
		} else if out, err := d.run("systemctl", "daemon-reload"); err != nil {
			errs = append(errs, fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out))))
		}
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, rule := range tenantRules(tool) {
			if err := d.deleteRule(tool, rule); err != nil {
				errs = append(errs, err)
				if errors.Is(err, errListedRules) {
					break // the report already covers every rule of this tool
				}
			}
		}
	}
	return errors.Join(errs...)
}

// deleteRule removes every copy of rule. It succeeds only once the rule is
// known to be gone: `-C` exit 1, a missing tool, or a deleted group with no
// rule of a tenant rule's shape in the chain.
func (d tenantDefault) deleteRule(tool string, rule []string) error {
	const copies = 8
	for deleted := 0; ; deleted++ {
		out, err := d.run(tool, xtArgsFor(rule, DefaultXtablesWait, "-C")...)
		if err != nil {
			var exit interface{ ExitCode() int }
			hasExit := errors.As(err, &exit)
			switch {
			case errors.Is(err, exec.ErrNotFound), hasExit && exit.ExitCode() == 1:
				return nil
			case hasExit && exit.ExitCode() == 2 && groupAbsent(d.run, TenantGroup):
				return d.reportListed(tool)
			}
			return fmt.Errorf("%s -C: %w: %s", tool, err, strings.TrimSpace(string(out)))
		}
		if deleted == copies {
			return fmt.Errorf("%s: more than %d copies of %s", tool, copies, strings.Join(rule, " "))
		}
		if out, err := d.run(tool, xtArgsFor(rule, DefaultXtablesWait, "-D")...); err != nil {
			return fmt.Errorf("%s -D %s: %w: %s", tool, strings.Join(rule, " "), err, strings.TrimSpace(string(out)))
		}
	}
}

// errListedRules marks rules that are left in place because only their shape
// says they are tenant rules.
var errListedRules = errors.New("rules left in place")

// reportListed fails with errListedRules if the chain lists rules of a tenant
// rule's shape. Once the group is deleted, -S prints only a number for it, and
// that number may be another group's, so such a rule is the operator's to
// judge and is never deleted here.
func (d tenantDefault) reportListed(tool string) error {
	listing, err := d.run(tool, "-w", strconv.Itoa(DefaultXtablesWait), "-S", "OUTPUT")
	if err != nil {
		return fmt.Errorf("%s -S OUTPUT: %w", tool, err)
	}
	var found strings.Builder
	for _, line := range strings.Split(string(listing), "\n") {
		if listsTenantRule(line) {
			fmt.Fprintf(&found, "\n  %s %s", tool, strings.TrimSpace(line))
		}
	}
	if found.Len() == 0 {
		return nil
	}
	return fmt.Errorf("%w: group %s does not exist, so these %s rules may be the tenant block's or another group's; "+
		"check each --gid-owner and remove the tenant block's by hand (the same command with -D instead of -A). "+
		"Setting up a tenant account creates the group again, and a later --disable that succeeds does not show they are gone:%s",
		errListedRules, TenantGroup, tool, found.String())
}

func (d tenantDefault) enable() error {
	if err := os.Remove(d.optOutPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", d.optOutPath, err)
	}
	return nil
}
