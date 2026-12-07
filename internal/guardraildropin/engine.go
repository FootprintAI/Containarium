package guardraildropin

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// The daemon installs no detection engine (#3952). An engine is the
// operator's: a unit they provide (Options.EngineUnit), listening at
// Options.EngineAddr. With none configured the drop-in passes no --engine,
// the hook denies every tool call, and coverage reports
// NOT_COVERED_ENGINE_NOT_CONFIGURED.
//
// Daemons from #3767 up to #3952 installed a "built-in" engine unit of
// their own. Its command no longer starts. The check flags a box that still
// has the unit and the manager removes it on its own (Manager.retireUnit,
// removeLegacyEngine), with no reinstall; the box's drop-in stays in place,
// failing closed.
const (
	// EngineGroup may open an engine's socket (mode 0660 is what an engine
	// should use). The box user, and the agent's run user
	// (toolaccess.RunUser) when the box has one, are expected in it; the
	// daemon checks that each can open the socket.
	EngineGroup = "guardrail"
	// legacyEngineBuiltin is the retired Options.EngineUnit value that
	// asked the daemon to install the built-in engine. It is now read as
	// "no engine configured".
	legacyEngineBuiltin = "builtin"
	// legacyEngineUnit is the retired built-in engine's unit name.
	legacyEngineUnit = "containarium-guardrail-reference-engine.service"
	// legacyEngineUnitPath is where that unit's file was installed, and
	// legacyTmpUnitPath the temporary name it was written under.
	legacyEngineUnitPath = "/etc/systemd/system/" + legacyEngineUnit
	legacyTmpUnitPath    = "/etc/systemd/system/.containarium-guardrail-reference-engine.tmp"
)

// removeEngineScript stops the unit $1 and removes its file $2 and the
// temporary $3. It succeeds on a box that never had the unit, and on one
// with no systemd. The group, the retired engine's user and the box and run
// users' membership stay: the group is shared with an operator's engine,
// and membership grants nothing but the engine's socket.
const removeEngineScript = `systemctl stop "$1" >/dev/null 2>&1
[ -e "$2" ] || [ -L "$2" ] || [ -e "$3" ] || [ -L "$3" ] || exit 0
systemctl disable "$1" >/dev/null 2>&1
rm -f -- "$2" "$3" || exit 3
systemctl daemon-reload >/dev/null 2>&1
exit 0`

// hookUsers are the users that run the hook in a box: the box user, and
// the agent's run user when the box has one (#3847).
func (c *checker) hookUsers(container, user string) ([]string, error) {
	users := []string{user}
	if user == toolaccess.RunUser {
		return users, nil
	}
	_, code, err := c.run.run(container, "getent", "passwd", toolaccess.RunUser)
	switch {
	case err != nil:
		return nil, err
	case code == 0:
		users = append(users, toolaccess.RunUser)
	case code != 2: // 2: no such user
		return nil, fmt.Errorf("getent passwd %s in %q: exit %d", toolaccess.RunUser, container, code)
	}
	return users, nil
}

// socketDenied tests the engine's socket as each hook user and returns the
// first one that cannot open it, or "" when every one can.
func (c *checker) socketDenied(container, user string) (string, error) {
	users, err := c.hookUsers(container, user)
	if err != nil {
		return "", err
	}
	for _, u := range users {
		_, code, err := c.run.run(container, c.socketTest(u)...)
		if err != nil {
			return "", err
		}
		if code != 0 {
			if u == user {
				return "the box user", nil
			}
			return "the run user " + u, nil
		}
	}
	return "", nil
}

// socketTest is the command that tests the engine's socket as a fresh
// process of user, the way a hook opens it.
func (c *checker) socketTest(user string) []string {
	return []string{"runuser", "-u", user, "--", "test", "-S", c.socket, "-a", "-r", c.socket, "-a", "-w", c.socket}
}

// removeLegacyEngine stops and removes the retired built-in engine's unit,
// if the box has one. It succeeds on a box that never had it.
func (c *checker) removeLegacyEngine(container string) error {
	out, code, err := c.run.script(container, removeEngineScript, legacyEngineUnit, legacyEngineUnitPath, legacyTmpUnitPath)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("remove the retired engine unit in %q: exit %d %s", container, code, strconv.Quote(strings.TrimSpace(out)))
	}
	return nil
}

// A tenant's engine can run once on the host and reach each of the tenant's
// boxes through a proxy socket (#4065), instead of one engine process inside
// every box. Options.EngineHostSocket names where those host sockets are:
// an absolute path with one "{tenant}", for example
// /run/containarium-engines/{tenant}.sock. Per box the daemon attaches an
// Incus proxy device that listens at HostEngineBoxSocket inside the box and
// forwards to the tenant's host socket. The hook is pointed at that box path,
// so it still only ever opens a unix socket inside its own box.
//
// What names the caller is the box: it sees only its own tenant's socket,
// because the daemon, from outside the box, chose which host socket to attach
// from the box's tenant label. No claim in a request is trusted.
const (
	// EngineDeviceName is the name of the proxy device the daemon manages in a
	// box.
	EngineDeviceName = "guardrail-engine"
	// HostEngineBoxSocket is where the proxy listens inside the box. It is on
	// the box's disk, not under /run: /run is a tmpfs the box's init mounts at
	// boot, which would hide a socket created before it, as a proxy device is.
	HostEngineBoxSocket = "/usr/local/lib/containarium-guardrail-engine/engine.sock"
)

// tenantName is what a tenant may be called for it to become part of a host
// path: letters, digits, dot, dash and underscore, not starting with a dot,
// at most 64 bytes.
var tenantName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

// tenantEngineSocket returns the host socket of tenant's engine under
// template, which must be an absolute, clean path holding "{tenant}" once. The
// tenant name comes from a label, so it is checked before it is spliced into a
// path: an unsafe name is refused, never cleaned.
func tenantEngineSocket(template, tenant string) (string, error) {
	if err := checkHostSocketTemplate(template); err != nil {
		return "", err
	}
	if !tenantName.MatchString(tenant) || strings.Contains(tenant, "..") {
		return "", fmt.Errorf("tenant %q cannot name an engine socket: want 1 to 64 letters, digits, dots, dashes or underscores, not starting with a dot", tenant)
	}
	return strings.Replace(template, "{tenant}", tenant, 1), nil
}

// checkHostSocketTemplate refuses a template that is not an absolute clean
// path with exactly one "{tenant}".
func checkHostSocketTemplate(template string) error {
	switch {
	case !strings.HasPrefix(template, "/"):
		return fmt.Errorf("engine host socket %q: want an absolute path", template)
	case strings.Count(template, "{tenant}") != 1:
		return fmt.Errorf("engine host socket %q: want exactly one {tenant}", template)
	case path.Clean(template) != template:
		return fmt.Errorf("engine host socket %q: want a clean path with no .. or repeated slashes", template)
	}
	return nil
}

// hostSocketOK reports why path is not a usable tenant engine socket on the
// host, or nil. It must be a socket (not a link, so a tenant cannot be
// pointed at another path) owned by root.
func hostSocketOK(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a unix socket", p)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", p)
	}
	return nil
}

// engineDevices is what the daemon needs from the Incus client to attach a
// tenant's engine to a box. *incus.Client satisfies it.
type engineDevices interface {
	EnsureProxyDevice(container, name string, want incus.ProxyDevice) error
	RemoveDevice(container, name string) error
}
