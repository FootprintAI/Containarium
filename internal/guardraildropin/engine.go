package guardraildropin

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/footprintai/containarium/internal/toolaccess"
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
