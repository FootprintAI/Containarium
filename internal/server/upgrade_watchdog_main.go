package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// watchdogMain is what the daemon's service is running, seen from the
// upgrade watchdog.
type watchdogMain int

const (
	// mainUnknown: it cannot be told, for example without systemctl, or with
	// a wrapper script as the main process.
	mainUnknown watchdogMain = iota
	// mainPrevious: the replaced daemon is still running or being stopped. It
	// can go on answering /health for as long as systemd lets it stop.
	mainPrevious
	// mainNone: the previous daemon is gone and nothing runs, for example
	// between two attempts of a daemon that crashes on start.
	mainNone
	// mainInstalled: the main process executes the binary now installed.
	mainInstalled
)

// watchdogLook is the daemon's service at one moment.
type watchdogLook struct {
	main watchdogMain
	// pid is the main process if it is a daemon known by its binary, else 0.
	pid int
	// stopping: systemd is stopping the service, or waiting for what a main
	// process that has already exited left behind.
	stopping bool
	// invocation identifies one start of the service. systemd gives each
	// start, also an automatic one after a crash, a new ID.
	invocation string
	// restarts counts the restarts systemd made by itself, because the daemon
	// had exited. A requested start, like the one of an upgrade, sets it to 0.
	restarts int
}

// watchdogView turns successive looks into what they say about the upgrade.
// One look cannot tell whose end it sees when the service is stopping: the
// previous daemon's, or that of a new one that crashed.
type watchdogView struct {
	previous string // invocation of the previous daemon, "" if not seen
	gone     bool   // the previous daemon has ended; it does not come back
}

func (v *watchdogView) see(l watchdogLook) watchdogMain {
	switch l.main {
	case mainInstalled:
		v.gone = true
		return mainInstalled
	case mainPrevious:
		if v.gone {
			return mainNone
		}
		v.previous = l.invocation
		return mainPrevious
	case mainNone:
		if !l.stopping {
			v.gone = true
		}
	case mainUnknown:
	}
	if v.previous == "" && !v.gone {
		// The watchdog starts before the restart, so this is the previous
		// daemon even if its executable does not show it.
		v.previous = l.invocation
	}
	// The change of invocation shows the end of the previous daemon also when
	// no look fell between that and the new one's start.
	if v.previous != "" && l.invocation != "" && l.invocation != v.previous {
		v.gone = true
	}
	if l.stopping && !v.gone {
		return mainPrevious
	}
	return l.main
}

// watchdogUnits are the names the daemon's service can have, in the order an
// upgrade tries to restart them.
var watchdogUnits = []string{"containarium.service", "containarium-daemon.service"}

const watchdogSystemctlTimeout = 5 * time.Second

// watchdogMainProcess looks at the daemon's service. The error is the reason
// for mainUnknown. A var so tests can stand in for systemd.
var watchdogMainProcess = func(binaryPath string) (watchdogLook, error) {
	ctx, cancel := context.WithTimeout(context.Background(), watchdogSystemctlTimeout)
	defer cancel()
	found := unitState{}
	for _, name := range watchdogUnits {
		out, err := exec.CommandContext(ctx, "systemctl", "show", // #nosec G204 -- constant arguments
			"--property=LoadState", "--property=ActiveState", "--property=MainPID", "--property=InvocationID", "--property=NRestarts", name).Output()
		if err != nil {
			return watchdogLook{}, fmt.Errorf("systemctl show %q: %w", name, err)
		}
		st := parseUnitState(string(out))
		if !st.loaded {
			continue
		}
		// A unit with a main process, or still being stopped, wins over one
		// that is only installed.
		if !found.loaded || (found.pid == 0 && (st.pid != 0 || (st.stopping && !found.stopping))) {
			found = st
		}
	}
	if !found.loaded {
		return watchdogLook{}, fmt.Errorf("no unit named %q", watchdogUnits)
	}
	look := watchdogLook{stopping: found.stopping, invocation: found.invocation, restarts: found.restarts}
	if found.pid == 0 {
		look.main = mainNone
		return look, nil
	}
	exe := "/proc/" + strconv.Itoa(found.pid) + "/exe"
	switch {
	case sameFile(exe, binaryPath):
		look.main, look.pid = mainInstalled, found.pid
		return look, nil
	case sameFile(exe, binaryPath+".old"):
		look.main, look.pid = mainPrevious, found.pid
		return look, nil
	}
	return look, fmt.Errorf("main process %d runs neither %q nor the binary it replaced", found.pid, binaryPath)
}

type unitState struct {
	loaded     bool
	stopping   bool
	pid        int
	invocation string
	restarts   int
}

func parseUnitState(show string) unitState {
	var st unitState
	for _, line := range strings.Split(show, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "LoadState":
			st.loaded = v == "loaded"
		case "ActiveState":
			st.stopping = v == "deactivating"
		case "MainPID":
			st.pid, _ = strconv.Atoi(v)
		case "InvocationID":
			st.invocation = v
		case "NRestarts":
			st.restarts, _ = strconv.Atoi(v)
		}
	}
	return st
}

func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}
