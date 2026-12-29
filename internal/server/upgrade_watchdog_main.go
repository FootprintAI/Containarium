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

// watchdogUnits are the names the daemon's service can have, in the order an
// upgrade tries to restart them.
var watchdogUnits = []string{"containarium.service", "containarium-daemon.service"}

const watchdogSystemctlTimeout = 5 * time.Second

// watchdogMainProcess reports what the daemon's service runs. The error is
// the reason for mainUnknown. A var so tests can stand in for systemd.
var watchdogMainProcess = func(binaryPath string) (watchdogMain, error) {
	ctx, cancel := context.WithTimeout(context.Background(), watchdogSystemctlTimeout)
	defer cancel()
	found := unitState{}
	for _, name := range watchdogUnits {
		out, err := exec.CommandContext(ctx, "systemctl", "show", // #nosec G204 -- constant arguments
			"--property=LoadState", "--property=ActiveState", "--property=MainPID", name).Output()
		if err != nil {
			return mainUnknown, fmt.Errorf("systemctl show %s: %w", name, err)
		}
		st := parseUnitState(string(out))
		if !st.loaded {
			continue
		}
		// A unit with a main process wins over one that is only installed.
		if !found.loaded || (found.pid == 0 && st.pid != 0) {
			found = st
		}
	}
	if !found.loaded {
		return mainUnknown, fmt.Errorf("no unit named %s", strings.Join(watchdogUnits, " or "))
	}
	if found.stopping {
		return mainPrevious, nil // also when only its child processes are left
	}
	if found.pid == 0 {
		return mainNone, nil
	}
	exe := "/proc/" + strconv.Itoa(found.pid) + "/exe"
	switch {
	case sameFile(exe, binaryPath):
		return mainInstalled, nil
	case sameFile(exe, binaryPath+".old"):
		return mainPrevious, nil
	}
	return mainUnknown, fmt.Errorf("main process %d runs neither %s nor the binary it replaced", found.pid, binaryPath)
}

type unitState struct {
	loaded   bool
	stopping bool
	pid      int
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
