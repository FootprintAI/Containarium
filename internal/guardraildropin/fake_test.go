package guardraildropin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/pkg/core/incus"
)

const fakeClientPath = "/home/alice/.local/bin/claude"

// operatorUnit is an engine unit the operator provides; the daemon installs
// none. The tests written for #3762 run in this mode.
const operatorUnit = "containarium-engine.service"

var operatorEngine = Options{EngineUnit: operatorUnit}

// smokeRun is one run of the drop-in's PreToolUse command line.
type smokeRun struct {
	event, bin string
	args       []string
}

// fakeBox is an in-memory box: a file map plus answers for the commands the
// package runs as root. It models just enough of a filesystem (file type,
// owner, mode, the three directories) to drive the checks. No real host.
type fakeBox struct {
	mu    sync.Mutex
	files map[string][]byte
	// meta overrides what stat says about a path ("symbolic link|0|777").
	meta map[string]string
	// kinds overrides find's type letter for a managed file ("l", "p").
	kinds        map[string]string
	dirs         map[string]bool
	engineActive bool
	socketDenied bool // the box user cannot reach the engine socket
	smokeBroken  bool // the hook binary does not run in this box
	// helpLacks is an event the hook binary does not know.
	helpLacks string
	// hookRejects: flags the hook binary does not know (a pinned copy older
	// than the daemon). hookExit is its exit status for an accepted run.
	hookRejects []string
	hookExit    int
	// hookAllows: the hook binary answers the smoke event with an empty
	// answer (allow) even with no engine, as a build from before the
	// built-in rules were removed does. Otherwise, run with no --engine,
	// it denies, as the current build does.
	hookAllows bool
	// smokeErr: the exec of the drop-in's PreToolUse smoke run fails.
	smokeErr  error
	smokeRuns []smokeRun
	// legacyRunning: the retired built-in engine's unit is running (a box
	// installed before #3952). removeLegacyFails makes its removal fail.
	legacyRunning     bool
	removeLegacyFails bool
	// traceSwitchFails: the trace switch file cannot be written or removed.
	traceSwitchFails bool
	// runUser: the agent's run user (toolaccess.RunUser) exists in the box,
	// and runUserDenied: it cannot open the engine socket (#3847).
	runUser       bool
	runUserDenied bool
	ps            string
	psErr         error             // when set, the process listing fails
	stampExit     int               // when set, the stamp script's exit status
	stampErr      error             // when set, reading a hook stamp fails
	systemctlErr  error             // when set, the engine is-active check fails
	socketErr     error             // when set, the engine socket test fails
	stamps        map[string]string // pid -> stamp mtime (epoch seconds)
	noEnviron     bool              // a client process's environment cannot be read
	psArgs        [][]string        // the argv of each ps run
	claudeStat    string            // "" = no client installed
	version       string
	versionCalls  int
	execErr       error
	exitCode      int // when non-zero, every command exits with it
	// hang blocks the managed-file listing for a container until closed;
	// entered is closed when the first such call arrives.
	hang    map[string]chan struct{}
	entered chan struct{}
	once    sync.Once
	// onWrite runs before a file write lands.
	onWrite func(path string)
	log     []string // "exec cat", "write <path>", "mv <dst>", ...
}

func newFakeBox() *fakeBox {
	return &fakeBox{files: map[string][]byte{}, meta: map[string]string{}, kinds: map[string]string{}, dirs: map[string]bool{},
		stamps: map[string]string{}, hang: map[string]chan struct{}{}, entered: make(chan struct{}),
		engineActive: true, claudeStat: "11:1700000000:200", version: "2.1.326 (Claude Code)"}
}

func (f *fakeBox) ExecWithExitCode(container string, c []string) (string, string, int, error) {
	if len(c) < 5 || c[0] != "timeout" || c[1] != "-k" {
		return "", "", 127, fmt.Errorf("command not run under timeout: %v", c)
	}
	c = c[4:]
	if c[0] == "find" {
		f.mu.Lock()
		ch := f.hang[container]
		f.mu.Unlock()
		if ch != nil {
			f.once.Do(func() { close(f.entered) })
			<-ch
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	last := c[len(c)-1]
	f.log = append(f.log, "exec "+c[0]+" "+last)
	if f.execErr != nil {
		return "", "", -1, f.execErr
	}
	if f.exitCode != 0 {
		return "", "", f.exitCode, nil
	}
	if c[0] == "sh" {
		return f.script(c[2], c[4:])
	}
	switch c[0] {
	case "head":
		b, ok := f.files[last]
		if !ok {
			return "", "No such file", 1, nil
		}
		n, err := strconv.Atoi(c[2])
		if err != nil {
			return "", "bad byte count", 1, nil
		}
		if len(b) > n {
			b = b[:n]
		}
		return string(b), "", 0, nil
	case "find":
		var paths []string
		for p := range f.files {
			if strings.HasPrefix(p, c[1]+"/") && strings.HasSuffix(p, ".json") {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		var out strings.Builder
		for _, p := range paths {
			kind := f.kinds[p]
			if kind == "" {
				kind = "f"
			}
			fmt.Fprintf(&out, "%s\t%d\t%s\x00", kind, len(f.files[p]), p)
		}
		return out.String(), "", 0, nil
	case "sha256sum":
		b, ok := f.files[last]
		if !ok {
			return "", "No such file", 1, nil
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:]) + "  " + last + "\n", "", 0, nil
	case "mkdir":
		// The shared-engine mode creates the box-side socket directory.
		f.log = append(f.log, "mkdir "+last)
		return "", "", 0, nil
	case "systemctl":
		f.log = append(f.log, "systemctl "+c[1])
		switch c[1] {
		case "is-active":
			if f.systemctlErr != nil && last != legacyEngineUnit {
				return "", "", 0, f.systemctlErr
			}
			active := f.engineActive
			if last == legacyEngineUnit {
				active = f.legacyRunning
			}
			if active {
				return "", "", 0, nil
			}
			return "", "", 3, nil
		}
		return "", "", 0, nil
	case "runuser":
		return f.asUser(c[2], c[4:])
	case "getent":
		if c[1] == "passwd" && c[2] == toolaccess.RunUser && f.runUser {
			return toolaccess.RunUser + ":x:1002:1002::/home/" + toolaccess.RunUser + ":/bin/bash\n", "", 0, nil
		}
		return "", "", 2, nil
	case "ps":
		f.psArgs = append(f.psArgs, slices.Clone(c))
		if f.psErr != nil {
			return "", "", 0, f.psErr
		}
		return f.ps, "", 0, nil
	case "mv":
		src, dst := c[len(c)-2], last
		b, ok := f.files[src]
		if !ok {
			return "", "No such file", 1, nil
		}
		f.files[dst] = b
		delete(f.files, src)
		delete(f.meta, dst) // a rename replaces a link, it does not follow it
		f.log = append(f.log, "mv "+dst)
		return "", "", 0, nil
	case "rm":
		targets := c[1:]
		for i, a := range c {
			if a == "--" {
				targets = c[i+1:]
			}
		}
		for _, target := range targets {
			for p := range f.files {
				if p == target || strings.HasPrefix(p, target+"/") {
					delete(f.files, p)
				}
			}
			delete(f.dirs, target)
		}
		return "", "", 0, nil
	}
	return "", "unexpected command " + c[0], 127, nil
}

// asUser answers a command run as user: c is what follows "--".
// ExecWithStdin: nothing in the install and coverage tests reads stdin;
// redactBox scripts it (redact_test.go).
func (f *fakeBox) ExecWithStdin(string, []string, []byte) (string, string, int, error) {
	return "", "", 127, errors.New("fakeBox: no command reads stdin")
}

func (f *fakeBox) asUser(user string, c []string) (string, string, int, error) {
	if c[0] == "test" {
		f.log = append(f.log, "socket-test "+user)
		if f.socketErr != nil {
			return "", "", 0, f.socketErr
		}
		if user == toolaccess.RunUser && f.runUserDenied {
			return "", "", 1, nil
		}
		if f.socketDenied {
			return "", "", 1, nil
		}
		return "", "", 0, nil
	}
	// sh -c smokeRunScript sh <event> <binary> args...: the drop-in's own
	// PreToolUse command line (#3856).
	if c[0] == "sh" && len(c) > 6 && c[2] == smokeRunScript {
		run := smokeRun{event: c[4], bin: c[5], args: append([]string(nil), c[6:]...)}
		f.smokeRuns = append(f.smokeRuns, run)
		if f.smokeErr != nil {
			return "", "", 0, f.smokeErr
		}
		if _, ok := f.files[run.bin]; !ok || f.smokeBroken {
			return "", "", 126, nil
		}
		// A binary that predates a flag fails the way the real one does:
		// exit 2 and the flag error, which the script folds into stdout.
		for _, a := range run.args {
			for _, bad := range f.hookRejects {
				if strings.HasPrefix(a, bad) {
					return "containarium guardrail hook: unknown flag: " + bad + "\n", "", 2, nil
				}
			}
		}
		if f.hookExit == 0 && !f.hookAllows && !slices.Contains(run.args, "--engine") {
			return `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Guardrail: guardrails are not configured"}}` + "\n", "", 0, nil
		}
		return "", "", f.hookExit, nil
	}
	// env -i VAR=... <binary> args...
	i := 2
	for i < len(c) && strings.Contains(c[i], "=") {
		i++
	}
	bin, args := c[i], strings.Join(c[i+1:], " ")
	switch args {
	case "guardrail hook --help":
		if _, ok := f.files[bin]; !ok || f.smokeBroken {
			return "", "cannot execute", 126, nil
		}
		return "Usage:\n  containarium guardrail hook <event> [flags]\n" + strings.ReplaceAll(strings.Join(HookEvents, "\n"), f.helpLacks, ""), "", 0, nil
	case "--version":
		f.versionCalls++
		return f.version + "\n", "", 0, nil
	}
	return "", "unexpected user command", 127, nil
}

func (f *fakeBox) script(script string, args []string) (string, string, int, error) {
	switch script {
	case statScript:
		var out strings.Builder
		for _, p := range args {
			switch _, isFile := f.files[p]; {
			case f.meta[p] != "":
				out.WriteString(f.meta[p] + "\n")
			case isFile:
				out.WriteString("regular file|0|644\n")
			case f.dirs[p]:
				out.WriteString("directory|0|755\n")
			default:
				out.WriteString("missing\n")
			}
		}
		return out.String(), "", 0, nil
	case prepareDirsScript:
		for _, d := range args {
			if m := f.meta[d]; m != "" && m != "directory|0|755" {
				return d + " is a symlink\n", "", 3, nil
			}
			f.dirs[d] = true
		}
		return "", "", 0, nil
	case removeEngineScript:
		f.log = append(f.log, "remove-engine "+args[0])
		if f.removeLegacyFails {
			return "cannot remove\n", "", 3, nil
		}
		delete(f.files, legacyEngineUnitPath)
		delete(f.files, legacyTmpUnitPath)
		f.legacyRunning = false
		return "", "", 0, nil
	case traceSwitchScript:
		f.log = append(f.log, "trace-switch "+args[1])
		if f.traceSwitchFails {
			return "read-only file system\n", "", 1, nil
		}
		if args[1] == "on" {
			f.files[args[0]] = nil
		} else {
			delete(f.files, args[0])
		}
		return "", "", 0, nil
	case findClientScript:
		if f.claudeStat == "" {
			return "", "", 1, nil
		}
		return f.claudeStat + "\n" + fakeClientPath + "\n/home/alice\n", "", 0, nil
	case stampMTimeScript:
		if f.stampExit != 0 {
			return "", "", f.stampExit, nil
		}
		if f.noEnviron {
			return "", "", stampUnreadableExit, nil
		}
		if f.stampErr != nil {
			return "", "", 0, f.stampErr
		}
		if m, ok := f.stamps[args[0]]; ok {
			return m + "\n", "", 0, nil
		}
		return "", "No such file", 1, nil
	}
	return "", "unexpected script", 127, nil
}

func (f *fakeBox) WriteFile(_ string, path string, content []byte, _ string) error {
	if f.onWrite != nil {
		f.onWrite(path)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "write "+path)
	f.files[path] = append([]byte(nil), content...)
	return nil
}

func (f *fakeBox) PushFile(c, path string, content io.ReadSeeker, mode string) error {
	b, err := io.ReadAll(content)
	if err != nil {
		return err
	}
	return f.WriteFile(c, path, b, mode)
}

func (f *fakeBox) has(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.files[path]
	return ok
}

func (f *fakeBox) fileCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.files)
}

func (f *fakeBox) logged(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, l := range f.log {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// fakeInstances is the daemon's instance list and config writes.
type fakeInstances struct {
	mu     sync.Mutex
	boxes  map[string]*incus.ContainerInfo
	config map[string]string // container -> installed marker
	writes []string          // every config write, "set <name> <key>=<v>" / "unset <name> <key>"
	// proxies is the engine proxy device each container has (EnsureProxyDevice);
	// devOps logs every device call, "ensure <name> <dev>" / "remove <name> <dev>".
	proxies map[string]incus.ProxyDevice
	devOps  []string
	devErr  error // when set, EnsureProxyDevice fails
	// rmDevErr, when set, makes RemoveDevice fail; onEnsure runs inside
	// EnsureProxyDevice (to simulate something else happening during a pass).
	rmDevErr error
	onEnsure func()
}

// ensures counts the engine-device attaches.
func (f *fakeInstances) ensures() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, op := range f.devOps {
		if strings.HasPrefix(op, "ensure ") {
			n++
		}
	}
	return n
}

func (f *fakeInstances) EnsureProxyDevice(name, dev string, want incus.ProxyDevice) error {
	f.mu.Lock()
	f.devOps = append(f.devOps, "ensure "+name+" "+dev)
	cb := f.onEnsure
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.devErr != nil {
		return f.devErr
	}
	if f.proxies == nil {
		f.proxies = map[string]incus.ProxyDevice{}
	}
	f.proxies[name] = want
	return nil
}

func (f *fakeInstances) RemoveDevice(name, dev string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devOps = append(f.devOps, "remove "+name+" "+dev)
	if f.rmDevErr != nil {
		return f.rmDevErr
	}
	delete(f.proxies, name)
	return nil
}

func (f *fakeInstances) ListContainers() ([]incus.ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []incus.ContainerInfo
	for _, b := range f.boxes {
		out = append(out, *b)
	}
	return out, nil
}

func (f *fakeInstances) GetRawInstance(name string) (map[string]string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.boxes[name]
	if !ok {
		return nil, "", errors.New("not found")
	}
	return map[string]string{incus.GuardrailHookKey: string(b.GuardrailHook), incus.GuardrailHookInstalledKey: f.config[name], incus.TenantLabelKey: b.Tenant,
		incus.TraceModeKey: string(b.TraceMode)}, "", nil
}

func (f *fakeInstances) SetConfig(name, key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, "set "+name+" "+key+"="+value)
	switch key {
	case incus.GuardrailHookKey:
		f.boxes[name].GuardrailHook = incus.GuardrailHookSwitch(value)
	case incus.TraceModeKey:
		f.boxes[name].TraceMode = incus.TraceModeSwitch(value)
	case incus.GuardrailHookInstalledKey:
		if f.config == nil {
			f.config = map[string]string{}
		}
		f.config[name] = value
	}
	return nil
}

func (f *fakeInstances) UnsetConfig(name, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, "unset "+name+" "+key)
	switch key {
	case incus.GuardrailHookKey:
		f.boxes[name].GuardrailHook = incus.GuardrailHookOff
	case incus.TraceModeKey:
		f.boxes[name].TraceMode = incus.TraceModeOff
	case incus.GuardrailHookInstalledKey:
		delete(f.config, name)
	}
	return nil
}

func (f *fakeInstances) sw(name string) incus.GuardrailHookSwitch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.boxes[name].GuardrailHook
}

func (f *fakeInstances) set(name string, fn func(*incus.ContainerInfo)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.boxes[name])
}

type nopSeekCloser struct{ io.ReadSeeker }

func (nopSeekCloser) Close() error { return nil }

// bytesBinary is a hook binary held in memory, standing in for the file on
// the daemon's host.
func bytesBinary(b []byte) openBinary {
	return func() (io.ReadSeekCloser, error) { return nopSeekCloser{strings.NewReader(string(b))}, nil }
}
