package container

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

const (
	testRuntimePath = "/usr/local/bin/containarium-runtime"
	testDaemonJSON  = "/etc/docker/daemon.json"
	configuredJSON  = `{"default-runtime":"containarium","runtimes":{"containarium":{"path":"/usr/local/bin/containarium-runtime"}}}`
	testProbeSuffix = "/usr/bin/docker info --format {{json .}}"
)

type fakeUnit string

const (
	unitActive   fakeUnit = "active"
	unitInactive fakeUnit = "inactive"
	unitFailed   fakeUnit = "failed"
)

// dockerBoxBackend is one running box with Docker installed. It records the
// commands run in it and models what matters to the startup upgrade: the
// files on disk, the instance config, and what the *running* Docker daemon
// has loaded, which is only refreshed from daemon.json by a successful
// restart.
//
// It behaves like the real incus client (#4162): Exec returns an
// *incus.ExitError for a command that runs and exits non-zero,
// ExecWithExitCode reports the status with a nil error, and a command the
// fake does not know is a transport error, so a probe that goes through the
// wrong call shows up as a failure rather than a silent pass.
type dockerBoxBackend struct {
	incus.Backend
	files     map[string]string
	modes     map[string]string // the mode each file was written with
	config    map[string]string // the instance config
	hasDocker bool
	hasJQ     bool
	unit      fakeUnit
	loaded    string // the daemon.json the running daemon was started with

	mute          bool          // the unit is active but `docker info` does not answer
	hang          chan struct{} // when set, `docker info` blocks until it is closed
	ignoresConfig bool          // a restart succeeds, but the daemon still runs without our runtime
	restartFails  bool          // `systemctl restart docker` exits non-zero, leaving the daemon as it was
	failPrefix    string        // an Exec whose command line starts with this exits non-zero
	readErr       error         // fails reads of daemon.json

	restarts, installs int
	writes             []string
	restarted          chan<- struct{} // when set, signalled after each successful restart
}

func newUnconfiguredBox() *dockerBoxBackend {
	return &dockerBoxBackend{
		files:     map[string]string{},
		modes:     map[string]string{},
		config:    map[string]string{},
		hasDocker: true,
		unit:      unitActive,
	}
}

func newConfiguredBox() *dockerBoxBackend {
	b := newUnconfiguredBox()
	b.files[testRuntimePath], b.modes[testRuntimePath] = ociRuntimeScript(), "0755"
	b.files[testDaemonJSON], b.modes[testDaemonJSON] = configuredJSON, "0644"
	b.hasJQ, b.loaded = true, configuredJSON
	return b
}

func (b *dockerBoxBackend) ListContainers() ([]incus.ContainerInfo, error) {
	return []incus.ContainerInfo{{Name: "box", State: "Running"}}, nil
}

func (b *dockerBoxBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	return &incus.ContainerInfo{Name: name, State: "Running"}, nil
}

func (b *dockerBoxBackend) executable(path string) bool {
	switch path {
	case "/usr/bin/docker":
		return b.hasDocker
	case "/usr/bin/podman":
		return false
	}
	_, ok := b.files[path]
	mode := b.modes[path]
	return ok && mode != "" && strings.ContainsAny(mode[len(mode)-1:], "1357")
}

func (b *dockerBoxBackend) Exec(_ string, cmd []string) error {
	line := strings.Join(cmd, " ")
	if b.failPrefix != "" && strings.HasPrefix(line, b.failPrefix) {
		return &incus.ExitError{Code: 1}
	}
	switch {
	case strings.HasPrefix(line, "apt-get install ") || strings.HasPrefix(line, "dnf install "):
		b.installs++
		b.hasJQ = true
	case line == "systemctl restart docker":
		b.restarts++
		if b.restartFails {
			return &incus.ExitError{Code: 1}
		}
		b.unit, b.mute = unitActive, false
		if !b.ignoresConfig {
			b.loaded = b.files[testDaemonJSON]
		}
		if b.restarted != nil {
			b.restarted <- struct{}{}
		}
	case strings.HasPrefix(line, "mkdir -p "):
	case cmd[0] == "mv":
		src, dst := cmd[len(cmd)-2], cmd[len(cmd)-1]
		b.files[dst], b.modes[dst] = b.files[src], b.modes[src]
		delete(b.files, src)
		b.writes = append(b.writes, dst)
	default:
		return errors.New("unexpected Exec: " + line)
	}
	return nil
}

func (b *dockerBoxBackend) ExecWithExitCode(_ string, cmd []string) (string, string, int, error) {
	var ok bool
	switch line := strings.Join(cmd, " "); {
	case line == "sh -c command -v jq":
		ok = b.hasJQ
	case line == "test -e "+testDaemonJSON:
		_, ok = b.files[testDaemonJSON]
	case line == "systemctl is-failed --quiet docker":
		ok = b.unit == unitFailed
	case len(cmd) == 3 && cmd[0] == "test" && cmd[1] == "-x":
		ok = b.executable(cmd[2])
	default:
		return "", "", -1, errors.New("unexpected ExecWithExitCode: " + line)
	}
	if !ok {
		return "", "", 1, nil
	}
	return "", "", 0, nil
}

func (b *dockerBoxBackend) ExecWithOutput(_ string, cmd []string) (string, string, error) {
	line := strings.Join(cmd, " ")
	if cmd[0] != "timeout" || !strings.HasSuffix(line, " "+testProbeSuffix) {
		return "", "", errors.New("unexpected ExecWithOutput: " + line)
	}
	if b.hang != nil {
		<-b.hang
		return "", "", &incus.ExitError{Code: 124} // what `timeout` exits with
	}
	if b.unit != unitActive || b.mute {
		// Some CLI versions exit 0 here, with no server fields.
		return `{"ServerErrors":["Cannot connect to the Docker daemon"]}`, "", nil
	}
	var cfg struct {
		DefaultRuntime string                       `json:"default-runtime"`
		Runtimes       map[string]map[string]string `json:"runtimes"`
	}
	if b.loaded != "" {
		if err := json.Unmarshal([]byte(b.loaded), &cfg); err != nil {
			return "", "", err
		}
	}
	if cfg.DefaultRuntime == "" {
		cfg.DefaultRuntime = "runc"
	}
	out, err := json.Marshal(map[string]any{"DefaultRuntime": cfg.DefaultRuntime, "Runtimes": cfg.Runtimes})
	return string(out), "", err
}

func (b *dockerBoxBackend) ReadFile(_, path string) ([]byte, error) {
	if path == testDaemonJSON && b.readErr != nil {
		return nil, b.readErr
	}
	content, ok := b.files[path]
	if !ok {
		return nil, errors.New("not found")
	}
	return []byte(content), nil
}

func (b *dockerBoxBackend) WriteFile(_, path string, content []byte, mode string) error {
	b.files[path], b.modes[path] = string(content), mode
	// The CLI wrapper is rewritten on every start; it restarts nothing.
	if path != "/usr/local/bin/docker" {
		b.writes = append(b.writes, path)
	}
	return nil
}

func (b *dockerBoxBackend) GetRawInstance(string) (map[string]string, string, error) {
	cfg := make(map[string]string, len(b.config))
	for k, v := range b.config {
		cfg[k] = v
	}
	return cfg, "", nil
}

func (b *dockerBoxBackend) SetConfig(_, key, value string) error {
	b.config[key] = value
	return nil
}

func (b *dockerBoxBackend) UnsetConfig(_, key string) error {
	delete(b.config, key)
	return nil
}

// fleetBackend is several boxes on one backend, each a dockerBoxBackend.
type fleetBackend struct {
	incus.Backend
	boxes map[string]*dockerBoxBackend
}

func (f *fleetBackend) ListContainers() ([]incus.ContainerInfo, error) {
	var out []incus.ContainerInfo
	for name := range f.boxes {
		out = append(out, incus.ContainerInfo{Name: name, State: "Running"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *fleetBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	return f.boxes[name].GetContainer(name)
}
func (f *fleetBackend) Exec(name string, cmd []string) error { return f.boxes[name].Exec(name, cmd) }
func (f *fleetBackend) ExecWithExitCode(name string, cmd []string) (string, string, int, error) {
	return f.boxes[name].ExecWithExitCode(name, cmd)
}
func (f *fleetBackend) ExecWithOutput(name string, cmd []string) (string, string, error) {
	return f.boxes[name].ExecWithOutput(name, cmd)
}
func (f *fleetBackend) ReadFile(name, path string) ([]byte, error) {
	return f.boxes[name].ReadFile(name, path)
}
func (f *fleetBackend) WriteFile(name, path string, content []byte, mode string) error {
	return f.boxes[name].WriteFile(name, path, content, mode)
}
func (f *fleetBackend) GetRawInstance(name string) (map[string]string, string, error) {
	return f.boxes[name].GetRawInstance(name)
}
func (f *fleetBackend) SetConfig(name, key, value string) error {
	return f.boxes[name].SetConfig(name, key, value)
}
func (f *fleetBackend) UnsetConfig(name, key string) error {
	return f.boxes[name].UnsetConfig(name, key)
}

func daemonStart(t *testing.T, b *dockerBoxBackend) {
	t.Helper()
	b.restarts, b.installs, b.writes = 0, 0, nil
	if _, err := NewWithBackend(b).UpgradeCgroupWrappers(); err != nil {
		t.Fatalf("UpgradeCgroupWrappers: %v", err)
	}
}

func wantCounts(t *testing.T, b *dockerBoxBackend, restarts, installs int) {
	t.Helper()
	if b.restarts != restarts {
		t.Errorf("docker restarts = %d, want %d", b.restarts, restarts)
	}
	if b.installs != installs {
		t.Errorf("package installs = %d, want %d", b.installs, installs)
	}
}

// stampOf reads the box's restart stamp from its instance config.
func stampOf(t *testing.T, b *dockerBoxBackend) (dockerRestartStamp, bool) {
	t.Helper()
	raw, ok := b.config[dockerRestartStampKey]
	if !ok {
		return dockerRestartStamp{}, false
	}
	var s dockerRestartStamp
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatalf("stamp %q is not a dockerRestartStamp: %v", raw, err)
	}
	return s, true
}

func setStamp(t *testing.T, b *dockerBoxBackend, s dockerRestartStamp) {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	b.config[dockerRestartStampKey] = string(raw)
}

// shortProbe makes the startup probe give up after d for one test.
func shortProbe(t *testing.T, d time.Duration) {
	t.Helper()
	prev := dockerProbeDeadline
	dockerProbeDeadline = d
	t.Cleanup(func() { dockerProbeDeadline = prev })
}

// #4068: a daemon start must leave an already-configured box alone.
func TestUpgradeCgroupWrappers_ConfiguredBoxIsLeftAlone(t *testing.T) {
	b := newConfiguredBox()
	daemonStart(t, b)
	wantCounts(t, b, 0, 0)
	if len(b.writes) != 0 {
		t.Errorf("rewrote unchanged files: %v", b.writes)
	}
}

func TestUpgradeCgroupWrappers_ConfiguresABoxOnce(t *testing.T) {
	b := newUnconfiguredBox()
	daemonStart(t, b)
	wantCounts(t, b, 1, 1)
	if b.files[testRuntimePath] != ociRuntimeScript() {
		t.Error("runtime script was not written")
	}
	if b.loaded == "" {
		t.Fatal("docker did not load a daemon.json")
	}

	daemonStart(t, b)
	wantCounts(t, b, 0, 0)
	if len(b.writes) != 0 {
		t.Errorf("rewrote unchanged files: %v", b.writes)
	}
}

func TestUpgradeCgroupWrappers_NoPackageInstallWhenJQPresent(t *testing.T) {
	b := newUnconfiguredBox()
	b.hasJQ = true
	daemonStart(t, b)
	wantCounts(t, b, 1, 0)
}

// The files are on disk after a failed restart, so comparing files alone
// would call the box up to date while Docker still runs the old config. A
// failed restart is not an attempt that loaded anything, so it leaves no
// stamp and the next start tries again.
func TestUpgradeCgroupWrappers_RetriesAfterFailedRestart(t *testing.T) {
	for _, unit := range []fakeUnit{unitActive, unitFailed} {
		t.Run(string(unit), func(t *testing.T) {
			b := newUnconfiguredBox()
			b.restartFails = true
			daemonStart(t, b)
			wantCounts(t, b, 1, 1)
			if _, ok := stampOf(t, b); ok {
				t.Error("a failed restart left a stamp")
			}

			b.restartFails, b.unit = false, unit
			daemonStart(t, b)
			wantCounts(t, b, 1, 0)

			daemonStart(t, b)
			wantCounts(t, b, 0, 0)
		})
	}
}

// Docker runs the script by path for every new container, so a new script
// needs no restart.
func TestUpgradeCgroupWrappers_OutdatedScriptIsReplacedWithoutRestart(t *testing.T) {
	b := newConfiguredBox()
	b.files[testRuntimePath] = "#!/bin/bash\n# older release\n"
	daemonStart(t, b)
	wantCounts(t, b, 0, 0)
	if b.files[testRuntimePath] != ociRuntimeScript() {
		t.Error("outdated runtime script was not replaced")
	}
}

// #4135: `test -x` is a predicate. A script with the right content and the
// wrong mode must be rewritten executable.
func TestUpgradeCgroupWrappers_NonExecutableScriptIsRepaired(t *testing.T) {
	b := newConfiguredBox()
	b.modes[testRuntimePath] = "0644"
	daemonStart(t, b)
	wantCounts(t, b, 0, 0)
	if b.modes[testRuntimePath] != "0755" {
		t.Errorf("runtime script mode = %q, want 0755", b.modes[testRuntimePath])
	}
}

// #4135: the "has Docker" gate reads the exit status, so a box without
// Docker gets no jq, no runtime script and no daemon.json.
func TestUpgradeCgroupWrappers_BoxWithoutDockerIsSkipped(t *testing.T) {
	b := newUnconfiguredBox()
	b.hasDocker = false
	daemonStart(t, b)
	wantCounts(t, b, 0, 0)
	if len(b.writes) != 0 {
		t.Errorf("wrote files in a box without Docker: %v", b.writes)
	}
	if _, ok := b.files["/usr/local/bin/docker"]; ok {
		t.Error("installed a docker CLI wrapper in a box without Docker")
	}
}

// #4135: a failed step is reported, and a daemon.json that was not moved
// into place is not a change that justifies a restart.
func TestInstallDockerOCIRuntime_ReportsAFailedStep(t *testing.T) {
	for name, tc := range map[string]struct {
		box      func() *dockerBoxBackend
		prefix   string
		restarts int
	}{
		"jq install":       {newUnconfiguredBox, "apt-get install ", 0},
		"daemon.json move": {newUnconfiguredBox, "mv ", 0},
		"daemon.json dir":  {newUnconfiguredBox, "mkdir ", 0},
		"docker restart":   {func() *dockerBoxBackend { b := newUnconfiguredBox(); b.restartFails = true; return b }, "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			b := tc.box()
			b.failPrefix = tc.prefix
			if err := NewWithBackend(b).installDockerOCIRuntime("box"); err == nil {
				t.Error("installDockerOCIRuntime returned nil for a step that exited non-zero")
			}
			if b.restarts != tc.restarts {
				t.Errorf("docker restarts = %d, want %d", b.restarts, tc.restarts)
			}
			if _, ok := stampOf(t, b); ok {
				t.Error("a failed install left a stamp")
			}
		})
	}
}

func TestUpgradeCgroupWrappers_DoesNotRestartWhenDockerGivesNoAnswer(t *testing.T) {
	for name, set := range map[string]func(*dockerBoxBackend){
		"stopped in the box": func(b *dockerBoxBackend) { b.unit = unitInactive },
		"running but busy":   func(b *dockerBoxBackend) { b.mute = true },
	} {
		t.Run(name, func(t *testing.T) {
			b := newConfiguredBox()
			set(b)
			daemonStart(t, b)
			wantCounts(t, b, 0, 0)
		})
	}
}

// #4135: a probe that never returns counts as no answer once the deadline
// passes; the start does not wait for it.
func TestUpgradeCgroupWrappers_ProbeTimesOut(t *testing.T) {
	shortProbe(t, 50*time.Millisecond)
	b := newConfiguredBox()
	b.hang = make(chan struct{})
	t.Cleanup(func() { close(b.hang) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := NewWithBackend(b).UpgradeCgroupWrappers(); err != nil {
			t.Errorf("UpgradeCgroupWrappers: %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("UpgradeCgroupWrappers waited for a probe that never answers")
	}
	wantCounts(t, b, 0, 0)
}

// #4135: one box whose Docker never answers does not hold up the others,
// even before its probe deadline.
func TestUpgradeCgroupWrappers_HungBoxDoesNotDelayOthers(t *testing.T) {
	shortProbe(t, time.Minute)
	hung := newConfiguredBox()
	hung.hang = make(chan struct{})
	restarted := make(chan struct{}, 1)
	other := newUnconfiguredBox()
	other.restarted = restarted
	// "a-" sorts first, so a serial sweep would reach it first and block.
	fleet := &fleetBackend{boxes: map[string]*dockerBoxBackend{"a-hung": hung, "b-other": other}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := NewWithBackend(fleet).UpgradeCgroupWrappers(); err != nil {
			t.Errorf("UpgradeCgroupWrappers: %v", err)
		}
	}()
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Error("the other box was not configured while one box's probe hung")
	}
	close(hung.hang)
	<-done
}

// #4135 (Q6 on #4239): a box whose restart succeeds but whose Docker still
// does not report the runtime is restarted once for this runtime version,
// not on every daemon start.
func TestUpgradeCgroupWrappers_NonConvergingBoxIsRestartedOnce(t *testing.T) {
	b := newUnconfiguredBox()
	b.ignoresConfig = true
	daemonStart(t, b)
	wantCounts(t, b, 1, 1)
	s, ok := stampOf(t, b)
	if !ok {
		t.Fatal("no stamp after a successful restart")
	}
	if s.RuntimeVersion != dockerRuntimeVersion {
		t.Errorf("stamp version = %q, want %q", s.RuntimeVersion, dockerRuntimeVersion)
	}
	if s.RestartedAt.IsZero() {
		t.Error("stamp has no restart time")
	}

	for i := 0; i < 2; i++ {
		daemonStart(t, b)
		wantCounts(t, b, 0, 0)
	}
	if err := NewWithBackend(b).installDockerOCIRuntime("box"); err == nil {
		t.Error("a box that did not converge is reported as configured")
	}
}

// A stamp from another runtime version does not hold back the restart this
// release needs.
func TestUpgradeCgroupWrappers_StampFromAnotherVersionAllowsARestart(t *testing.T) {
	b := newUnconfiguredBox()
	setStamp(t, b, dockerRestartStamp{RuntimeVersion: "older", RestartedAt: time.Unix(1, 0).UTC()})
	daemonStart(t, b)
	wantCounts(t, b, 1, 1)
	if s, _ := stampOf(t, b); s.RuntimeVersion != dockerRuntimeVersion {
		t.Errorf("stamp version = %q, want %q", s.RuntimeVersion, dockerRuntimeVersion)
	}
}

// Once Docker reports the runtime, the stamp is cleared, so a later
// regression in that box gets its one restart again.
func TestUpgradeCgroupWrappers_ConvergedBoxClearsTheStamp(t *testing.T) {
	b := newConfiguredBox()
	setStamp(t, b, dockerRestartStamp{RuntimeVersion: dockerRuntimeVersion, RestartedAt: time.Unix(1, 0).UTC()})
	daemonStart(t, b)
	wantCounts(t, b, 0, 0)
	if _, ok := stampOf(t, b); ok {
		t.Error("stamp kept on a box whose Docker reports the runtime")
	}
}

func TestUpgradeCgroupWrappers_KeepsOtherDaemonJSONSettings(t *testing.T) {
	b := newUnconfiguredBox()
	b.files[testDaemonJSON] = `{"log-driver":"journald","max-concurrent-downloads":9007199254740993,` +
		`"runtimes":{"nvidia":{"path":"nvidia-container-runtime"},"containarium":{"runtimeArgs":["--debug"]}}}`
	daemonStart(t, b)
	wantCounts(t, b, 1, 1)

	got := b.files[testDaemonJSON]
	for _, want := range []string{
		`"log-driver": "journald"`,
		`9007199254740993`,
		`"nvidia-container-runtime"`,
		`"--debug"`,
		`"default-runtime": "containarium"`,
		`"path": "` + testRuntimePath + `"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("daemon.json is missing %s:\n%s", want, got)
		}
	}
}

// A daemon.json we cannot read or parse must not be replaced with ours.
func TestUpgradeCgroupWrappers_LeavesAnUnusableDaemonJSON(t *testing.T) {
	for name, set := range map[string]func(*dockerBoxBackend){
		"invalid JSON": func(b *dockerBoxBackend) { b.files[testDaemonJSON] = "{not json" },
		"read fails":   func(b *dockerBoxBackend) { b.readErr = errors.New("transport") },
	} {
		t.Run(name, func(t *testing.T) {
			b := newConfiguredBox()
			set(b)
			before := b.files[testDaemonJSON]
			daemonStart(t, b)
			wantCounts(t, b, 0, 0)
			if b.files[testDaemonJSON] != before {
				t.Errorf("daemon.json was replaced: %s", b.files[testDaemonJSON])
			}
		})
	}
}
