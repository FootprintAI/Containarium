package container

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

const (
	testRuntimePath = "/usr/local/bin/containarium-runtime"
	testDaemonJSON  = "/etc/docker/daemon.json"
	configuredJSON  = `{"default-runtime":"containarium","runtimes":{"containarium":{"path":"/usr/local/bin/containarium-runtime"}}}`
)

type fakeUnit string

const (
	unitActive   fakeUnit = "active"
	unitInactive fakeUnit = "inactive"
	unitFailed   fakeUnit = "failed"
)

// dockerBoxBackend is one running box with Docker installed. It records the
// commands run in it and models what matters to the startup upgrade: the
// files on disk, and what the *running* Docker daemon has loaded, which is
// only refreshed from daemon.json by a successful restart.
type dockerBoxBackend struct {
	incus.Backend
	files  map[string]string
	hasJQ  bool
	unit   fakeUnit
	loaded string // the daemon.json the running daemon was started with

	mute       bool  // the unit is active but `docker info` does not answer
	restartErr error // fails `systemctl restart docker`, leaving the daemon as it was
	readErr    error // fails reads of daemon.json

	restarts, installs int
	writes             []string
}

func newUnconfiguredBox() *dockerBoxBackend {
	return &dockerBoxBackend{files: map[string]string{}, unit: unitActive}
}

func newConfiguredBox() *dockerBoxBackend {
	return &dockerBoxBackend{
		files:  map[string]string{testRuntimePath: ociRuntimeScript(), testDaemonJSON: configuredJSON},
		hasJQ:  true,
		unit:   unitActive,
		loaded: configuredJSON,
	}
}

func (b *dockerBoxBackend) ListContainers() ([]incus.ContainerInfo, error) {
	return []incus.ContainerInfo{{Name: "box", State: "Running"}}, nil
}

func (b *dockerBoxBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	return &incus.ContainerInfo{Name: name, State: "Running"}, nil
}

func (b *dockerBoxBackend) Exec(_ string, cmd []string) error {
	switch line := strings.Join(cmd, " "); {
	case line == "test -x /usr/bin/podman":
		return errors.New("no podman")
	case line == "test -x "+testRuntimePath:
		if _, ok := b.files[testRuntimePath]; !ok {
			return errors.New("missing")
		}
	case strings.HasPrefix(line, "apt-get ") || strings.HasPrefix(line, "dnf "):
		b.installs++
		b.hasJQ = true
	case line == "systemctl restart docker":
		b.restarts++
		if b.restartErr != nil {
			return b.restartErr
		}
		b.unit, b.mute, b.loaded = unitActive, false, b.files[testDaemonJSON]
	case cmd[0] == "mv":
		src, dst := cmd[len(cmd)-2], cmd[len(cmd)-1]
		b.files[dst] = b.files[src]
		delete(b.files, src)
		b.writes = append(b.writes, dst)
	}
	return nil
}

func (b *dockerBoxBackend) ExecWithExitCode(_ string, cmd []string) (string, string, int, error) {
	var ok bool
	switch line := strings.Join(cmd, " "); line {
	case "sh -c command -v jq":
		ok = b.hasJQ
	case "test -e " + testDaemonJSON:
		_, ok = b.files[testDaemonJSON]
	case "systemctl is-failed --quiet docker":
		ok = b.unit == unitFailed
	default:
		return "", "", -1, errors.New("unexpected command: " + line)
	}
	if !ok {
		return "", "", 1, nil
	}
	return "", "", 0, nil
}

func (b *dockerBoxBackend) ExecWithOutput(_ string, cmd []string) (string, string, error) {
	if strings.Join(cmd, " ") != "/usr/bin/docker info --format {{json .}}" {
		return "", "", errors.New("unexpected command")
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

func (b *dockerBoxBackend) WriteFile(_, path string, content []byte, _ string) error {
	b.files[path] = string(content)
	// The CLI wrapper is rewritten on every start; it restarts nothing.
	if path != "/usr/local/bin/docker" {
		b.writes = append(b.writes, path)
	}
	return nil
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
// would call the box up to date while Docker still runs the old config.
func TestUpgradeCgroupWrappers_RetriesAfterFailedRestart(t *testing.T) {
	for _, unit := range []fakeUnit{unitActive, unitFailed} {
		t.Run(string(unit), func(t *testing.T) {
			b := newUnconfiguredBox()
			b.restartErr = errors.New("job for docker.service failed")
			daemonStart(t, b)
			wantCounts(t, b, 1, 1)

			b.restartErr, b.unit = nil, unit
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
