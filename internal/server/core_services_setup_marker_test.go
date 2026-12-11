package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
)

// setupBox is a fake Incus host for the core-service Ensure* flows: containers
// and their instance config persist across calls, so one test can play two
// daemon starts against the same host. failCreate makes every CREATE statement
// fail until it is cleared, which fails first-time setup after the container
// has been created and started.
type setupBox struct {
	*incustest.MockBackend
	config     map[string]map[string]string
	execs      []string
	failCreate bool
}

func newSetupBox() *setupBox {
	b := &setupBox{MockBackend: incustest.NewMockBackend(), config: map[string]map[string]string{}}
	b.WaitNetworkIP = "10.100.0.242"
	b.GetContainerFunc = func(name string) (*incus.ContainerInfo, error) {
		c, ok := b.Containers[name]
		if !ok {
			return nil, errors.New("not found")
		}
		return c, nil
	}
	b.CreateContainerFunc = func(cfg incus.ContainerConfig) error {
		b.Containers[cfg.Name] = &incus.ContainerInfo{Name: cfg.Name, State: "Stopped"}
		b.config[cfg.Name] = map[string]string{}
		for k, v := range cfg.ExtraConfig {
			b.config[cfg.Name][k] = v
		}
		return nil
	}
	b.GetRawInstanceFunc = func(name string) (map[string]string, string, error) {
		return b.config[name], "", nil
	}
	b.UpdateContainerConfigFunc = func(name, key, value string) error {
		if b.config[name] == nil {
			b.config[name] = map[string]string{}
		}
		b.config[name][key] = value
		return nil
	}
	b.ExecFunc = func(_ string, cmd []string) error {
		line := strings.Join(cmd, " ")
		b.execs = append(b.execs, line)
		if b.failCreate && strings.Contains(line, "CREATE ") {
			return &incus.ExitError{Code: 2}
		}
		return nil
	}
	return b
}

// ran counts the execs containing substr.
func (b *setupBox) ran(substr string) int {
	n := 0
	for _, e := range b.execs {
		if strings.Contains(e, substr) {
			n++
		}
	}
	return n
}

func (b *setupBox) setupState(name string) coreSetupState {
	return coreSetupState(b.config[name][coreSetupKey])
}

// addRunning puts an existing, running container on the host with the given
// setup state; "" means the key is absent (a container created before the
// marker existed).
func (b *setupBox) addRunning(name string, state coreSetupState) {
	b.Containers[name] = &incus.ContainerInfo{Name: name, State: "Running", IPAddress: b.WaitNetworkIP}
	b.config[name] = map[string]string{}
	if state != "" {
		b.config[name][coreSetupKey] = string(state)
	}
}

func newSetupServices(t *testing.T, b *setupBox) *CoreServices {
	t.Helper()
	oldAddr, oldDelay := localAddrFor, postgresProbeRetryDelay
	localAddrFor = func(string) (string, error) { return "10.100.0.1", nil }
	postgresProbeRetryDelay = 0
	t.Cleanup(func() { localAddrFor, postgresProbeRetryDelay = oldAddr, oldDelay })
	t.Setenv(envGrafanaAdminPasswordFile, filepath.Join(t.TempDir(), "grafana-admin"))

	cs := NewCoreServices(b, CoreServicesConfig{PostgresUser: "u", PostgresPassword: "p", PostgresDB: "d"})
	cs.sleep = func(time.Duration) {}
	cs.pgLoginProbe = func(context.Context) error { return nil }
	cs.pgPing = func(context.Context, pgPingArgs) error { return nil }
	return cs
}

const (
	postgresInstallStep = "apt-get install -y postgresql"
	vmInstallStep       = "victoria-metrics.tar.gz https://"
)

func TestEnsurePostgres_FailedFirstSetupIsRunAgainOnNextStart(t *testing.T) {
	b := newSetupBox()
	cs := newSetupServices(t, b)

	b.failCreate = true
	if _, err := cs.EnsurePostgres(t.Context()); err == nil {
		t.Fatal("first start: setup failed but EnsurePostgres returned success")
	}
	if got := b.setupState(CorePostgresContainer); got == coreSetupComplete {
		t.Fatalf("first start: setup failed but the container is marked %q", got)
	}
	if b.Containers[CorePostgresContainer].State != "Running" {
		t.Fatal("the container must be kept, not removed, after a failed setup")
	}

	b.failCreate = false
	installsBefore := b.ran(postgresInstallStep)
	if _, err := cs.EnsurePostgres(t.Context()); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if b.ran(postgresInstallStep) != installsBefore+1 {
		t.Errorf("second start did not run setup again; execs:\n%s", strings.Join(b.execs, "\n"))
	}
	if got := b.setupState(CorePostgresContainer); got != coreSetupComplete {
		t.Errorf("after a completed setup the marker is %q, want %q", got, coreSetupComplete)
	}
}

func TestEnsurePostgres_FailedFirstSetupIsRunAgainAfterRestart(t *testing.T) {
	b := newSetupBox()
	cs := newSetupServices(t, b)

	b.failCreate = true
	if _, err := cs.EnsurePostgres(t.Context()); err == nil {
		t.Fatal("first start: setup failed but EnsurePostgres returned success")
	}
	b.Containers[CorePostgresContainer].State = "Stopped" // host rebooted

	b.failCreate = false
	installsBefore := b.ran(postgresInstallStep)
	if _, err := cs.EnsurePostgres(t.Context()); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if b.ran(postgresInstallStep) != installsBefore+1 {
		t.Errorf("starting a stopped, never set up container did not run setup; execs:\n%s", strings.Join(b.execs, "\n"))
	}
	if got := b.setupState(CorePostgresContainer); got != coreSetupComplete {
		t.Errorf("marker = %q, want %q", got, coreSetupComplete)
	}
}

func TestEnsurePostgres_RunningContainer(t *testing.T) {
	tests := []struct {
		name      string
		state     coreSetupState
		wantSetup bool
	}{
		{"set up: nothing is installed again", coreSetupComplete, false},
		{"created before the marker existed: treated as set up", "", false},
		{"setup never finished: setup runs again", coreSetupPending, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newSetupBox()
			b.addRunning(CorePostgresContainer, tt.state)
			cs := newSetupServices(t, b)

			for start := 1; start <= 2; start++ {
				if _, err := cs.EnsurePostgres(t.Context()); err != nil {
					t.Fatalf("start %d: %v", start, err)
				}
			}
			wantInstalls := 0
			if tt.wantSetup {
				wantInstalls = 1 // the second start finds it complete
			}
			if got := b.ran(postgresInstallStep); got != wantInstalls {
				t.Errorf("setup ran %d times over two starts, want %d; execs:\n%s", got, wantInstalls, strings.Join(b.execs, "\n"))
			}
			if got := b.setupState(CorePostgresContainer); got != tt.state && !tt.wantSetup {
				t.Errorf("marker changed to %q on an already set up container", got)
			}
		})
	}
}

func TestEnsureVictoriaMetrics_FailedFirstSetupIsRunAgainOnNextStart(t *testing.T) {
	b := newSetupBox()
	cs := newSetupServices(t, b)

	// The grafana database CREATE is the failing step: VictoriaMetrics is
	// already installed and running by then.
	b.failCreate = true
	if _, err := cs.EnsureVictoriaMetrics(t.Context(), "10.100.0.242"); err == nil {
		t.Fatal("first start: setup failed but EnsureVictoriaMetrics returned success")
	}
	if got := b.setupState(CoreVictoriaMetricsContainer); got == coreSetupComplete {
		t.Fatalf("first start: setup failed but the container is marked %q", got)
	}

	b.failCreate = false
	installsBefore := b.ran(vmInstallStep)
	if _, err := cs.EnsureVictoriaMetrics(t.Context(), "10.100.0.242"); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if b.ran(vmInstallStep) != installsBefore+1 {
		t.Errorf("second start did not run setup again; execs:\n%s", strings.Join(b.execs, "\n"))
	}
	if b.ran("CREATE DATABASE grafana") != 2 {
		t.Errorf("the grafana database was not created on the second start")
	}
	if got := b.setupState(CoreVictoriaMetricsContainer); got != coreSetupComplete {
		t.Errorf("marker = %q, want %q", got, coreSetupComplete)
	}
}

func TestEnsureVictoriaMetrics_RunningContainer(t *testing.T) {
	tests := []struct {
		name      string
		state     coreSetupState
		wantSetup bool
	}{
		{"set up: nothing is installed again", coreSetupComplete, false},
		{"created before the marker existed: treated as set up", "", false},
		{"setup never finished: setup runs again", coreSetupPending, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newSetupBox()
			b.addRunning(CoreVictoriaMetricsContainer, tt.state)
			cs := newSetupServices(t, b)

			for start := 1; start <= 2; start++ {
				if _, err := cs.EnsureVictoriaMetrics(t.Context(), "10.100.0.242"); err != nil {
					t.Fatalf("start %d: %v", start, err)
				}
			}
			wantInstalls := 0
			if tt.wantSetup {
				wantInstalls = 1
			}
			if got := b.ran(vmInstallStep); got != wantInstalls {
				t.Errorf("setup ran %d times over two starts, want %d", got, wantInstalls)
			}
		})
	}
}

func TestEnsurePostgres_UnreadableMarkerIsNotSuccess(t *testing.T) {
	b := newSetupBox()
	b.addRunning(CorePostgresContainer, coreSetupPending)
	b.GetRawInstanceFunc = func(string) (map[string]string, string, error) {
		return nil, "", errors.New("incus unavailable")
	}
	cs := newSetupServices(t, b)
	if _, err := cs.EnsurePostgres(t.Context()); err == nil {
		t.Fatal("EnsurePostgres returned success without knowing whether setup completed")
	}
}

func TestSetupPostgres_WaitsForPostgresBeforeFirstQuery(t *testing.T) {
	b := newSetupBox()
	cs := newSetupServices(t, b)
	if err := cs.setupPostgres(t.Context()); err != nil {
		t.Fatal(err)
	}
	start, ready, firstCreate := -1, -1, -1
	for i, e := range b.execs {
		switch {
		case start < 0 && e == "systemctl start postgresql":
			start = i
		case start >= 0 && ready < 0 && strings.Contains(e, "pg_isready"):
			ready = i
		case firstCreate < 0 && strings.Contains(e, "CREATE "):
			firstCreate = i
		}
	}
	if start < 0 || ready < 0 || firstCreate < 0 || ready > firstCreate {
		t.Errorf("want systemctl start, then pg_isready, then the first CREATE; got start=%d ready=%d create=%d", start, ready, firstCreate)
	}
}
