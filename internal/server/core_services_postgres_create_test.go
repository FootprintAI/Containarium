package server

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
)

func captureCoreLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

// psqlFake answers the existence probe with probeOut and fails the CREATE
// statement with createErr.
type psqlFake struct {
	probeOut  string
	probeErr  error
	createErr error
	creates   int
}

func (f *psqlFake) backend() *incustest.MockBackend {
	b := incustest.NewMockBackend()
	b.ExecWithOutputFunc = func(_ string, cmd []string) (string, string, error) {
		if strings.Contains(strings.Join(cmd, " "), "SELECT 1") {
			return f.probeOut, "", f.probeErr
		}
		return "", "", nil
	}
	b.ExecFunc = func(_ string, cmd []string) error {
		if strings.Contains(strings.Join(cmd, " "), "CREATE ") {
			f.creates++
			return f.createErr
		}
		return nil
	}
	return b
}

func TestEnsurePostgresRoleAndDB(t *testing.T) {
	cfg := CoreServicesConfig{PostgresUser: "u", PostgresPassword: "p", PostgresDB: "d"}
	tests := []struct {
		name       string
		probeOut   string
		probeErr   error
		createErr  error
		wantErr    bool
		wantCreate int
	}{
		{"missing objects are created", "", nil, nil, false, 2},
		{"existing objects are skipped, not an error", "1\n", nil, nil, false, 0},
		{"a real create failure is an error, not 'might already exist'", "", nil, &incus.ExitError{Code: 2}, true, 1},
		{"a failing existence probe is an error and nothing is created", "", &incus.ExitError{Code: 2}, nil, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &psqlFake{probeOut: tt.probeOut, probeErr: tt.probeErr, createErr: tt.createErr}
			cs := NewCoreServices(f.backend(), cfg)
			err := cs.ensurePostgresRoleAndDB()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if f.creates != tt.wantCreate {
				t.Errorf("creates = %d, want %d", f.creates, tt.wantCreate)
			}
		})
	}
}

func TestSetupPostgres_FailedStartSurfaces(t *testing.T) {
	b := incustest.NewMockBackend()
	b.ExecFunc = func(_ string, cmd []string) error {
		if len(cmd) >= 2 && cmd[0] == "systemctl" && cmd[1] == "start" {
			return &incus.ExitError{Code: 1}
		}
		return nil
	}
	cs := NewCoreServices(b, CoreServicesConfig{PostgresUser: "u", PostgresDB: "d"})
	cs.sleep = func(time.Duration) {}
	if err := cs.setupPostgres(t.Context()); err == nil || !strings.Contains(err.Error(), "failed to start postgresql") {
		t.Fatalf("err = %v, want failed to start postgresql", err)
	}
}

func TestSetupPostgres_FailedCreateSurfaces(t *testing.T) {
	f := &psqlFake{createErr: &incus.ExitError{Code: 2}}
	cs := NewCoreServices(f.backend(), CoreServicesConfig{PostgresUser: "u", PostgresPassword: "p", PostgresDB: "d"})
	cs.sleep = func(time.Duration) {}
	err := cs.setupPostgres(t.Context())
	if err == nil || !strings.Contains(err.Error(), "failed to create postgresql") {
		t.Fatalf("err = %v, want failed to create postgresql", err)
	}
}

func TestSetupVictoriaMetrics_GrafanaDBCreateFailureSurfaces(t *testing.T) {
	f := &psqlFake{createErr: &incus.ExitError{Code: 2}}
	cs := NewCoreServices(f.backend(), CoreServicesConfig{PostgresUser: "u", PostgresPassword: "p", PostgresDB: "d"})
	cs.sleep = func(time.Duration) {}
	err := cs.setupVictoriaMetrics(t.Context(), "10.0.0.2")
	if err == nil || !strings.Contains(err.Error(), `failed to create postgresql "database" "grafana"`) {
		t.Fatalf("err = %v, want the grafana database create failure", err)
	}
}

func TestApplyBaseScripts_FailedStepIsLogged(t *testing.T) {
	b := incustest.NewMockBackend()
	b.ExecFunc = func(_ string, cmd []string) error {
		return &incus.ExitError{Code: 100}
	}
	cs := NewCoreServices(b, CoreServicesConfig{})
	out := captureCoreLog(t, func() { cs.applyBaseScripts("c1", "u") })
	if !strings.Contains(out, "c1") || !strings.Contains(out, "code 100") {
		t.Errorf("log = %q, want the container and exit code of the failed step", out)
	}
}

func TestApplyOTelCollectorConfig_ReloadFailureIsLogged(t *testing.T) {
	b := incustest.NewMockBackend()
	b.ExecFunc = func(_ string, cmd []string) error {
		if len(cmd) > 1 && cmd[1] == "reload-or-restart" {
			return &incus.ExitError{Code: 5}
		}
		return nil
	}
	cs := NewCoreServices(b, CoreServicesConfig{})
	var err error
	out := captureCoreLog(t, func() { err = cs.applyOTelCollectorConfig("10.0.0.1", nil) })
	if err != nil {
		t.Fatalf("a failed best-effort reload must not fail the apply: %v", err)
	}
	if !strings.Contains(out, "reload-or-restart") || !strings.Contains(out, "code 5") {
		t.Errorf("log = %q, want the step and exit code", out)
	}
}
