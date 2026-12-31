//go:build !containarium_client

package server

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/policyreadiness"
)

func captureDaemonConfigLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	return &logs
}

// A start that skipped core Postgres hands over neither a DSN nor the unread
// flag (#4617 left that case open). Once the server has a DSN of its own, the
// saved config counts as unread and this start's values are never saved over
// it, whatever store is then used (#4609).
func TestMarkDaemonConfigUnread(t *testing.T) {
	store := &app.DaemonConfigStore{}
	tests := []struct {
		name   string
		config DualServerConfig
		wanted bool
		want   bool
	}{
		{"store opened and read", DualServerConfig{DaemonConfigStore: store}, true, false},
		{"store opened, read failed", DualServerConfig{DaemonConfigStore: store, DaemonConfigUnread: true}, true, true},
		{"Postgres did not answer", DualServerConfig{DaemonConfigUnread: true}, true, true},
		{"core Postgres skipped, found later", DualServerConfig{}, true, true},
		{"no Postgres found yet", DualServerConfig{}, true, true},
		{"no Postgres at all", DualServerConfig{}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			captureDaemonConfigLog(t)
			if got := markDaemonConfigUnread(&tt.config, tt.wanted); got != tt.want {
				t.Errorf("unread = %v, want %v", got, tt.want)
			}
			late := &fakeDaemonConfigSink{}
			persistDaemonConfig(context.Background(), late, &tt.config)
			if saved := late.saved != nil; saved == tt.want {
				t.Errorf("saved over the stored config = %v with unread = %v", saved, tt.want)
			}
		})
	}
}

func TestReportDaemonConfigReadiness(t *testing.T) {
	const missing = "the daemon config store was not available at startup"
	tests := []struct {
		name                string
		wanted              bool
		unread, willRestart bool
		want                healthpb.HealthCheckResponse_ServingStatus
		wantLogs            []string
	}{
		{"read", true, false, false, healthpb.HealthCheckResponse_SERVING, nil},
		{"unread without the opt-in", true, true, false, healthpb.HealthCheckResponse_NOT_SERVING,
			[]string{"DEGRADED", missing, "are not applied", "restart the daemon once Postgres is available"}},
		{"unread with the opt-in", true, true, true, healthpb.HealthCheckResponse_NOT_SERVING,
			[]string{"DEGRADED", missing, "are not applied", "restarts itself once they can be read"}},
		{"no Postgres: not reported", false, false, false, healthpb.HealthCheckResponse_SERVICE_UNKNOWN, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureDaemonConfigLog(t)
			h := health.NewServer()
			reportDaemonConfigReadiness(h, tt.wanted, tt.unread, tt.willRestart)
			got, err := policyreadiness.ServerCheck(h)(context.Background(), policyreadiness.DaemonConfigService)
			if err != nil || got != tt.want {
				t.Errorf("readiness = %v, %v; want %v", got, err, tt.want)
			}
			if tt.wantLogs == nil && logs.Len() != 0 {
				t.Errorf("logged %q, want nothing", logs)
			}
			for _, want := range tt.wantLogs {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("log = %q, want it to contain %q", logs, want)
				}
			}
		})
	}
}

// An unread config arms the self-restart even when the startup Postgres check
// passed, and only with the opt-in.
func TestNewPostgresRecoveryWatcher_UnreadDaemonConfig(t *testing.T) {
	probe := func(context.Context) error { return nil }
	for _, tt := range []struct {
		optIn string
		probe func(context.Context) error
		want  bool
	}{{"1", probe, true}, {"0", probe, false}, {"1", nil, false}} {
		t.Setenv(envRestartOnPostgresRecovery, tt.optIn)
		if got := newPostgresRecoveryWatcher("", tt.probe, nil) != nil; got != tt.want {
			t.Errorf("opt-in %s, probe %v: armed = %v, want %v", tt.optIn, tt.probe != nil, got, tt.want)
		}
	}
}

func TestPostgresRecoveryCheck(t *testing.T) {
	up, down := func(context.Context) error { return nil }, func(context.Context) error { return errDown }
	tests := []struct {
		name      string
		failedDSN string
		dsnErr    error
		probe     func(context.Context) error
		wantOK    bool
		wantHold  bool // with a store family pending
	}{
		{"startup check failed, still down", "dsn", errDown, nil, false, false},
		{"startup check failed, back", "dsn", nil, nil, true, true},
		{"only the config is unread, still unreadable", "", nil, down, false, true},
		{"only the config is unread, readable: waits for families", "", nil, up, true, true},
		{"both failed, both down", "dsn", errDown, down, false, false},
		{"both failed, the DSN is back", "dsn", nil, down, true, true},
		// The families dial a DSN that does not answer, so they would hold the
		// restart forever while the next start finds Postgres.
		{"both failed, Postgres is back at another DSN", "dsn", errDown, up, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			captureDaemonConfigLog(t)
			c := &postgresRecoveryCheck{
				failedDSN:    tt.failedDSN,
				pingDSN:      func(context.Context, string) error { return tt.dsnErr },
				configProbe:  tt.probe,
				holdsRestart: func() bool { return true },
			}
			if err := c.ping(context.Background()); (err == nil) != tt.wantOK {
				t.Errorf("ping = %v, want success %v", err, tt.wantOK)
			}
			if got := c.hold(); got != tt.wantHold {
				t.Errorf("hold = %v, want %v", got, tt.wantHold)
			}
		})
	}
}

// End to end over the watcher: no restart while the saved config cannot be
// read (so a config that never becomes readable cannot loop the daemon), one
// restart after three good reads, and the reason logged once.
func TestRecoveryWatcher_RestartsOnceTheDaemonConfigIsReadable(t *testing.T) {
	logs := captureDaemonConfigLog(t)
	clk := &pgFakeClock{t: time.Unix(0, 0)}
	denied := errors.New("permission denied for table daemon_config")
	probe := &pgScriptedPinger{script: []error{denied, denied, nil}}
	c := &postgresRecoveryCheck{configProbe: probe.ping}
	w := newTestPGWatcher(clk, &pgScriptedPinger{}, 0)
	w.ping, w.holdWhile = c.ping, c.hold

	if !w.run(context.Background()) {
		t.Fatal("run returned false, want a restart decision")
	}
	if probe.calls != 5 {
		t.Errorf("probed %d times, want 5 (2 failures + 3 successes)", probe.calls)
	}
	if n := strings.Count(logs.String(), denied.Error()); n != 1 {
		t.Errorf("the reason was logged %d times, want once:\n%s", n, logs)
	}
}

// The runbook tells operators to look for the reason in the log, so a new one
// must get there as well, but not on every poll (#4661).
func TestPostgresRecoveryCheck_LogsAChangedProbeError(t *testing.T) {
	logs := captureDaemonConfigLog(t)
	denied := errors.New("permission denied for table daemon_config")
	probe := &pgScriptedPinger{script: []error{errDown, errDown, denied, denied, errDown, nil, errDown}}
	c := &postgresRecoveryCheck{configProbe: probe.ping}
	for range probe.script {
		_ = c.ping(context.Background())
	}

	var got []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		_, reason, _ := strings.Cut(line, "cannot be read yet: ")
		got = append(got, reason)
	}
	// The last one is logged again because a read had succeeded before it.
	want := []string{errDown.Error(), denied.Error(), errDown.Error(), errDown.Error()}
	if !slices.Equal(got, want) {
		t.Errorf("logged reasons = %q, want %q", got, want)
	}
}

// NewDualServer cannot run in a unit test, so check in its source that the
// final DSN and the probe reach the recovery.
func TestNewDualServerWiresDaemonConfigRecovery(t *testing.T) {
	src, err := os.ReadFile("dual_server.go")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Join(strings.Fields(string(src)), " ")
	last := strings.LastIndex(code, "postgresWanted := ")
	for _, want := range []string{
		"configUnread := markDaemonConfigUnread(config, postgresWanted)",
		"if configUnread { configProbe = config.DaemonConfigProbe }",
		"newPostgresRecoveryWatcher(pgGate.failedDSN(), configProbe, storeRecovery.holdsRestart)",
		"reportDaemonConfigReadiness(policyStoreHealth, postgresWanted, configUnread, postgresRecovery != nil)",
	} {
		if at := strings.Index(code, want); at < last {
			t.Errorf("dual_server.go does not have %q after the DSN is final", want)
		}
	}
}
