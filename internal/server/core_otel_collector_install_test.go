package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
)

// #4569: the collector is installed only when its container is created. A container that
// exists without the binary or unit (a first install that failed after CreateContainer) used
// to be treated as healthy on every later start: the config was rewritten, the reload failed
// with "unit not found" as a warning, and the daemon reported the collector ready.

// otelFake scripts the container the daemon finds. installed says whether the binary and unit
// exist; healthy says whether :13133 answers. Every command is recorded in order.
type otelFake struct {
	state        string // container state reported by GetContainer
	installed    bool
	healthy      bool
	probeErr     error // returned by the "is it installed" probe instead of an ExitError
	downloadErr  error // makes the tarball download fail
	becomesReady bool  // a successful install makes the health endpoint answer
	cmds         []string
	started      bool
	files        map[string]string
}

func (f *otelFake) backend() *incustest.MockBackend {
	b := incustest.NewMockBackend()
	f.files = map[string]string{}
	b.WaitNetworkIP = "10.0.0.44"
	b.GetContainerFunc = func(name string) (*incus.ContainerInfo, error) {
		return &incus.ContainerInfo{Name: name, State: f.state, IPAddress: "10.0.0.44"}, nil
	}
	b.StartContainerFunc = func(string) error { f.started = true; return nil }
	b.WriteFileFunc = func(_, path string, content []byte, _ string) error {
		f.files[path] = string(content)
		return nil
	}
	b.ExecFunc = func(_ string, cmd []string) error {
		line := strings.Join(cmd, " ")
		f.cmds = append(f.cmds, line)
		switch {
		case strings.Contains(line, "test -x /usr/local/bin/otelcol-contrib"):
			if f.probeErr != nil {
				return f.probeErr
			}
			if !f.installed {
				return &incus.ExitError{Code: 1}
			}
		case strings.Contains(line, "wget -qO /tmp/otelcol-contrib.tar.gz"):
			if f.downloadErr != nil {
				return f.downloadErr
			}
		case strings.Contains(line, "systemctl restart otelcol-contrib"):
			f.installed = true
			if f.becomesReady {
				f.healthy = true
			}
		case strings.Contains(line, "curl -sf http://localhost:13133/"):
			if !f.healthy {
				return &incus.ExitError{Code: 7}
			}
		}
		return nil
	}
	return b
}

func (f *otelFake) ran(substr string) bool {
	for _, c := range f.cmds {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func newOTelTestServices(t *testing.T, f *otelFake) *CoreServices {
	t.Helper()
	resetBearerCache(t)
	clearOTelEnv(t)
	// no real sleeping: the install settle delay and the health poll are test knobs
	prevSettle, prevPoll := otelInstallSettle, otelHealthPoll
	otelInstallSettle, otelHealthPoll = 0, 0
	t.Cleanup(func() { otelInstallSettle, otelHealthPoll = prevSettle, prevPoll })
	return NewCoreServices(f.backend(), CoreServicesConfig{})
}

func TestEnsureOTelCollector_ExistingAndHealthyIsLeftAlone(t *testing.T) {
	f := &otelFake{state: "Running", installed: true, healthy: true}
	cs := newOTelTestServices(t, f)
	ip, err := cs.EnsureOTelCollector(context.Background(), "10.0.0.9", nil)
	if err != nil || ip != "10.0.0.44" {
		t.Fatalf("want (10.0.0.44, nil), got (%q, %v)", ip, err)
	}
	if f.ran("wget") || f.ran("apt-get") || f.ran("systemctl enable") {
		t.Errorf("a collector that is installed and healthy must not be reinstalled; ran: %v", f.cmds)
	}
	if _, ok := f.files["/etc/otelcol-contrib/config.yaml"]; !ok {
		t.Errorf("the config must still be refreshed on every start")
	}
}

func TestEnsureOTelCollector_ExistingWithoutBinaryIsInstalled(t *testing.T) {
	f := &otelFake{state: "Running", installed: false, becomesReady: true}
	cs := newOTelTestServices(t, f)
	ip, err := cs.EnsureOTelCollector(context.Background(), "10.0.0.9", nil)
	if err != nil || ip != "10.0.0.44" {
		t.Fatalf("a container with no collector must be repaired: got (%q, %v); ran: %v", ip, err, f.cmds)
	}
	for _, want := range []string{"wget -qO /tmp/otelcol-contrib.tar.gz", "systemctl enable otelcol-contrib", "systemctl restart otelcol-contrib"} {
		if !f.ran(want) {
			t.Errorf("repair did not run %q; ran: %v", want, f.cmds)
		}
	}
	if !strings.Contains(f.files["/etc/systemd/system/otelcol-contrib.service"], "ExecStart=/usr/local/bin/otelcol-contrib") {
		t.Errorf("repair did not write the systemd unit: %v", f.files)
	}
	if cs.GetOTelCollectorIP() != "10.0.0.44" {
		t.Errorf("a repaired collector must be advertised, got %q", cs.GetOTelCollectorIP())
	}
}

func TestEnsureOTelCollector_StoppedExistingWithoutBinaryIsStartedThenInstalled(t *testing.T) {
	f := &otelFake{state: "Stopped", installed: false, becomesReady: true}
	cs := newOTelTestServices(t, f)
	if _, err := cs.EnsureOTelCollector(context.Background(), "10.0.0.9", nil); err != nil {
		t.Fatalf("got %v; ran: %v", err, f.cmds)
	}
	if !f.started {
		t.Errorf("the stopped container must be started")
	}
	if !f.ran("systemctl enable otelcol-contrib") {
		t.Errorf("the stopped container's missing collector must be installed too; ran: %v", f.cmds)
	}
}

func TestEnsureOTelCollector_FailedRepairIsAnErrorAndNotAdvertised(t *testing.T) {
	f := &otelFake{state: "Running", installed: false, downloadErr: errors.New("dial tcp: i/o timeout")}
	cs := newOTelTestServices(t, f)
	ip, err := cs.EnsureOTelCollector(context.Background(), "10.0.0.9", nil)
	if err == nil {
		t.Fatalf("a failed install must be an error, got ip %q", ip)
	}
	if cs.GetOTelCollectorIP() != "" || cs.GetOTelCollectorEndpoint() != "" {
		t.Errorf("a collector that is not there must not be advertised (ip %q)", cs.GetOTelCollectorIP())
	}
}

func TestEnsureOTelCollector_InstalledButNotAnsweringIsAnError(t *testing.T) {
	f := &otelFake{state: "Running", installed: true, healthy: false}
	cs := newOTelTestServices(t, f)
	ip, err := cs.EnsureOTelCollector(context.Background(), "10.0.0.9", nil)
	if err == nil {
		t.Fatalf("a collector that does not answer its health endpoint must not be reported ready, got ip %q", ip)
	}
	if !strings.Contains(err.Error(), "13133") && !strings.Contains(strings.ToLower(err.Error()), "health") {
		t.Errorf("the error should say what failed: %v", err)
	}
	if cs.GetOTelCollectorIP() != "" {
		t.Errorf("must not advertise an unhealthy collector, got %q", cs.GetOTelCollectorIP())
	}
	if f.ran("wget") {
		t.Errorf("an installed collector that is merely unhealthy must not be reinstalled")
	}
}

func TestEnsureOTelCollector_ProbeFailureDoesNotTriggerReinstall(t *testing.T) {
	// The container could not be asked at all (not a clean "no such file"): that is not evidence
	// the collector is missing, so nothing is downloaded or overwritten.
	f := &otelFake{state: "Running", installed: true, healthy: true, probeErr: errors.New("incus: connection refused")}
	cs := newOTelTestServices(t, f)
	_, err := cs.EnsureOTelCollector(context.Background(), "10.0.0.9", nil)
	if err == nil {
		t.Fatalf("want an error when the install probe itself fails")
	}
	if f.ran("wget") || f.ran("systemctl enable") {
		t.Errorf("a probe error must not trigger an install; ran: %v", f.cmds)
	}
}

var _ = time.Second
