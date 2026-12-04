package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/netbpf"
)

// The file-open (openwatch) object is attested like the exec object (#3923):
// only while the watcher has it loaded, and by the bytes the loader reads.

func TestIntegrityOpenWatchObjects(t *testing.T) {
	blob := []byte("embedded-open-object")
	dir := t.TempDir()
	netObj := filepath.Join(dir, "netpolicy.bpf.o")
	sibling := filepath.Join(dir, netbpf.OpenObjectName)
	siblingBytes := []byte("sibling-open-object")
	if err := os.WriteFile(sibling, siblingBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("empty setting yields none", func(t *testing.T) {
		for _, v := range []string{"", "  "} {
			got, err := integrityOpenWatchObjects(v, blob)
			if err != nil || len(got) != 0 {
				t.Fatalf("%q: got %+v, %v", v, got, err)
			}
		}
	})
	for _, v := range []string{"embedded", "1", "true", "yes", "YES", " ON "} {
		t.Run("embedded "+v, func(t *testing.T) {
			got, err := integrityOpenWatchObjects(v, blob)
			if err != nil || len(got) != 1 {
				t.Fatalf("got %+v, %v", got, err)
			}
			if got[0].Name != "openwatch-embedded" || got[0].Path != "" {
				t.Fatalf("got %+v", got[0])
			}
			d := digestOf(t, got)
			if len(d) != 1 || d[0].Digest != sha(blob) {
				t.Fatalf("digest %+v, want sha256 of the bytes handed to the loader", d)
			}
		})
	}
	t.Run("embedded without bundled open object is skipped (never loaded)", func(t *testing.T) {
		got, err := integrityOpenWatchObjects("embedded", nil)
		if err != nil || len(got) != 0 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("path digests the sibling file the loader reads", func(t *testing.T) {
		got, err := integrityOpenWatchObjects(netObj, nil)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		_, loaderPath := netbpf.OpenObjectSource(netObj)
		if got[0].Name != sibling || got[0].Path != loaderPath || loaderPath != sibling {
			t.Fatalf("got %+v, loader path %q", got[0], loaderPath)
		}
		d := digestOf(t, got)
		if len(d) != 1 || d[0].Digest != sha(siblingBytes) {
			t.Fatalf("digest %+v", d)
		}
	})
	t.Run("missing sibling is skipped (the watcher is unavailable)", func(t *testing.T) {
		got, err := integrityOpenWatchObjects(filepath.Join(t.TempDir(), "netpolicy.bpf.o"), nil)
		if err != nil || len(got) != 0 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
}

func TestComputeSelfMeasurement_OpenWatchOnlyWhenLoaded(t *testing.T) {
	dir := t.TempDir()
	netObj := filepath.Join(dir, "netpolicy.bpf.o")
	for name, b := range map[string]string{netObj: "n", filepath.Join(dir, netbpf.OpenObjectName): "o"} {
		if err := os.WriteFile(name, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(appconfig.EnvNetworkPolicyBPFObject, netObj)
	count := func(probe func() bool) int {
		s := &ContainerServer{}
		if probe != nil {
			s.SetIntegrityOpenWatch(probe)
		}
		m, err := s.computeSelfMeasurement()
		if err != nil {
			t.Fatal(err)
		}
		return len(m.ProgramDigests)
	}
	unavailable := NewFileOpenWatcher()
	unavailable.setStatus(fileOpenTelemetryUnavailable(errors.New("no BTF")))
	loaded := NewFileOpenWatcher()
	loaded.setStatus(fileOpenTelemetryOK)

	cases := []struct {
		name  string
		probe func() bool
		want  int
	}{
		{"no watcher wired", nil, 1}, // the 1 digest is the netpolicy object
		{"constructed, never started", NewFileOpenWatcher().Running, 1},
		{"constructed but unavailable", unavailable.Running, 1},
		{"loaded", loaded.Running, 2},
	}
	for _, c := range cases {
		if got := count(c.probe); got != c.want {
			t.Errorf("%s: %d program digests, want %d", c.name, got, c.want)
		}
	}
	// Live: the same server follows the watcher's status between heartbeats.
	w := NewFileOpenWatcher()
	s := &ContainerServer{}
	s.SetIntegrityOpenWatch(w.Running)
	w.setStatus(fileOpenTelemetryOK)
	m, _ := s.computeSelfMeasurement()
	w.setStatus(fileOpenTelemetryUnavailable(errors.New("ring consumer exited")))
	m2, _ := s.computeSelfMeasurement()
	if len(m.ProgramDigests) != 2 || len(m2.ProgramDigests) != 1 {
		t.Errorf("live probe: %d then %d", len(m.ProgramDigests), len(m2.ProgramDigests))
	}
}

// The measurement changes when the openwatch object (path form) is modified
// while the watcher is running, which is the point of attesting it.
func TestComputeSelfMeasurement_OpenWatchTamperChangesMeasurement(t *testing.T) {
	dir := t.TempDir()
	netObj := filepath.Join(dir, "netpolicy.bpf.o")
	openObj := filepath.Join(dir, netbpf.OpenObjectName)
	for name, b := range map[string]string{netObj: "n", openObj: "original"} {
		if err := os.WriteFile(name, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(appconfig.EnvNetworkPolicyBPFObject, netObj)
	w := NewFileOpenWatcher()
	w.setStatus(fileOpenTelemetryOK)
	s := &ContainerServer{}
	wireFileOpenWatcherIntegrity(s, w)

	digestFor := func() string {
		m, err := s.computeSelfMeasurement()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range m.ProgramDigests {
			if d.Name == openObj {
				return d.Digest
			}
		}
		return ""
	}
	before := digestFor()
	if before == "" {
		t.Fatal("the openwatch object is not in the measurement while the watcher is running")
	}
	if err := os.WriteFile(openObj, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if after := digestFor(); after == before || after == "" {
		t.Fatalf("tampering with the object left its digest %q -> %q", before, after)
	}
}

func TestWireFileOpenWatcherIntegrity(t *testing.T) {
	dir := t.TempDir()
	netObj := filepath.Join(dir, "netpolicy.bpf.o")
	for name, b := range map[string]string{netObj: "n", filepath.Join(dir, netbpf.OpenObjectName): "o"} {
		if err := os.WriteFile(name, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(appconfig.EnvNetworkPolicyBPFObject, netObj)
	digests := func(w *FileOpenWatcher) int {
		s := &ContainerServer{}
		wireFileOpenWatcherIntegrity(s, w)
		m, err := s.computeSelfMeasurement()
		if err != nil {
			t.Fatal(err)
		}
		return len(m.ProgramDigests)
	}
	if got := digests(nil); got != 1 {
		t.Errorf("nil watcher: %d digests, want 1 (netpolicy only)", got)
	}
	ok := NewFileOpenWatcher()
	ok.setStatus(fileOpenTelemetryOK)
	if got := digests(ok); got != 2 {
		t.Errorf("running watcher: %d digests, want 2", got)
	}
	bad := NewFileOpenWatcher()
	bad.setStatus(fileOpenTelemetryUnavailable(errors.New("no BTF")))
	if got := digests(bad); got != 1 {
		t.Errorf("unavailable watcher: %d digests, want 1", got)
	}
}

// Guard that NewDualServer calls the helper (the function is too large to
// construct in a unit test).
func TestDualServerCallsWireFileOpenWatcherIntegrity(t *testing.T) {
	src, err := os.ReadFile("dual_server.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "wireFileOpenWatcherIntegrity(") {
		t.Fatal("NewDualServer no longer calls wireFileOpenWatcherIntegrity (#3923)")
	}
}
