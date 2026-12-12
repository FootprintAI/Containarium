package wafunit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// scripts/containarium-waf.service is what an operator copies by hand and what
// the in-host WAF CI lane installs. It must be the unit the daemon writes.
func TestUnitMatchesShippedUnit(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "containarium-waf.service"))
	if err != nil {
		t.Fatalf("read shipped unit: %v", err)
	}
	if string(raw) != Unit {
		t.Error("Unit and scripts/containarium-waf.service differ; change both")
	}
}

// fakeSystemd answers the systemctl calls Converge makes.
type fakeSystemd struct {
	calls []string // every call except `show`
	pid   int      // main PID of a healthy running unit; 0 when stopped
	stale bool     // the running process is not the binary on disk

	failVerb string // this verb exits non-zero
	// dies makes a restarted process exit at once: `restart` still succeeds,
	// as it does for a Type=simple unit.
	dies bool
	// crashLoops makes every `show` find a different process.
	crashLoops bool
	nextPID    int
}

func (f *fakeSystemd) run(_ context.Context, args ...string) (string, error) {
	if args[0] == "show" {
		switch {
		case f.pid == 0:
			return "MainPID=0\nActiveState=activating\n", nil
		case f.crashLoops:
			f.pid++
		}
		return fmt.Sprintf("MainPID=%d\nActiveState=active\n", f.pid), nil
	}
	f.calls = append(f.calls, strings.Join(args, " "))
	if args[0] == f.failVerb {
		return "boom", errors.New("exit status 1")
	}
	if args[0] == "restart" {
		f.nextPID += 100
		f.pid, f.stale = f.nextPID, false
		if f.dies {
			f.pid = 0
		}
	}
	return "", nil
}

func testHost(t *testing.T, f *fakeSystemd) Host {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, unitDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return Host{
		Root:      root,
		Binary:    "/usr/local/bin/containariumd",
		Systemctl: f.run,
		Settle:    func() {},
		Runs:      func(int, string) bool { return !f.stale },
	}
}

const (
	reload  = "daemon-reload"
	enable  = "enable " + Name
	restart = "restart " + Name
)

func TestConverge(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing string // unit already on the host
		systemd  fakeSystemd
		want     []string
		state    State
		wantErr  bool
	}{
		{name: "fresh install", want: []string{reload, enable, restart}, state: Restarted},
		{name: "binary swapped under a running unit", existing: Unit,
			systemd: fakeSystemd{pid: 7, stale: true}, want: []string{enable, restart}, state: Restarted},
		{name: "older unit text", existing: "[Service]\n",
			systemd: fakeSystemd{pid: 7}, want: []string{reload, enable, restart}, state: Restarted},
		// A restart resets every steered connection, so not without a reason.
		{name: "already current is not restarted", existing: Unit,
			systemd: fakeSystemd{pid: 7}, want: []string{enable}, state: Current},
		{name: "stopped unit is started", existing: Unit,
			want: []string{enable, restart}, state: Restarted},
		{name: "cannot enable", systemd: fakeSystemd{failVerb: "enable"},
			want: []string{reload, enable}, wantErr: true},
		{name: "restart refused", systemd: fakeSystemd{failVerb: "restart"},
			want: []string{reload, enable, restart}, wantErr: true},
		{name: "process exits right after a successful restart", systemd: fakeSystemd{dies: true},
			want: []string{reload, enable, restart}, wantErr: true},
		{name: "crash loop that looks active when probed", systemd: fakeSystemd{crashLoops: true},
			want: []string{reload, enable, restart}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.systemd
			h := testHost(t, &f)
			path := filepath.Join(h.Root, unitDir, Name)
			if tc.existing != "" {
				if err := os.WriteFile(path, []byte(tc.existing), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			state, err := h.Converge(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && state != tc.state {
				t.Errorf("state = %v, want %v", state, tc.state)
			}
			if !slices.Equal(f.calls, tc.want) {
				t.Errorf("systemctl calls = %v, want %v", f.calls, tc.want)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != Unit {
				t.Errorf("unit not installed (err %v)", err)
			}
		})
	}
}

// A masked unit is the opt-out: nothing is written, enabled or started, and
// uninstall leaves the mask.
func TestMaskedUnitIsLeftAlone(t *testing.T) {
	for _, dir := range []string{unitDir, runtimeUnitDir} {
		t.Run(dir, func(t *testing.T) {
			var f fakeSystemd
			h := testHost(t, &f)
			mask := filepath.Join(h.Root, dir, Name)
			if err := os.MkdirAll(filepath.Dir(mask), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(os.DevNull, mask); err != nil {
				t.Fatal(err)
			}
			state, err := h.Converge(context.Background())
			if err != nil || state != Masked {
				t.Fatalf("Converge = %v, %v; want Masked", state, err)
			}
			if err := h.Remove(context.Background()); err != nil {
				t.Fatalf("Remove: %v", err)
			}
			if len(f.calls) != 0 {
				t.Errorf("systemctl calls = %v, want none", f.calls)
			}
			if target, err := os.Readlink(mask); err != nil || target != os.DevNull {
				t.Errorf("mask not kept: %q, %v", target, err)
			}
			if dir == runtimeUnitDir {
				if _, err := os.Lstat(filepath.Join(h.Root, unitDir, Name)); !os.IsNotExist(err) {
					t.Errorf("a unit in %s would override the runtime mask (err %v)", unitDir, err)
				}
			}
		})
	}
}

// systemd ignores a runtime mask while /etc has a unit file, so it runs the
// unit; leaving it "alone" would keep it on an old binary.
func TestRuntimeMaskUnderAUnitFileIsNotAMask(t *testing.T) {
	f := fakeSystemd{pid: 7, stale: true}
	h := testHost(t, &f)
	if err := os.WriteFile(filepath.Join(h.Root, unitDir, Name), []byte(Unit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.Root, runtimeUnitDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(os.DevNull, filepath.Join(h.Root, runtimeUnitDir, Name)); err != nil {
		t.Fatal(err)
	}
	if state, err := h.Converge(context.Background()); err != nil || state != Restarted {
		t.Fatalf("Converge = %v, %v; want Restarted", state, err)
	}
}

func TestRemove(t *testing.T) {
	var f fakeSystemd
	h := testHost(t, &f)
	if _, err := h.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := h.Remove(context.Background()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if want := []string{"disable --now " + Name}; !slices.Equal(f.calls, want) {
		t.Errorf("systemctl calls = %v, want %v", f.calls, want)
	}
	if _, err := os.Lstat(filepath.Join(h.Root, unitDir, Name)); !os.IsNotExist(err) {
		t.Errorf("unit still there: %v", err)
	}
	// Uninstalling a host that never had it is not an error.
	if err := h.Remove(context.Background()); err != nil {
		t.Errorf("second Remove: %v", err)
	}
}

func TestRunsBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/proc/self/exe"); err != nil {
		t.Skip("no /proc")
	}
	if !runsBinary(os.Getpid(), self) {
		t.Error("this process runs the test binary")
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runsBinary(os.Getpid(), other) {
		t.Error("a different file is not what this process runs")
	}
}

// A rollback puts an older binary back under a running unit; TryRestart moves
// the process onto it, and leaves a stopped, absent or masked unit as it is.
func TestTryRestart(t *testing.T) {
	tryRestart := "try-restart " + Name
	for _, tc := range []struct {
		name      string
		systemd   fakeSystemd
		masked    bool
		want      []string
		restarted bool
		wantErr   bool
	}{
		{name: "running unit", systemd: fakeSystemd{pid: 7}, want: []string{tryRestart}, restarted: true},
		{name: "stopped or absent unit"},
		{name: "masked unit", systemd: fakeSystemd{pid: 7}, masked: true},
		{name: "try-restart refused", systemd: fakeSystemd{pid: 7, failVerb: "try-restart"},
			want: []string{tryRestart}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.systemd
			h := testHost(t, &f)
			if tc.masked {
				if err := os.Symlink(os.DevNull, filepath.Join(h.Root, unitDir, Name)); err != nil {
					t.Fatal(err)
				}
			}
			restarted, err := h.TryRestart(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if restarted != tc.restarted {
				t.Errorf("restarted = %v, want %v", restarted, tc.restarted)
			}
			if !slices.Equal(f.calls, tc.want) {
				t.Errorf("systemctl calls = %v, want %v", f.calls, tc.want)
			}
		})
	}
}
