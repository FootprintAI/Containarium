package guardraildropin

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	causeNone    = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_UNSPECIFIED
	causeShadow  = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_SERVER_MANAGED_SETTINGS_SHADOW
	causeStale   = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_HOOK_RUNNER_STALE
	causeUnknown = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_UNDETERMINED

	agentRun    = pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_AGENT_RUN
	interactive = pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_INTERACTIVE
	noneSeen    = pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_NONE_SEEN
)

type surfaces = []pb.AgentTrafficSurface

// The four inputs of the shadow cause (drop-in unchanged, client past the
// grace period, no stamp since it started, client version) and the surfaces
// seen. testUser is alice.
func TestCheck_CauseAndSurfaces(t *testing.T) {
	captured, err := os.ReadFile("testdata/ps-owners.txt")
	if err != nil {
		t.Fatal(err)
	}
	old := "41 900 alice claude\n"
	tests := []struct {
		name     string
		setup    func(*fakeBox)
		want     pb.GuardrailHookCoverage
		cause    pb.AgentTrafficCoverageCause
		surfaces surfaces
	}{
		{"all four: shadow", func(b *fakeBox) { b.ps = old }, notFiring, causeShadow, surfaces{interactive}},
		{"drop-in changed", func(b *fakeBox) { b.ps = old; b.files[DropInPath] = []byte(`{}`) }, tamperedC, causeUnknown, surfaces{interactive}},
		{"drop-in missing", func(b *fakeBox) { b.ps = old; delete(b.files, DropInPath) }, notInstalledC, causeUnknown, surfaces{interactive}},
		{"client within the grace period", func(b *fakeBox) { b.ps = "41 30 alice claude\n" }, covered, causeNone, surfaces{interactive}},
		{"stamped since start", func(b *fakeBox) { b.ps = old; b.stamps["41"] = epoch(-time.Minute) }, covered, causeNone, surfaces{interactive}},
		{"only a stamp older than the process", func(b *fakeBox) { b.ps = old; b.stamps["41"] = epoch(-time.Hour) }, notFiring, causeStale, surfaces{interactive}},
		{"stamp answer unreadable", func(b *fakeBox) { b.ps = old; b.stamps["41"] = "x" }, notFiring, causeUnknown, surfaces{interactive}},
		{"process environment unreadable", func(b *fakeBox) { b.ps = old; b.noEnviron = true }, notFiring, causeUnknown, surfaces{interactive}},
		{"stamp lookup failed", func(b *fakeBox) { b.ps = old; b.stampExit = stampLookupFailedExit }, notFiring, causeUnknown, surfaces{interactive}},
		{"client below the minimum version", func(b *fakeBox) {
			b.ps = old
			b.version = "1.0.0 (Claude Code)"
		}, tooOld, causeUnknown, surfaces{interactive}},
		{"engine not running", func(b *fakeBox) { b.ps = old; b.engineActive = false }, engineDown, causeUnknown, surfaces{interactive}},
		{"no client process", func(b *fakeBox) { b.ps = "1 99999 root systemd\n" }, covered, causeNone, surfaces{noneSeen}},
		{"no client process, not covered", func(b *fakeBox) { delete(b.files, DropInPath) }, notInstalledC, causeUnknown, surfaces{noneSeen}},
		{"agent run user", func(b *fakeBox) { b.ps = "41 900 ctn-run claude\n" }, notFiring, causeShadow, surfaces{agentRun}},
		{"both users, each once", func(b *fakeBox) {
			b.ps = "41 30 alice claude\n42 30 ctn-run claude\n43 30 alice claude\n"
		}, covered, causeNone, surfaces{agentRun, interactive}},
		{"another user's client only", func(b *fakeBox) { b.ps = "41 30 root claude\n" }, covered, causeNone, nil},
		{"process list fails", func(b *fakeBox) { b.psErr = errors.New("exec failed") }, unknownC, causeUnknown, nil},
		{"captured ps output", func(b *fakeBox) { b.ps = string(captured) }, notFiring, causeShadow, surfaces{agentRun, interactive}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, box := newTestChecker(t)
			tc.setup(box)
			got := c.check(testBox, testUser, mustCurrent(t, c))
			if got.Coverage != tc.want || got.Cause != tc.cause || !slices.Equal(got.Surfaces, tc.surfaces) {
				t.Fatalf("got %v / %v / %v (%s), want %v / %v / %v", got.Coverage, got.Cause, got.Surfaces, got.Detail, tc.want, tc.cause, tc.surfaces)
			}
		})
	}
}

// An UNKNOWN from a step after the process list was read still says what was
// running; one from before the read does not ask the box for the list, and a
// list that failed is not asked for again (#4587).
func TestCheck_SurfacesOnUnknown(t *testing.T) {
	old := "41 900 alice claude\n"
	lost := errors.New("exec failed")
	tests := []struct {
		name     string
		noEngine bool
		setup    func(*fakeBox)
		surfaces surfaces
		psRuns   int
	}{
		{"stamp lookup errors", false, func(b *fakeBox) { b.ps = old; b.stampErr = lost }, surfaces{interactive}, 1},
		{"stamp lookup errors, both users", false, func(b *fakeBox) {
			b.ps = old + "42 900 ctn-run claude\n"
			b.stampErr = lost
		}, surfaces{agentRun, interactive}, 1},
		{"stamp lookup errors, no engine configured", true, func(b *fakeBox) { b.ps = old; b.stampErr = lost }, surfaces{interactive}, 1},
		{"process list fails", false, func(b *fakeBox) { b.ps = old; b.psErr = lost }, nil, 1},
		{"engine check fails before the list is read", false, func(b *fakeBox) { b.ps = old; b.systemctlErr = lost }, nil, 0},
		{"box unreachable", false, func(b *fakeBox) { b.ps = old; b.execErr = lost }, nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, box := newTestChecker(t)
			if tc.noEngine {
				c.opts.EngineAddr, c.socket, c.engineUnit = "", "", ""
				var err error
				if c.dropIn, err = Render(c.opts.HookTimeout, "", c.opts.WrapFailedCommands, c.opts.DisableAttachments); err != nil {
					t.Fatal(err)
				}
				if err := c.install(testBox, testUser); err != nil {
					t.Fatal(err)
				}
			}
			tc.setup(box)
			got := c.check(testBox, testUser, mustCurrent(t, c))
			if got.Coverage != unknownC || !slices.Equal(got.Surfaces, tc.surfaces) || len(box.psArgs) != tc.psRuns {
				t.Fatalf("got %v / %v / %d ps runs (%s), want %v / %v / %d", got.Coverage, got.Surfaces, len(box.psArgs), got.Detail, unknownC, tc.surfaces, tc.psRuns)
			}
		})
	}
}

// A result that a later step turns into not covered gets a cause too.
func TestCause_FollowsFinalCoverage(t *testing.T) {
	r := withCause(withEngineError(Result{Coverage: covered}, errors.New("no engine")))
	if r.Cause != causeUnknown {
		t.Fatalf("cause = %v, want %v", r.Cause, causeUnknown)
	}
}

// The real script tells "no stamp" (1) from "cannot look" (3, the process;
// 4, the stamp path). Only 1 may be reported as the settings shadow (#4586).
// killOn names a command the script runs: the process is killed and reaped
// just before it, so it exits mid-script.
func TestStampScriptExitCodes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	for _, tc := range []struct {
		name   string
		env    []string
		pid    string // "" for the started process
		killOn string
		want   int
	}{
		{name: "live process without a stamp", env: []string{"HOME=" + empty}, want: 1},
		{name: "XDG_STATE_HOME alone, no stamp", env: []string{"XDG_STATE_HOME=" + empty}, want: 1},
		{name: "stamp path under a regular file", env: []string{"HOME=" + notADir}, want: stampLookupFailedExit},
		{name: "HOME unset", env: []string{}, want: stampLookupFailedExit},
		{name: "HOME relative", env: []string{"HOME=relative"}, want: stampLookupFailedExit},
		{name: "no such process", env: []string{"HOME=" + empty}, pid: "999999999", want: stampUnreadableExit},
		{name: "exits before the environment is read", env: []string{"HOME=" + empty}, killOn: "tr", want: stampUnreadableExit},
		{name: "exits before the stamp is looked up", env: []string{"HOME=" + empty}, killOn: "stat", want: stampUnreadableExit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sleeper := exec.Command("sleep", "30")
			sleeper.Env = tc.env
			if err := sleeper.Start(); err != nil {
				t.Fatal(err)
			}
			reaped := make(chan struct{})
			go func() { _ = sleeper.Wait(); close(reaped) }()
			t.Cleanup(func() { _ = sleeper.Process.Kill(); <-reaped })
			pid := tc.pid
			if pid == "" {
				pid = strconv.Itoa(sleeper.Process.Pid)
			}
			cmd := exec.Command("sh", "-c", stampMTimeScript, "sh", pid)
			if tc.killOn != "" {
				real, err := exec.LookPath(tc.killOn)
				if err != nil {
					t.Fatal(err)
				}
				shim := t.TempDir()
				body := "#!/bin/sh\nkill -9 " + pid + "\nwhile [ -e /proc/" + pid + " ]; do sleep 0.01; done\nexec " + real + " \"$@\"\n"
				if err := os.WriteFile(filepath.Join(shim, tc.killOn), []byte(body), 0o700); err != nil { // #nosec G306 -- a test shim must be executable
					t.Fatal(err)
				}
				cmd.Env = append(os.Environ(), "PATH="+shim+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
			err := cmd.Run()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != tc.want {
				t.Fatalf("err = %v, want exit %d", err, tc.want)
			}
		})
	}
}

// The process list asks for pid, elapsed time, owner and process name and
// nothing else: a command line can carry prompt text.
func TestCheck_ProcessListReadsNoCommandLine(t *testing.T) {
	c, box := newTestChecker(t)
	box.ps = "41 900 alice claude\n"
	c.check(testBox, testUser, mustCurrent(t, c))
	want := []string{"ps", "-eo", "pid=,etimes=,user:32=,comm="}
	if len(box.psArgs) != 1 || !slices.Equal(box.psArgs[0], want) {
		t.Fatalf("ps runs = %q, want one run of %q", box.psArgs, want)
	}
}
