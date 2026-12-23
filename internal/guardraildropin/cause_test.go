package guardraildropin

import (
	"errors"
	"os"
	"os/exec"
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

// A result that a later step turns into not covered gets a cause too.
func TestCause_FollowsFinalCoverage(t *testing.T) {
	r := withCause(withEngineError(Result{Coverage: covered}, errors.New("no engine")))
	if r.Cause != causeUnknown {
		t.Fatalf("cause = %v, want %v", r.Cause, causeUnknown)
	}
}

// The real script tells "no stamp" (1) from "cannot look" (3).
func TestStampScriptExitCodes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	sleeper := exec.Command("sleep", "30")
	sleeper.Env = []string{"HOME=" + t.TempDir()}
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	for _, tc := range []struct {
		name, pid string
		want      int
	}{
		{"live process without a stamp", strconv.Itoa(sleeper.Process.Pid), 1},
		{"no such process", "999999999", stampUnreadableExit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := exec.Command("sh", "-c", stampMTimeScript, "sh", tc.pid).Run()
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
