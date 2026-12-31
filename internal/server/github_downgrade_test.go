package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/releases"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestCheckDowngrade(t *testing.T) {
	cases := []struct {
		name         string
		running, tag string
		allow        bool
		wantRefuse   bool
	}{
		{"older tag refused", "0.118.0", "v0.117.0", false, true},
		{"older tag, allowed", "0.118.0", "v0.117.0", true, false},
		{"equal tag", "0.118.0", "v0.118.0", false, false},
		{"newer tag", "0.118.0", "v0.119.0", false, false},
		{"tag without v prefix, older", "0.118.0", "0.100.0", false, true},
		{"numeric not lexical: 0.9.0 < 0.118.0", "0.118.0", "v0.9.0", false, true},
		{"numeric not lexical: 0.118.0 > 0.99.0 is newer", "0.99.0", "v0.118.0", false, false},
		{"pre-release of running release is older", "0.118.0", "v0.118.0-rc1", false, true},
		{"release is newer than running pre-release", "0.118.0-rc1", "v0.118.0", false, false},
		{"latest is a name, resolved by the caller", "0.118.0", "latest", false, false},
		{"unparseable running version (dev build)", "dev", "v0.1.0", false, false},
		{"empty running version", "", "v0.1.0", false, false},
		{"unparseable tag", "0.118.0", "not-a-version", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := releases.CheckDowngrade(tc.running, tc.tag, tc.allow)
			if tc.wantRefuse {
				if err == nil {
					t.Fatalf("CheckDowngrade(%q, %q, %v) = nil, want refusal", tc.running, tc.tag, tc.allow)
				}
				if !strings.Contains(err.Error(), "--allow-downgrade") {
					t.Errorf("error %q does not name --allow-downgrade", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckDowngrade(%q, %q, %v) = %v, want nil", tc.running, tc.tag, tc.allow, err)
			}
		})
	}
}

func stubRunningVersion(t *testing.T, v string) {
	t.Helper()
	orig := runningVersion
	runningVersion = func() string { return v }
	t.Cleanup(func() { runningVersion = orig })
}

func TestRunGitHubUpgrade_RefusesDowngradeBeforeAnyFetch(t *testing.T) {
	stubRunningVersion(t, "0.118.0")
	calls := stubRestartAfterGitHubSwap(t)
	binaryPath := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, binaryPath, "#!/bin/sh\necho old\n")

	// No fake release server is set up: a refusal must not touch the network.
	changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", "v0.117.0", false, false)
	if err == nil || changed {
		t.Fatalf("got changed=%v err=%v, want refusal", changed, err)
	}
	if !strings.Contains(err.Error(), "--allow-downgrade") {
		t.Errorf("error %q does not name --allow-downgrade", err)
	}
	got, _ := os.ReadFile(binaryPath)
	if string(got) != "#!/bin/sh\necho old\n" {
		t.Errorf("binary was modified on a refused downgrade")
	}
	_ = calls
}

func TestRunGitHubUpgrade_AllowDowngradeInstallsOlderTag(t *testing.T) {
	stubRunningVersion(t, "0.118.0")
	srv := fakeGitHubRelease(t, githubUpgradeBinaryName, okScript)
	pointReleasesAt(t, srv.URL)
	stubRestartAfterGitHubSwap(t)
	binaryPath := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, binaryPath, "#!/bin/sh\necho old\n")

	changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", "v0.117.0", false, true)
	if err != nil || !changed {
		t.Fatalf("got changed=%v err=%v, want a swap with allowDowngrade", changed, err)
	}
}

func TestRunGitHubUpgrade_NewerAndEqualTagsProceed(t *testing.T) {
	for _, tag := range []string{"v0.118.0", "v0.119.0"} {
		t.Run(tag, func(t *testing.T) {
			stubRunningVersion(t, "0.118.0")
			srv := fakeGitHubRelease(t, githubUpgradeBinaryName, okScript)
			pointReleasesAt(t, srv.URL)
			stubRestartAfterGitHubSwap(t)
			binaryPath := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, binaryPath, "#!/bin/sh\necho old\n")

			changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", tag, false, false)
			if err != nil || !changed {
				t.Fatalf("got changed=%v err=%v, want a swap", changed, err)
			}
		})
	}
}

// A refused downgrade is reported on the RPC itself, not as a failed async job
// the caller has to poll for.
func TestTriggerUpgrade_RefusesDowngradeSynchronously(t *testing.T) {
	stubRunningVersion(t, "0.118.0")
	s := &ContainerServer{binaryPath: filepath.Join(t.TempDir(), "containariumd")}
	_, err := s.TriggerUpgrade(adminUpgradeCtx(), &pb.TriggerUpgradeRequest{GithubTag: "v0.117.0"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %v (err %v), want FailedPrecondition", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "--allow-downgrade") {
		t.Errorf("error %q does not name --allow-downgrade", err)
	}
}

func stubLatestRelease(t *testing.T, tag string, err error) {
	t.Helper()
	orig := resolveLatestRelease
	resolveLatestRelease = func(context.Context) (string, error) { return tag, err }
	t.Cleanup(func() { resolveLatestRelease = orig })
}

// "latest" follows the same rule as naming the tag it resolves to.
func TestRunGitHubUpgrade_LatestFollowsDowngradeRule(t *testing.T) {
	for _, tc := range []struct {
		name, running, latest string
		allow, wantChanged    bool
	}{
		{"older refused", "0.119.0", "v0.118.0", false, false},
		{"older allowed", "0.119.0", "v0.118.0", true, true},
		{"equal proceeds", "0.118.0", "v0.118.0", false, true},
		{"newer proceeds", "0.118.0", "v0.119.0", false, true},
		{"dev build proceeds", "dev", "v0.118.0", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubRunningVersion(t, tc.running)
			stubLatestRelease(t, tc.latest, nil)
			stubRestartAfterGitHubSwap(t)
			binaryPath := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, binaryPath, "#!/bin/sh\necho old\n")

			if tc.wantChanged {
				pointReleasesAt(t, fakeGitHubRelease(t, githubUpgradeBinaryName, okScript).URL)
				changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", "latest", false, tc.allow)
				if err != nil || !changed {
					t.Fatalf("got changed=%v err=%v, want a swap", changed, err)
				}
				return
			}

			hits := countReleaseRequests(t)
			changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", "latest", false, tc.allow)
			if err == nil || changed || !strings.Contains(err.Error(), "--allow-downgrade") {
				t.Fatalf("got changed=%v err=%v, want a refusal naming --allow-downgrade", changed, err)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("%d download request(s) made on a refusal, want 0", n)
			}
		})
	}
}

func TestTriggerUpgrade_LatestRefusesDowngradeSynchronously(t *testing.T) {
	stubRunningVersion(t, "0.119.0")
	stubLatestRelease(t, "v0.118.0", nil)
	hits := countReleaseRequests(t)
	s := &ContainerServer{binaryPath: filepath.Join(t.TempDir(), "containariumd")}
	_, err := s.TriggerUpgrade(adminUpgradeCtx(), &pb.TriggerUpgradeRequest{GithubTag: "latest"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %v (err %v), want FailedPrecondition", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "--allow-downgrade") {
		t.Errorf("error %q does not name --allow-downgrade", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d download request(s) made on a refusal, want 0", n)
	}
}
