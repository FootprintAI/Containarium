package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// countReleaseRequests points release downloads at a local server and returns
// the number of requests it has received.
func countReleaseRequests(t *testing.T) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	pointReleasesAt(t, srv.URL)
	return &hits
}

var malformedUpgradeTags = []string{"v1.0.0/x", "../v1.0.0", "v1.0.0?x=1", "v1.0.0-01", "0.99.0", "main"}

func TestRunGitHubUpgrade_MalformedTagMakesNoRequest(t *testing.T) {
	hits := countReleaseRequests(t)
	stubRestartAfterGitHubSwap(t)
	binaryPath := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, binaryPath, "#!/bin/sh\necho old\n")

	for _, tag := range malformedUpgradeTags {
		// allowDowngrade does not relax the format check.
		if changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", tag, false, true); err == nil || changed {
			t.Errorf("tag %q: changed=%v err=%v, want a refusal", tag, changed, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d request(s) made for malformed tags, want 0", n)
	}
}

// The refusal is on the RPC itself, and comes before the backend is looked
// up, so a malformed tag is not forwarded to a peer either.
func TestTriggerUpgrade_MalformedTagIsInvalidArgument(t *testing.T) {
	countReleaseRequests(t)
	for _, backend := range []string{"", "some-peer"} {
		for _, tag := range malformedUpgradeTags {
			s := &ContainerServer{binaryPath: filepath.Join(t.TempDir(), "containariumd")}
			_, err := s.TriggerUpgrade(adminUpgradeCtx(), &pb.TriggerUpgradeRequest{BackendId: backend, GithubTag: tag})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("backend %q tag %q: code = %v (err %v), want InvalidArgument", backend, tag, status.Code(err), err)
			}
		}
	}
}

// "latest" is resolved to a concrete tag, which is held to the same format.
func TestRunGitHubUpgrade_LatestIsResolvedThenValidated(t *testing.T) {
	for _, tc := range []struct {
		resolved    string
		wantChanged bool
	}{{"v0.119.0", true}, {"v0.119.0/x", false}} {
		t.Run(tc.resolved, func(t *testing.T) {
			stubRunningVersion(t, "0.118.0")
			orig := resolveLatestRelease
			resolveLatestRelease = func(context.Context) (string, error) { return tc.resolved, nil }
			t.Cleanup(func() { resolveLatestRelease = orig })

			var path atomic.Value
			fake := fakeGitHubRelease(t, githubUpgradeBinaryName, okScript)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path.Store(r.URL.Path)
				fake.Config.Handler.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			pointReleasesAt(t, srv.URL)
			stubRestartAfterGitHubSwap(t)
			binaryPath := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, binaryPath, "#!/bin/sh\necho old\n")

			changed, err := runGitHubUpgrade(context.Background(), binaryPath, "", "latest", false, false)
			if changed != tc.wantChanged || (err == nil) != tc.wantChanged {
				t.Fatalf("changed=%v err=%v, want changed=%v", changed, err, tc.wantChanged)
			}
			if got, want := path.Load(), any("/"+tc.resolved+"/"+githubUpgradeBinaryName); tc.wantChanged && got != want {
				t.Errorf("downloaded %v, want %v", got, want)
			}
			if !tc.wantChanged && path.Load() != nil {
				t.Errorf("requested %v for a malformed tag, want no request", path.Load())
			}
		})
	}
}
