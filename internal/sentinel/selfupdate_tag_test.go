package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestValidateReleaseTag(t *testing.T) {
	for _, ok := range []string{"v0.48.0", "v1.2.3", "v10.20.30-rc.1", "v0.1.0-beta"} {
		if err := validateReleaseTag(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "v1", "0.48.0", "v0.48.0/../../other/repo/releases/download/x", "v0.48.0/..", "../v1.0.0", "v1.0.0?x=1", "v1.0.0#f", "v1.0.0%2f..", "v1.0.0 ", "v1.0.0\n", "latest"} {
		err := validateReleaseTag(bad)
		if err == nil {
			t.Errorf("%q should be rejected", bad)
			continue
		}
		if !errors.Is(err, errInvalidReleaseTag) {
			t.Errorf("%q: error %v is not errInvalidReleaseTag", bad, err)
		}
	}
}

// releaseDownloads points the release download base URL at a local server
// for the test and returns the number of requests that server has received.
func releaseDownloads(t *testing.T) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "not a release", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	old := githubReleaseBaseURL
	githubReleaseBaseURL = srv.URL
	t.Cleanup(func() { githubReleaseBaseURL = old })
	return &hits
}

func TestFetchAndInstallRelease_RejectsTraversalBeforeAnyRequest(t *testing.T) {
	hits := releaseDownloads(t)
	err := fetchAndInstallRelease(context.Background(), "v1.0.0/../../x", t.TempDir()+"/bin")
	if !errors.Is(err, errInvalidReleaseTag) {
		t.Fatalf("error = %v, want errInvalidReleaseTag", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d download request(s) were made for a rejected tag, want 0", n)
	}
}

// postFetchRelease posts tag to the handler and returns the status and the
// decoded JSON error message.
func postFetchRelease(t *testing.T, tag string) (int, string) {
	t.Helper()
	body, err := json.Marshal(fetchReleaseRequest{Tag: tag})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sentinel/fetch-release", strings.NewReader(string(body)))
	fetchReleaseHandler(t.TempDir()+"/bin").ServeHTTP(rec, req)
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("tag %q: response body %q is not JSON: %v", tag, rec.Body.String(), err)
	}
	return rec.Code, out.Error
}

func TestFetchReleaseHandler_RejectsBadTagBeforeAnyRequest(t *testing.T) {
	hits := releaseDownloads(t)
	for _, tag := range []string{
		"v1.0.0/../../x",
		"1.0.0/../../x", // the handler adds the v prefix before it checks
		"v1.0.0?x=1",
		"v1.0.0#f",
		`v1.0.0"quoted`,
		"main",
	} {
		code, msg := postFetchRelease(t, tag)
		if code != http.StatusBadRequest {
			t.Errorf("tag %q: status = %d, want 400", tag, code)
		}
		if !strings.Contains(msg, "invalid release tag") {
			t.Errorf("tag %q: error = %q, want it to say the tag is invalid", tag, msg)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d download request(s) were made for rejected tags, want 0", n)
	}
}

func TestFetchReleaseHandler_LatestResolvingToBadTagIsUpstreamError(t *testing.T) {
	hits := releaseDownloads(t)
	old := latestReleaseTag
	latestReleaseTag = func(context.Context) (string, error) { return "v1.0.0/../../x", nil }
	t.Cleanup(func() { latestReleaseTag = old })

	code, msg := postFetchRelease(t, "latest")
	if code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502: the caller sent a valid request", code)
	}
	if !strings.Contains(msg, "invalid release tag") {
		t.Errorf("error = %q, want it to say the tag is invalid", msg)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d download request(s) were made, want 0", n)
	}
}
