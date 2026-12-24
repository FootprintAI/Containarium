package sentinel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/version"
)

func pinRunningVersion(t *testing.T, v string) {
	t.Helper()
	orig := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = orig })
}

func TestFetchReleaseHandler_Downgrade(t *testing.T) {
	const proceeds = http.StatusInternalServerError // the fake release server answers 404
	cases := []struct {
		name, running, body, latest string
		wantStatus                  int
	}{
		{"older tag", "0.118.0", `{"tag":"v0.117.0"}`, "", http.StatusConflict},
		{"older tag without the v", "0.118.0", `{"tag":"0.9.0"}`, "", http.StatusConflict},
		{"pre-release of the running release", "0.118.0", `{"tag":"v0.118.0-rc.1"}`, "", http.StatusConflict},
		{"latest resolves to an older tag", "0.119.0-rc.1", `{"tag":"latest"}`, "v0.118.0", http.StatusConflict},
		{"older tag, allowed", "0.118.0", `{"tag":"v0.117.0","allow_downgrade":true}`, "", proceeds},
		{"same tag", "0.118.0", `{"tag":"v0.118.0"}`, "", proceeds},
		{"newer tag", "0.99.0", `{"tag":"v0.118.0"}`, "", proceeds},
		{"dev build", "dev", `{"tag":"v0.1.0"}`, "", proceeds},
		{"malformed tag, downgrade allowed", "0.118.0", `{"tag":"v0.1.0/x","allow_downgrade":true}`, "", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pinRunningVersion(t, tc.running)
			hits := releaseDownloads(t)
			old := latestReleaseTag
			latestReleaseTag = func(context.Context) (string, error) { return tc.latest, nil }
			t.Cleanup(func() { latestReleaseTag = old })

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/sentinel/fetch-release", strings.NewReader(tc.body))
			fetchReleaseHandler(t.TempDir()+"/bin").ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d (%s), want %d", rec.Code, rec.Body, tc.wantStatus)
			}
			if got, want := hits.Load() > 0, tc.wantStatus == proceeds; got != want {
				t.Errorf("download requested = %v, want %v", got, want)
			}
			if tc.wantStatus == http.StatusConflict && !strings.Contains(rec.Body.String(), "--allow-downgrade") {
				t.Errorf("body %q does not name --allow-downgrade", rec.Body)
			}
		})
	}
}
