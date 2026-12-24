//go:build !windows && !containarium_client

package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// --allow-downgrade reaches the sentinel as allow_downgrade and is omitted
// when unset.
func TestRunSentinelFetchRelease_SendsAllowDowngrade(t *testing.T) {
	for _, allow := range []bool{false, true} {
		var got map[string]json.RawMessage
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Errorf("decode body: %v", err)
			}
		}))
		t.Cleanup(srv.Close)

		url, tag, secret, down := sentinelFetchReleaseSentinelURL, sentinelFetchReleaseTag, sentinelFetchReleaseSecret, sentinelFetchReleaseDowngrade
		t.Cleanup(func() {
			sentinelFetchReleaseSentinelURL, sentinelFetchReleaseTag, sentinelFetchReleaseSecret, sentinelFetchReleaseDowngrade = url, tag, secret, down
		})
		sentinelFetchReleaseSentinelURL, sentinelFetchReleaseTag = srv.URL, "v0.50.0"
		sentinelFetchReleaseSecret, sentinelFetchReleaseDowngrade = "fetch-release-test-secret-32-bytes!", allow

		if err := runSentinelFetchRelease(sentinelFetchReleaseCmd, nil); err != nil {
			t.Fatalf("allow=%v: %v", allow, err)
		}
		if string(got["tag"]) != `"v0.50.0"` {
			t.Errorf("allow=%v: tag on the wire = %s", allow, got["tag"])
		}
		if v, present := got["allow_downgrade"]; present != allow || (allow && string(v) != "true") {
			t.Errorf("allow=%v: allow_downgrade on the wire = %s (present=%v)", allow, v, present)
		}
	}
}
