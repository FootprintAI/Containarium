//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"testing"
)

// The startup auto-detect decides whether the server ever runs
// EnsureVictoriaMetrics: an address skips it. So an unfinished metrics
// container must not give one, or its setup is never resumed (#4746).
func TestDetectCoreVictoriaMetricsURL(t *testing.T) {
	const key = "user.containarium.setup"
	const url = "http://10.0.0.3:8428"
	pending := fakePostgresHost{ip: "10.0.0.3", config: map[string]string{key: "pending"}}
	unreadable := fakePostgresHost{ip: "10.0.0.3", configErr: errors.New("boom")}
	tests := []struct {
		name       string
		host       fakePostgresHost
		appHosting bool
		want       string
	}{
		{"setup complete", fakePostgresHost{ip: "10.0.0.3", config: map[string]string{key: "complete"}}, true, url},
		{"created before the marker existed", fakePostgresHost{ip: "10.0.0.3", config: map[string]string{}}, true, url},
		{"setup unfinished", pending, true, ""},
		{"marker unreadable", unreadable, true, ""},
		// Without app hosting the server never runs setup, so dropping the
		// address would only turn monitoring off.
		{"setup unfinished, no app hosting", pending, false, url},
		{"marker unreadable, no app hosting", unreadable, false, url},
		{"no container", fakePostgresHost{findErr: errors.New("none")}, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := detectCoreVictoriaMetricsURL(tt.host, tt.appHosting, t.Logf); got != tt.want {
				t.Errorf("URL = %q, want %q", got, tt.want)
			}
		})
	}
}
