package server

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// #4102: daemon calls to sentinel-discovered peers are not supported yet (the
// sentinel's /peer/ proxy accepts only the admin secret). An operator whose
// daemon has a sentinel is told so once at startup, on http and https alike;
// a daemon without a sentinel is not.
func TestLogDiscoveredPeerPolicy_SaysDiscoveredPeersUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name, sentinelURL string
		want              bool
	}{
		{"https sentinel", "https://10.0.0.1:8889", true},
		{"http sentinel", "http://10.0.0.1:8888", true},
		{"no sentinel", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&buf)
			t.Cleanup(func() { log.SetOutput(prev) })

			NewPeerPool("local", tc.sentinelURL, nil, "").LogDiscoveredPeerPolicy()

			got := strings.Contains(buf.String(), "not supported yet")
			if got != tc.want {
				t.Fatalf("unsupported notice logged = %v, want %v; log:\n%s", got, tc.want, buf.String())
			}
		})
	}
}
