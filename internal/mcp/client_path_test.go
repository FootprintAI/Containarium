package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/footprintai/containarium/internal/gateway"
)

// A user name must never pick another endpoint (#4680). The server matches
// paths with the daemon's own mux, which decodes them first.
func TestClient_UsernameIsOnePathSegment(t *testing.T) {
	type hit struct{ pattern, username string }
	var hits []hit
	mux := gateway.NewRESTMux()
	for _, pattern := range []string{
		"/v1/containers", "/v1/containers/{username}", "/v1/containers/{username}/debug",
		"/v1/metrics", "/v1/metrics/{username}", "/v1/metrics/{username}/debug",
	} {
		require.NoError(t, mux.HandlePath("GET", pattern, func(w http.ResponseWriter, _ *http.Request, params map[string]string) {
			hits = append(hits, hit{pattern, params["username"]})
			_, _ = w.Write([]byte("{}"))
		}))
	}
	server := httptest.NewServer(mux)
	defer server.Close()
	client := NewClient(server.URL, "test-token")

	calls := []struct {
		name, pattern string
		call          func(username string) error
	}{
		{"GetContainer", "/v1/containers/{username}", func(u string) error { _, err := client.GetContainer(u); return err }},
		{"DebugContainer", "/v1/containers/{username}/debug", func(u string) error { _, err := client.DebugContainer(u); return err }},
		{"GetMetrics", "/v1/metrics/{username}", func(u string) error { _, err := client.GetMetrics(u); return err }},
	}
	for _, c := range calls {
		for _, username := range []string{"alice", "alice?debug=1", "alice#x", "alice%2Fdebug", "100%", "a b"} {
			t.Run(c.name+" sends "+username, func(t *testing.T) {
				hits = nil
				require.NoError(t, c.call(username))
				assert.Equal(t, []hit{{c.pattern, username}}, hits)
			})
		}
		for _, username := range []string{"alice/debug", "/", "..", ".", "../metrics"} {
			t.Run(c.name+" refuses "+username, func(t *testing.T) {
				hits = nil
				require.ErrorContains(t, c.call(username), "invalid name")
				assert.Empty(t, hits, "a refused name must not reach the daemon")
			})
		}
	}
}
