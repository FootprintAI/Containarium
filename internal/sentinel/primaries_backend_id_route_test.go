package sentinel

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// connectedSpot adds a connected tunnel to the registry and returns a count of
// the streams the sentinel opens to it.
func connectedSpot(t *testing.T, reg *TunnelRegistry, id string) *atomic.Int32 {
	t.Helper()
	sentinelSide, hostSide := net.Pipe()
	session, err := yamux.Client(sentinelSide, nil)
	require.NoError(t, err)
	host, err := yamux.Server(hostSide, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close(); _ = host.Close() })

	opened := &atomic.Int32{}
	go func() {
		for {
			stream, err := host.Accept()
			if err != nil {
				return
			}
			opened.Add(1)
			// Read the port header, then hang up so a routed client fails fast.
			_, _ = io.ReadFull(stream, make([]byte, 2))
			_ = stream.Close()
		}
	}()
	reg.spots[id] = &TunnelSpot{ID: id, Session: session}
	return opened
}

// On a sentinel that also accepts tunnels, a primary registered over HTTP is
// dialed at its registered address, whether or not a tunnel is connected under
// the daemon's backend id.
func TestPrimariesHandler_HTTPPrimaryRoutedToItsAddress(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tunnelConnected bool
	}{
		{name: "no tunnel of that name"},
		{name: "a tunnel of that name is connected", tunnelConnected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primaryAddr, primaryHits := startEchoListener(t, "PRIMARY")
			fallbackAddr, fallbackHits := startEchoListener(t, "FALLBACK")
			ip, port, err := net.SplitHostPort(primaryAddr)
			require.NoError(t, err)

			m := &Manager{backends: NewBackendPool(), primaries: NewPrimaryRegistry(), hmacSecret: []byte(testPrimariesSecret)}
			m.SetTunnelRegistry(NewTunnelRegistry())
			opened := &atomic.Int32{}
			if tc.tunnelConnected {
				opened = connectedSpot(t, m.tunnelRegistry, "host-1")
			}
			srv := httptest.NewServer(buildBinaryServerMux("/nonexistent/containarium", m))
			t.Cleanup(srv.Close)

			body := fmt.Sprintf(`{"pool":"prod","hostname":"prod.example.com","ip":%q,"port":%s,"backend_id":"host-1"}`, ip, port)
			code, resp := doPrimaries(t, srv, http.MethodPost, "/sentinel/primaries", testPrimariesSecret, true, strings.NewReader(body))
			require.Equal(t, http.StatusCreated, code, resp)

			got := dialThroughHandler(t, m.buildSNIRoutingHandler(fallbackAddr), &tls.Config{
				ServerName: "prod.example.com", InsecureSkipVerify: true,
			})
			assert.Equal(t, "PRIMARY", got)
			assert.Equal(t, 1, primaryHits())
			assert.Equal(t, 0, fallbackHits())
			assert.Zero(t, opened.Load(), "the tunnel must not be dialed")
		})
	}
}
