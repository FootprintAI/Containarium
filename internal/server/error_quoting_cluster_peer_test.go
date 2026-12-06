package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/security"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3987 (#3787 slice 2d): an error built from a tenant-controlled value
// (a box or user name from the request, or a peer response body that can
// echo one) must stay one clean log line. A bare %s lets "\n" start a forged
// log line and "\x1b" drive a terminal that tails the log; %q escapes both.

// hostile carries both: a newline that would start a second log line and an
// ANSI escape.
const hostile = "evil\nFORGED level=error msg=pwned \x1b[31m"

// assertOneCleanLine fails when err is nil, or its text holds a raw line
// break or any other raw control byte.
func assertOneCleanLine(t *testing.T, err error, wantSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatal("got no error, want one built from the hostile value")
	}
	msg := err.Error()
	if !strings.Contains(msg, wantSubstr) {
		t.Fatalf("error %q does not come from the path under test (want %q in it)", msg, wantSubstr)
	}
	for i := 0; i < len(msg); i++ {
		if c := msg[i]; c < 0x20 || c == 0x7f {
			t.Errorf("error holds raw control byte %#02x at offset %d: %q", c, i, msg)
		}
	}
}

// hostilePeer answers every request with a non-200 whose body echoes the
// hostile value, the way a peer can echo a tenant's box name.
func hostilePeer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("no such box " + hostile))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// peer.go: the peer's response body is interpolated into the error.
func TestForwardCreateContainer_PeerBodyIsQuotedInTheError(t *testing.T) {
	srv := hostilePeer(t)

	_, err := peerClientFor(srv).ForwardCreateContainer("token", &pb.CreateContainerRequest{Username: "alice"})

	assertOneCleanLine(t, err, "peer returned status 500")
}

// security_server.go: an unreachable peer blocks the scan, and the error
// names the box from the request and the peer's failure reason.
func TestTriggerClamavScan_UnreachablePeerErrorIsQuoted(t *testing.T) {
	srv := hostilePeer(t)
	peer := &PeerClient{ID: "peer-a", Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
	s := serverWithPeers(peer)
	s.scanner = &security.Scanner{} // never reached: the peer path returns first

	// The caller owns the box, so the owner check lets the request through.
	box := hostile + "-container"
	_, err := s.TriggerClamavScan(tenantCtx(hostile), &pb.TriggerClamavScanRequest{ContainerName: box})

	assertOneCleanLine(t, err, "cannot trigger scan")
}
