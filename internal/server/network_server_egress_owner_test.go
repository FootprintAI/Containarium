package server

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/internal/egressproxy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// StartEgressProxy must only relay to a host-loopback listener owned by the
// calling box's own account, i.e. the listener its `ssh -R` opened (#3967).
// Two boxes share the fake host: alice (uid 1001, listener on 40001) and bob
// (uid 1002, listener on 40002); a daemon socket (uid 0) holds 8080.

const egressOwnerFakeTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C41 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 11 1 0000000000000000 100 0 0 10 0
   1: 0100007F:9C42 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 12 1 0000000000000000 100 0 0 10 0
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13 1 0000000000000000 100 0 0 10 0
`

func egressOwnerTestServer(t *testing.T) *NetworkServer {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(egressOwnerFakeTCP), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net", "tcp6"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	uids := map[string]uint32{"alice": 1001, "bob": 1002}
	return &NetworkServer{
		proxyIP:     "10.0.0.1", // synthetic bridge gateway, never bound here
		egressOwner: &egressproxy.LoopbackOwner{ProcRoot: root},
		lookupHostAccountUID: func(account string) (uint32, error) {
			uid, ok := uids[account]
			if !ok {
				return 0, fmt.Errorf("unknown account %q", account)
			}
			return uid, nil
		},
	}
}

func TestStartEgressProxy_RefusesListenerNotOwnedByBox(t *testing.T) {
	cases := []struct {
		name   string
		caller string
		box    string
		port   int32
	}{
		{name: "box A names box B's listener", caller: "alice", box: "alice", port: 40002},
		{name: "box B names box A's listener", caller: "bob", box: "bob-container", port: 40001},
		{name: "no listener on the port", caller: "alice", box: "alice", port: 40003},
		{name: "daemon-owned port", caller: "alice", box: "alice-container", port: 8080},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := egressOwnerTestServer(t)
			_, err := srv.StartEgressProxy(tenantCtxWithRoutesWrite(tc.caller), &pb.StartEgressProxyRequest{
				ContainerName: tc.box,
				UpstreamPort:  tc.port,
			})
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("got %v, want PermissionDenied", err)
			}
		})
	}
}

// TestStartEgressProxy_AdminStillBoundToBoxAccount: an admin (the control
// plane acting for a user) names the box, and the listener must still be that
// box account's.
func TestStartEgressProxy_AdminStillBoundToBoxAccount(t *testing.T) {
	srv := egressOwnerTestServer(t)
	_, err := srv.StartEgressProxy(adminCtx(), &pb.StartEgressProxyRequest{
		ContainerName: "alice",
		UpstreamPort:  40002,
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("got %v, want PermissionDenied", err)
	}
}

// TestStartEgressProxy_OwnListenerPassesOwnerCheck: the caller's own ssh -R
// listener clears the owner check. The server has no container backend here,
// so the call stops at the next step (Unavailable) instead of a refusal.
func TestStartEgressProxy_OwnListenerPassesOwnerCheck(t *testing.T) {
	srv := egressOwnerTestServer(t)
	_, err := srv.StartEgressProxy(tenantCtxWithRoutesWrite("alice"), &pb.StartEgressProxyRequest{
		ContainerName: "alice",
		UpstreamPort:  40001,
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("got %v, want Unavailable (past the owner check, no backend)", err)
	}
}

// TestStartEgressProxy_UnknownHostAccount: a box with no host account cannot
// own a listener, so the request is refused before any relay starts.
func TestStartEgressProxy_UnknownHostAccount(t *testing.T) {
	srv := egressOwnerTestServer(t)
	_, err := srv.StartEgressProxy(tenantCtxWithRoutesWrite("carol"), &pb.StartEgressProxyRequest{
		ContainerName: "carol",
		UpstreamPort:  40001,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
}
