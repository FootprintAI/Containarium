package server

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

// #4861: with no forwarded create recorded, a local delete that fails with
// something other than not found must return that local error and must not
// forward the delete to a peer.
func TestDeleteContainer_LocalDeleteErrorDoesNotForwardToPeer(t *testing.T) {
	for _, force := range []bool{false, true} {
		name := "plain"
		if force {
			name = "force"
		}
		t.Run(name, func(t *testing.T) {
			var onPeer atomic.Int32
			h := newFailedCreateHost(t, false)
			h.instances[aliceBox] = true
			h.deleteErr = errors.New("storage busy")
			h.s.peerPool, _ = fakePeerWith(t, peerScript{
				list:     aliceListed,
				onDelete: func() { onPeer.Add(1) },
			})

			resp, err := deleteAliceResp(h.s, force)
			if err == nil || !strings.Contains(err.Error(), "storage busy") {
				t.Fatalf("delete (force=%v) = %q, %v; want local delete error containing %q", force, resp.GetMessage(), err, "storage busy")
			}
			if got := onPeer.Load(); got != 0 {
				t.Errorf("peer received %d delete(s), want 0", got)
			}
			if !h.hasInstance() {
				t.Error("local instance was unexpectedly removed")
			}
		})
	}
}

// #4861: when a local delete fails with a non-not-found error and a peer is
// unreachable, return the local delete error rather than an unreachable-peer
// error.
func TestDeleteContainer_LocalDeleteErrorIgnoresUnreachablePeer(t *testing.T) {
	h := newFailedCreateHost(t, false)
	h.instances[aliceBox] = true
	h.deleteErr = errors.New("storage busy")
	h.s.peerPool = NewPeerPool("local", "", []string{"down=127.0.0.1:1"}, "")

	resp, err := deleteAliceResp(h.s, false)
	if err == nil || !strings.Contains(err.Error(), "storage busy") {
		t.Fatalf("delete = %q, %v; want local delete error containing %q", resp.GetMessage(), err, "storage busy")
	}
}
