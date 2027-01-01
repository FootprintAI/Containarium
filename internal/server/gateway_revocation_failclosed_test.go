//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/modelgateway"
)

// While the revocation list is pending, the live adapter answers "not revoked"
// by default and "cannot tell" when fail-closed is on.
func TestLiveGatewayRevocations_PendingStore(t *testing.T) {
	for _, failClosed := range []bool{false, true} {
		l := newLiveGatewayRevocations()
		l.failClosed = failClosed
		revoked, err := l.IsRevoked(context.Background(), "jti")
		if revoked || (err != nil) != failClosed {
			t.Errorf("failClosed=%v: revoked=%v err=%v", failClosed, revoked, err)
		}
	}
}

// The in-memory stand-in would answer "nothing revoked" for an owner revoked
// before a restart, so fail-closed gets no store, which the gateway refuses on.
func TestGatewayOwnerRevocations_FailClosedHasNoStandIn(t *testing.T) {
	if got := gatewayOwnerRevocations(nil, true); got != nil {
		t.Errorf("fail-closed without a durable store = %T, want a nil interface", got)
	}
	if _, ok := gatewayOwnerRevocations(nil, false).(*modelgateway.MemOwnerRevocations); !ok {
		t.Error("the default without a durable store must stay the in-memory one")
	}
}

func TestGatewayModelListError_NamesNoAddress(t *testing.T) {
	err := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 8080}, Err: errors.New("refused")}
	got := gatewayModelListError("acmeai", "user:alice", err).Error()
	if strings.Contains(got, "203.0.113.9") || !strings.Contains(got, "could not connect") {
		t.Errorf("error = %q, want the kind of failure and no address", got)
	}
	for _, code := range []int{401, 429, 502} {
		err := &modelgateway.UpstreamStatusError{Provider: "acmeai", StatusCode: code, Body: "no backend at 203.0.113.9:8080"}
		got := gatewayModelListError("acmeai", "user:alice", err).Error()
		if strings.Contains(got, "203.0.113.9") || !strings.Contains(got, strconv.Itoa(code)) {
			t.Errorf("status %d: error = %q, want the status and not the provider's text", code, got)
		}
	}
}
