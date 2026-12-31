//go:build !containarium_client

package server

import (
	"context"
	"testing"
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
