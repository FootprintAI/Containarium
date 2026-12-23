package server

import (
	"context"
	"log"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// WakeForSSH starts owner's stopped box for an inbound SSH login (#4530). It
// is StartContainer with respect_hold, so a held box stays stopped and the
// autostart restore, stop bookkeeping and storage unlock happen as for any
// other start. It acts as the owner, not as the daemon: the caller proved only
// that it is a login of this box.
//
// Error messages are shown to the login, so a backend cause goes to the
// daemon log instead.
func (s *ContainerServer) WakeForSSH(ctx context.Context, owner string) (alreadyRunning bool, err error) {
	// Only a box on this host: the SSH session continues here, so a start
	// forwarded to a peer would not help it.
	cur, err := s.manager.Get(owner)
	if err != nil && !incus.IsNotFound(err) {
		log.Printf("[wake] box=%q reason=wake-on-ssh: read state: %v", owner, err)
		return false, status.Error(codes.Internal, "the daemon could not read the state of the box")
	}
	if err != nil || cur == nil {
		return false, status.Error(codes.NotFound, "there is no box for this login on this host")
	}
	if cur.State == "Running" {
		return true, nil
	}

	ctx = auth.ContextWithClaims(ctx, &auth.Claims{Username: owner, Scopes: []string{auth.ScopeContainersWrite}})
	if _, err := s.StartContainer(ctx, &pb.StartContainerRequest{Username: owner, RespectHold: true}); err != nil {
		if s.boxHeld(owner) {
			log.Printf("[wake] refused box=%q reason=wake-on-ssh: held", owner)
			return false, status.Error(codes.FailedPrecondition,
				"the box is held by the operator and was not started; ask the operator to release it")
		}
		log.Printf("[wake] failed box=%q reason=wake-on-ssh: %v", owner, err)
		return false, status.Error(codes.Internal, "the daemon failed to start the box; the operator can find the reason in the daemon log")
	}
	log.Printf("[wake] started box=%q reason=wake-on-ssh", owner)
	return false, nil
}
