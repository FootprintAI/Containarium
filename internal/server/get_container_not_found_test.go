package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// nilBoxes answers a missing box as the Kubernetes backend does: nil, nil.
type nilBoxes struct{ box.BoxBackend }

func (nilBoxes) Get(context.Context, box.BoxRef) (*box.BoxStatus, error) { return nil, nil }

func missingBoxHosts(t *testing.T) map[string]*ContainerServer {
	t.Helper()
	return map[string]*ContainerServer{
		"incus answers not found":    newFailedCreateHost(t, false).s,
		"the backend returns no box": {boxBackend: nilBoxes{}, pendingCreations: map[string]*PendingCreation{}},
	}
}

// joinRealPeer joins s as peer "other", served as a daemon serves it: the
// generated REST handler with the gateway's error handler. Its list is empty.
func joinRealPeer(t *testing.T, pool *PeerPool, s *ContainerServer) {
	t.Helper()
	// The subject reaches the handler as gRPC metadata, as behind the gateway.
	subject, _ := metadata.FromIncomingContext(asyncCreateCtx(context.Background()))
	mux := runtime.NewServeMux(runtime.WithErrorHandler(gateway.ErrorHandler),
		runtime.WithMetadata(func(context.Context, *http.Request) metadata.MD { return subject }))
	if err := pb.RegisterContainerServiceHandlerServer(context.Background(), mux, s); err != nil {
		t.Fatalf("register: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/containers" {
			_, _ = w.Write([]byte(`{"containers":[]}`))
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.peers["other"] = &PeerClient{ID: "other", Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
}

// #4791: a create's peer that no longer has the box must read as gone, not as
// a peer that cannot answer.
func TestGetContainer_OlderBoxAnswersWhenARealPeerNoLongerHasTheNewerOne(t *testing.T) {
	for name, peer := range missingBoxHosts(t) {
		t.Run(name, func(t *testing.T) {
			s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
			s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
			joinRealPeer(t, s.peerPool, peer)
			// As a create sent while "remote" listed the box records it.
			s.applyForwardedCreation("alice", s.nextForwardedCreationSeq(), "other", "remote")

			wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
			if got := recordedBackend(s); got != "" {
				t.Errorf("record names %q, want none", got)
			}
		})
	}
}

func TestGetContainer_MissingBoxIsNotFoundAndAFailedReadIsNot(t *testing.T) {
	get := func(s *ContainerServer) error {
		_, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		return err
	}
	for name, s := range missingBoxHosts(t) {
		if err := get(s); status.Code(err) != codes.NotFound {
			t.Errorf("%s: err = %v, want NotFound", name, err)
		}
	}

	broken := newFailedCreateHost(t, false)
	broken.getErr = errors.New("incus is not answering")
	if err := get(broken.s); err == nil || status.Code(err) == codes.NotFound {
		t.Errorf("failed read: err = %v, want an error other than NotFound", err)
	}

	// With no box listed, a create whose peer cannot answer may still have one.
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{getStatus: http.StatusServiceUnavailable})
	s.recordForwardedCreation("alice", "remote")
	if err := get(s); err == nil || status.Code(err) == codes.NotFound {
		t.Errorf("unanswered create: err = %v, want an error other than NotFound", err)
	}
}
