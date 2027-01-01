package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	apiruntime "k8s.io/apimachinery/pkg/runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	containariumv1alpha1 "github.com/footprintai/containarium/apis/containarium/v1alpha1"
	"github.com/footprintai/containarium/internal/controller"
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
		if r.Method == http.MethodGet && r.URL.Path == "/v1/containers" {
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
			s.applyForwardedCreation("alice", s.nextForwardedCreationSeq(), "other", time.Now(), "remote")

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

// k8sNoSandbox is a Kubernetes backend whose Sandbox for the user is not there.
type k8sNoSandbox struct{ nilBoxes }

func (k8sNoSandbox) Kind() box.BackendKind { return box.KindK8s }

// boxCRHost is a daemon in Box CR mode whose operator has built nothing.
func boxCRHost(t *testing.T) (*ContainerServer, ctrlclient.Client) {
	t.Helper()
	s := newFailedCreateHost(t, false).s
	s.boxBackend = k8sNoSandbox{}
	writer, cl := boxWriterAnswering(t, nil)
	s.boxWriter = writer
	return s, cl
}

// #4791: a Box CR create is accepted before the operator builds the box. Until
// then the create's peer has no box, but it must not read as gone: the older
// box would answer a read, and a delete would remove it.
func TestOlderBoxIsLeftAloneWhileABoxCRCreateIsNotBuilt(t *testing.T) {
	var onOlder atomic.Int32
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.manager = newFailedCreateHost(t, false).s.manager
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onOlder.Add(1) }})
	peer, _ := boxCRHost(t)
	joinRealPeer(t, s.peerPool, peer)
	createAlice(t, s, "other")

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("GetContainer = %v, %v; want an Unavailable error naming backend \"other\"", got.GetContainer(), err)
	}
	if _, err := deleteAliceResp(s, false); err == nil || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("delete: err = %v, want one naming the create's backend", err)
	}
	if n := onOlder.Load(); n != 0 {
		t.Errorf("%d deletes sent to the older box's peer, want none", n)
	}
	if rec := recordedBackend(s); rec != "other" {
		t.Errorf("record names %q, want %q", rec, "other")
	}
}

func TestGetContainer_BoxCRModeIsNotFoundOnlyWithoutABoxCR(t *testing.T) {
	get := func(s *ContainerServer) error {
		_, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		return err
	}

	s, cl := boxCRHost(t)
	if err := get(s); status.Code(err) != codes.NotFound {
		t.Errorf("no Box CR: err = %v, want NotFound", err)
	}
	createAlice(t, s, "")
	if err := get(s); err == nil || status.Code(err) == codes.NotFound {
		t.Errorf("Box CR present: err = %v, want an error other than NotFound", err)
	}
	if err := cl.Delete(context.Background(), &containariumv1alpha1.Box{ObjectMeta: metav1.ObjectMeta{Namespace: "boxes", Name: "alice"}}); err != nil {
		t.Fatalf("delete Box CR: %v", err)
	}
	if err := get(s); status.Code(err) != codes.NotFound {
		t.Errorf("Box CR removed: err = %v, want NotFound", err)
	}

	scheme := apiruntime.NewScheme()
	if err := containariumv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	s.boxWriter = controller.NewBoxWriterWithClient(fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, ctrlclient.WithWatch, ctrlclient.ObjectKey, ctrlclient.Object, ...ctrlclient.GetOption) error {
			return errors.New("the API server is not answering")
		},
	}).Build(), "boxes")
	if err := get(s); err == nil || status.Code(err) == codes.NotFound {
		t.Errorf("Box CR lookup failed: err = %v, want an error other than NotFound", err)
	}
}
