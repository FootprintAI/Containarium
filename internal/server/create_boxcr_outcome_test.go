package server

import (
	"context"
	"errors"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	containariumv1alpha1 "github.com/footprintai/containarium/apis/containarium/v1alpha1"
	"github.com/footprintai/containarium/internal/controller"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4615: a Box CR create is accepted once the CR is written. An accepted one
// ends what earlier creates left (#4556); a refused one leaves it as it was.

// boxWriterAnswering is a BoxWriter whose API server refuses a new Box with
// refusal, or accepts it when refusal is nil.
func boxWriterAnswering(t *testing.T, refusal error) (*controller.BoxWriter, ctrlclient.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := containariumv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
			if refusal != nil {
				return refusal
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	return controller.NewBoxWriterWithClient(cl, "boxes"), cl
}

func TestCreateContainer_BoxCROutcomeAndEarlierCreates(t *testing.T) {
	for _, earlier := range []struct {
		name string
		make func(*testing.T) *ContainerServer
	}{
		{
			name: "failed on this daemon",
			make: func(t *testing.T) *ContainerServer {
				s, _ := failedEarlierCreate(t)
				return s
			},
		},
		{
			name: "failed on a peer",
			make: func(t *testing.T) *ContainerServer {
				s := newFailedCreateHost(t, false).s
				s.peerPool, _ = fakePeerWith(t, peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)})
				createAlice(t, s, "remote")
				wantFailedCreate(t, s, "after the forwarded create")
				return s
			},
		},
	} {
		for _, refusal := range []error{nil, errors.New("admission webhook refused the Box")} {
			name := earlier.name + ", accepted"
			if refusal != nil {
				name = earlier.name + ", refused"
			}
			t.Run(name, func(t *testing.T) {
				s := earlier.make(t)
				writer, cl := boxWriterAnswering(t, refusal)
				s.boxWriter = writer

				got, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"})

				written := cl.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "boxes", Name: "alice"}, &containariumv1alpha1.Box{}) == nil
				if written != (refusal == nil) {
					t.Errorf("Box written = %v", written)
				}
				if refusal != nil {
					if !errors.Is(err, refusal) {
						t.Fatalf("err = %v, want it to wrap the refusal", err)
					}
					wantFailedCreate(t, s, "after a refused Box CR create")
					return
				}
				if err != nil {
					t.Fatalf("create: %v", err)
				}
				if st := got.GetContainer().GetState(); st != pb.ContainerState_CONTAINER_STATE_CREATING {
					t.Errorf("answered %v, want CREATING", st)
				}
				if st, ok := aliceState(s); ok {
					t.Errorf("still reports %v from the earlier create", st)
				}
				if s.loadFailedCreation("alice") != nil || s.loadForwardedCreation("alice") != nil {
					t.Error("an earlier create is still tracked")
				}
			})
		}
	}
}
