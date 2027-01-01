package server

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	sandboxfake "sigs.k8s.io/agent-sandbox/clients/k8s/clientset/versioned/fake"

	"github.com/footprintai/containarium/pkg/core/box"
	boxk8s "github.com/footprintai/containarium/pkg/core/box/k8s"
)

// #4878: a delete that failed on a Secret, after the Sandbox was gone, is
// finished by repeating it, asked on the daemon itself and through another one.
func TestDeleteContainer_NamedRepeatFinishesAPartialDelete(t *testing.T) {
	for _, via := range []string{"the daemon itself", "another daemon"} {
		t.Run(via, func(t *testing.T) {
			ctx := context.Background()
			h, _, _ := boxPeersHost(t, "a")
			s, srv, _ := k8sDaemon(t, nil)
			cs := k8sfake.NewSimpleClientset()
			bb := boxk8s.NewWithClientset(cs, sandboxfake.NewSimpleClientset(), boxk8s.Config{BoxImage: "box", StorageClass: "standard"})
			s.boxBackend = bb
			ask, backend := s, "k8s"
			if via == "another daemon" {
				joinServer(h.s.peerPool, "k", srv)
				ask, backend = h.s, "k"
			}
			secrets := func() int {
				l, err := cs.CoreV1().Secrets("").List(ctx, metav1.ListOptions{})
				if err != nil {
					t.Fatal(err)
				}
				return len(l.Items)
			}

			if err := deleteAliceOn(ask, backend); status.Code(err) != codes.NotFound {
				t.Errorf("never had a box: err = %v, want NotFound", err)
			}
			if _, err := bb.Create(ctx, box.BoxSpec{Ref: box.BoxRef{Tenant: "alice"}, Image: "box"}); err != nil {
				t.Fatal(err)
			}
			failing := true
			cs.PrependReactor("delete", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				return failing, nil, errors.New("apiserver unavailable")
			})
			for range 2 { // the first delete, and a repeat that fails too
				if err := deleteAliceOn(ask, backend); err == nil || status.Code(err) == codes.NotFound {
					t.Fatalf("a Secret was not deleted: err = %v, want that failure", err)
				}
			}
			if n := secrets(); n != 2 {
				t.Fatalf("%d secrets after the partial delete, want 2", n)
			}

			failing = false
			if err := deleteAliceOn(ask, backend); err != nil {
				t.Errorf("repeat: %v", err)
			}
			if n := secrets(); n != 0 {
				t.Errorf("%d secrets left, want none", n)
			}
			if err := deleteAliceOn(ask, backend); status.Code(err) != codes.NotFound {
				t.Errorf("finished: err = %v, want NotFound", err)
			}
		})
	}
}
