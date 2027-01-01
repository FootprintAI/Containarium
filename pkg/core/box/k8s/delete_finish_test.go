package k8s

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	sandboxfake "sigs.k8s.io/agent-sandbox/clients/k8s/clientset/versioned/fake"

	"github.com/footprintai/containarium/pkg/core/box"
)

func finishBackend() (*Backend, *fake.Clientset, *sandboxfake.Clientset) {
	cs, sc := fake.NewSimpleClientset(), sandboxfake.NewSimpleClientset()
	return NewWithClientset(cs, sc, Config{BoxImage: "box", StorageClass: "standard"}), cs, sc
}

var errAPI = errors.New("apiserver unavailable")

// failOnce makes the next matching call to name ("" for any) fail.
func failOnce(f *k8stesting.Fake, verb, resource, name string) {
	failed := false
	f.PrependReactor(verb, resource, func(a k8stesting.Action) (bool, runtime.Object, error) {
		if d, ok := a.(k8stesting.DeleteAction); ok && name != "" && d.GetName() != name {
			return false, nil, nil
		}
		if failed {
			return false, nil, nil
		}
		failed = true
		return true, nil, errAPI
	})
}

func mustCreate(t *testing.T, b *Backend, tenant string) {
	t.Helper()
	if _, err := b.Create(context.Background(), box.BoxSpec{Ref: box.BoxRef{Tenant: tenant}, Image: "x"}); err != nil {
		t.Fatalf("Create %s: %v", tenant, err)
	}
}

func wantFinish(t *testing.T, b *Backend, tenant string, want bool) {
	t.Helper()
	got, err := b.FinishDelete(context.Background(), box.BoxRef{Tenant: tenant})
	if err != nil || got != want {
		t.Errorf("FinishDelete(%s) = %v, %v; want %v, nil", tenant, got, err, want)
	}
}

// leftOf counts the tenant's Secrets and NetworkPolicies.
func leftOf(t *testing.T, cs *fake.Clientset, tenant string) (secrets, policies int) {
	t.Helper()
	ctx := context.Background()
	sl, err := cs.CoreV1().Secrets("tenant-"+tenant).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pl, err := cs.NetworkingV1().NetworkPolicies("tenant-"+tenant).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return len(sl.Items), len(pl.Items)
}

// #4878: whichever step failed after the Sandbox was gone, the delete can be
// finished, once, and only that tenant's objects go.
func TestFinishDelete_AfterAPartialDelete(t *testing.T) {
	for _, tc := range []struct{ name, verb, resource, object string }{
		{"network policy", "delete", "networkpolicies", "default-deny"},
		{"first secret", "delete", "secrets", secretName("alice")},
		{"second secret", "delete", "secrets", hostKeySecretName("alice")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, cs, _ := finishBackend()
			ref := box.BoxRef{Tenant: "alice"}
			mustCreate(t, b, "alice")
			mustCreate(t, b, "bob")
			failOnce(&cs.Fake, tc.verb, tc.resource, tc.object)
			if err := b.Delete(context.Background(), ref, true); !errors.Is(err, errAPI) {
				t.Fatalf("Delete = %v, want the API error", err)
			}

			wantFinish(t, b, "bob", false)
			wantFinish(t, b, "alice", true)
			if s, p := leftOf(t, cs, "alice"); s != 0 || p != 0 {
				t.Errorf("alice: %d secrets and %d policies left, want none", s, p)
			}
			if s, p := leftOf(t, cs, "bob"); s != 2 || p != 1 {
				t.Errorf("bob: %d secrets and %d policies, want 2 and 1", s, p)
			}
			if _, err := cs.CoreV1().PersistentVolumeClaims("tenant-alice").Get(context.Background(), pvcName, metav1.GetOptions{}); err != nil {
				t.Errorf("the data PVC must stay: %v", err)
			}
			wantFinish(t, b, "alice", false)
		})
	}
}

// A finish that fails too leaves the delete to be finished by the next one.
func TestFinishDelete_FailsAgain(t *testing.T) {
	b, cs, _ := finishBackend()
	ref := box.BoxRef{Tenant: "alice"}
	mustCreate(t, b, "alice")
	failOnce(&cs.Fake, "delete", "secrets", "")
	if err := b.Delete(context.Background(), ref, true); err == nil {
		t.Fatal("Delete succeeded")
	}
	failOnce(&cs.Fake, "delete", "secrets", "")
	if _, err := b.FinishDelete(context.Background(), ref); !errors.Is(err, errAPI) {
		t.Errorf("FinishDelete = %v, want the API error", err)
	}
	wantFinish(t, b, "alice", true)
}

func TestFinishDelete_NothingUnfinished(t *testing.T) {
	b, cs, _ := finishBackend()
	wantFinish(t, b, "nobody", false)

	mustCreate(t, b, "alice")
	wantFinish(t, b, "alice", false)
	if s, _ := leftOf(t, cs, "alice"); s != 2 {
		t.Errorf("%d secrets of a live box, want 2", s)
	}
	if err := b.Delete(context.Background(), box.BoxRef{Tenant: "alice"}, true); err != nil {
		t.Fatal(err)
	}
	wantFinish(t, b, "alice", false)
}

// The box is not touched, nor its SSH route, when the delete cannot be recorded.
func TestDelete_NotRecorded(t *testing.T) {
	cs := fake.NewSimpleClientset()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{pipeGVR: "PipeList"})
	b := NewWithClients(cs, sandboxfake.NewSimpleClientset(), dyn,
		Config{BoxImage: "box", StorageClass: "standard", GatewayNamespace: "gateway"})
	ref := box.BoxRef{Tenant: "alice"}
	mustCreate(t, b, "alice")
	failOnce(&cs.Fake, "patch", "namespaces", "")
	if err := b.Delete(context.Background(), ref, true); !errors.Is(err, errAPI) {
		t.Fatalf("Delete = %v, want the API error", err)
	}
	if st, err := b.Get(context.Background(), ref); err != nil || st == nil {
		t.Errorf("Get = %v, %v; want the box", st, err)
	}
	if _, err := dyn.Resource(pipeGVR).Namespace("gateway").Get(context.Background(), pipeName("alice"), metav1.GetOptions{}); err != nil {
		t.Errorf("the box lost its route: %v", err)
	}
}

// A create takes over what a partial delete left. While it has its Secrets but
// no Sandbox yet, neither this daemon nor another replica may remove them.
func TestFinishDelete_LeavesACreateInProgress(t *testing.T) {
	b, cs, sc := finishBackend()
	// The replica has Sandboxes of its own: the fake cannot be called from its
	// own reactor, and only the Secrets matter here.
	replica := NewWithClientset(cs, sandboxfake.NewSimpleClientset(), b.cfg)
	mustCreate(t, b, "alice")
	failOnce(&cs.Fake, "delete", "secrets", "")
	if err := b.Delete(context.Background(), box.BoxRef{Tenant: "alice"}, true); err == nil {
		t.Fatal("Delete succeeded")
	}

	asked := false
	sc.PrependReactor("create", "sandboxes", func(k8stesting.Action) (bool, runtime.Object, error) {
		asked = true
		wantFinish(t, b, "alice", false)
		wantFinish(t, replica, "alice", false)
		return false, nil, nil
	})
	mustCreate(t, b, "alice")
	if !asked {
		t.Fatal("the create never reached its Sandbox")
	}
	if s, p := leftOf(t, cs, "alice"); s != 2 || p != 1 {
		t.Errorf("%d secrets and %d policies, want 2 and 1", s, p)
	}
}

// A create that starts while a delete is being finished waits for it, so its
// own Secrets are made after the old ones went.
func TestCreate_WaitsForFinishDelete(t *testing.T) {
	b, cs, sc := finishBackend()
	ref := box.BoxRef{Tenant: "alice"}
	mustCreate(t, b, "alice")
	failOnce(&cs.Fake, "delete", "secrets", "")
	if err := b.Delete(context.Background(), ref, true); err == nil {
		t.Fatal("Delete succeeded")
	}

	created := make(chan error, 1)
	started := false
	sc.PrependReactor("get", "sandboxes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if started {
			return false, nil, nil
		}
		started = true
		go func() {
			_, err := b.Create(context.Background(), box.BoxSpec{Ref: ref, Image: "x"})
			created <- err
		}()
		time.Sleep(100 * time.Millisecond) // lets a create that does not wait go ahead
		return false, nil, nil
	})
	wantFinish(t, b, "alice", true)
	if !started {
		t.Fatal("FinishDelete never looked for the Sandbox")
	}
	if err := <-created; err != nil {
		t.Fatalf("Create: %v", err)
	}
	if s, p := leftOf(t, cs, "alice"); s != 2 || p != 1 {
		t.Errorf("%d secrets and %d policies of the new box, want 2 and 1", s, p)
	}
}

// A namespace being read for the record must not be taken for "no box".
func TestFinishDelete_CannotTell(t *testing.T) {
	b, cs, _ := finishBackend()
	cs.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(corev1.Resource("namespaces"), "tenant-alice", errAPI)
	})
	if done, err := b.FinishDelete(context.Background(), box.BoxRef{Tenant: "alice"}); err == nil || done {
		t.Errorf("FinishDelete = %v, %v; want an error", done, err)
	}
}

// A create that took over what a partial delete left, and then failed before it
// made its Sandbox, leaves that delete to be finished.
func TestFinishDelete_AfterACreateThatFailed(t *testing.T) {
	for _, resource := range []string{"persistentvolumeclaims", "secrets", "networkpolicies", "sandboxes"} {
		t.Run(resource, func(t *testing.T) {
			b, cs, sc := finishBackend()
			ref := box.BoxRef{Tenant: "alice"}
			mustCreate(t, b, "alice")
			failOnce(&cs.Fake, "delete", "secrets", hostKeySecretName("alice"))
			if err := b.Delete(context.Background(), ref, true); err == nil {
				t.Fatal("Delete succeeded")
			}
			f := &cs.Fake
			if resource == "sandboxes" {
				f = &sc.Fake
			}
			failOnce(f, "create", resource, "")
			if _, err := b.Create(context.Background(), box.BoxSpec{Ref: ref, Image: "x"}); !errors.Is(err, errAPI) {
				t.Fatalf("Create = %v, want the API error", err)
			}

			wantFinish(t, b, "alice", true)
			if s, p := leftOf(t, cs, "alice"); s != 0 || p != 0 {
				t.Errorf("%d secrets and %d policies left, want none", s, p)
			}
		})
	}
}

// A create that took nothing over records no delete when it fails.
func TestFinishDelete_CreateRecordsNoDeleteOfItsOwn(t *testing.T) {
	b, _, sc := finishBackend()
	ref := box.BoxRef{Tenant: "alice"}
	failOnce(&sc.Fake, "create", "sandboxes", "")
	if _, err := b.Create(context.Background(), box.BoxSpec{Ref: ref, Image: "x"}); err == nil {
		t.Fatal("Create succeeded")
	}
	wantFinish(t, b, "alice", false)
}

// A Sandbox made by another process after the caller found none, or one whose
// own delete failed, is not FinishDelete's to remove.
func TestFinishDelete_LeavesABoxThatExists(t *testing.T) {
	b, cs, sc := finishBackend()
	ref := box.BoxRef{Tenant: "alice"}
	mustCreate(t, b, "alice")
	failOnce(&sc.Fake, "delete", "sandboxes", "")
	if err := b.Delete(context.Background(), ref, true); !errors.Is(err, errAPI) {
		t.Fatalf("Delete = %v, want the API error", err)
	}

	wantFinish(t, b, "alice", false)
	if st, err := b.Get(context.Background(), ref); err != nil || st == nil {
		t.Errorf("Get = %v, %v; want the box", st, err)
	}
	if s, p := leftOf(t, cs, "alice"); s != 2 || p != 1 {
		t.Errorf("%d secrets and %d policies, want 2 and 1", s, p)
	}
}

// Nor is one made after FinishDelete looked.
func TestFinishDelete_NeverDeletesASandbox(t *testing.T) {
	b, cs, sc := finishBackend()
	mustCreate(t, b, "alice")
	failOnce(&cs.Fake, "delete", "secrets", "")
	if err := b.Delete(context.Background(), box.BoxRef{Tenant: "alice"}, true); err == nil {
		t.Fatal("Delete succeeded")
	}
	sc.ClearActions()
	wantFinish(t, b, "alice", true)
	for _, a := range sc.Actions() {
		if a.GetVerb() == "delete" {
			t.Errorf("FinishDelete deleted a %s", a.GetResource().Resource)
		}
	}
}
