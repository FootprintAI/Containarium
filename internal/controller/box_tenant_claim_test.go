package controller

import (
	"context"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	containariumv1alpha1 "github.com/footprintai/containarium/apis/containarium/v1alpha1"
)

var claimEpoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// claimBox builds a Box in a namespace; age orders who created it first.
func claimBox(ns, name, tenant string, age time.Duration, admitted bool) *containariumv1alpha1.Box {
	b := &containariumv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, UID: types.UID(ns + "/" + name),
			CreationTimestamp: metav1.NewTime(claimEpoch.Add(age)),
		},
		Spec: containariumv1alpha1.BoxSpec{Tenant: tenant},
	}
	if admitted {
		controllerutil.AddFinalizer(b, boxFinalizer)
	}
	return b
}

func reconcileBox(t *testing.T, cl client.Client, be *fakeBackend, ns, name string) (ctrl.Result, containariumv1alpha1.Box) {
	t.Helper()
	r := &BoxReconciler{Client: cl, Backend: be}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}
	res, err := r.Reconcile(context.Background(), req)
	if err != nil {
		t.Fatalf("reconcile %s/%s: %v", ns, name, err)
	}
	var got containariumv1alpha1.Box
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("get %s/%s: %v", ns, name, err)
	}
	return res, got
}

// reconcileTwice runs the pass that admits a Box (adds its finalizer and
// requeues) and the pass that does the work.
func reconcileTwice(t *testing.T, cl client.Client, be *fakeBackend, ns, name string) containariumv1alpha1.Box {
	t.Helper()
	reconcileBox(t, cl, be, ns, name)
	_, got := reconcileBox(t, cl, be, ns, name)
	return got
}

func claimClient(t *testing.T, boxes ...*containariumv1alpha1.Box) client.Client {
	t.Helper()
	b := fake.NewClientBuilder().WithScheme(testScheme(t))
	for _, x := range boxes {
		b = b.WithObjects(x).WithStatusSubresource(x)
	}
	return b.Build()
}

// A Box in another namespace that names a tenant an admitted Box already holds
// is refused: no finalizer, no backend Create, and no detail about the holder.
func TestReconcileRefusesTenantHeldInAnotherNamespace(t *testing.T) {
	holder := claimBox("team-a", "victim", "shared", 0, true)
	intruder := claimBox("team-b", "intruder", "shared", time.Hour, false)
	cl := claimClient(t, holder, intruder)
	be := &fakeBackend{}

	res, got := reconcileBox(t, cl, be, "team-b", "intruder")

	if len(be.created) != 0 {
		t.Fatalf("backend Create ran for a tenant held elsewhere: %v", be.created)
	}
	if controllerutil.ContainsFinalizer(&got, boxFinalizer) {
		t.Error("finalizer added to a refused Box")
	}
	if got.Status.Phase != containariumv1alpha1.BoxFailed {
		t.Errorf("phase = %q, want Failed", got.Status.Phase)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, "Ready")
	if cond == nil {
		t.Fatalf("no Ready condition on a refused Box: %+v", got.Status.Conditions)
	}
	if cond.Reason != "TenantAlreadyClaimed" {
		t.Errorf("reason = %q, want TenantAlreadyClaimed", cond.Reason)
	}
	for _, leak := range []string{"team-a", "victim"} {
		if contains(cond.Message, leak) {
			t.Errorf("refusal names the holder (%q): %s", leak, cond.Message)
		}
	}
	if res.RequeueAfter == 0 {
		t.Error("a refused Box is not looked at again, so it never takes the tenant once it is free")
	}
}

// Deleting the refused Box must not tear down the holder's box.
func TestDeleteOfRefusedBoxLeavesHolderBackendAlone(t *testing.T) {
	holder := claimBox("team-a", "victim", "shared", 0, true)
	intruder := claimBox("team-b", "intruder", "shared", time.Hour, true) // finalizer from before the fix
	cl := claimClient(t, holder, intruder)
	be := &fakeBackend{}
	if err := cl.Delete(context.Background(), intruder); err != nil {
		t.Fatal(err)
	}

	reconcileBox(t, cl, be, "team-b", "intruder")

	if len(be.deleted) != 0 {
		t.Fatalf("deleting a Box that holds nothing deleted the backend box: %v", be.deleted)
	}
	var gone containariumv1alpha1.Box
	err := cl.Get(context.Background(), types.NamespacedName{Namespace: "team-b", Name: "intruder"}, &gone)
	if !apierrors.IsNotFound(err) {
		t.Errorf("the refused Box's finalizer was not released (get: %v)", err)
	}
}

// The holder keeps working: it reconciles, and deleting it tears its box down.
func TestHolderStillReconcilesAndDeletes(t *testing.T) {
	holder := claimBox("team-a", "victim", "shared", 0, true)
	intruder := claimBox("team-b", "intruder", "shared", time.Hour, false)
	cl := claimClient(t, holder, intruder)
	be := &fakeBackend{}

	_, got := reconcileBox(t, cl, be, "team-a", "victim") // already admitted: one pass creates
	if len(be.created) != 1 || be.created[0].Ref.Tenant != "shared" {
		t.Fatalf("holder was not reconciled: %v", be.created)
	}
	if got.Status.Phase == containariumv1alpha1.BoxFailed {
		t.Error("the holder was marked Failed")
	}

	if err := cl.Delete(context.Background(), &got); err != nil {
		t.Fatal(err)
	}
	reconcileBox(t, cl, be, "team-a", "victim")
	if len(be.deleted) != 1 || be.deleted[0] != "shared" {
		t.Fatalf("deleting the holder deleted %v, want [shared]", be.deleted)
	}
}

// With no admitted Box the oldest claimant wins, whatever order the reconciler
// sees them in; an admitted Box beats an older one that was never admitted.
func TestTenantHolderIsDeterministic(t *testing.T) {
	t.Run("oldest wins", func(t *testing.T) {
		old := claimBox("team-a", "old", "shared", 0, false)
		young := claimBox("team-b", "young", "shared", time.Minute, false)
		for _, first := range []string{"old", "young"} {
			cl := claimClient(t, old.DeepCopy(), young.DeepCopy())
			be := &fakeBackend{}
			ns := map[string]string{"old": "team-a", "young": "team-b"}[first]
			reconcileTwice(t, cl, be, ns, first)
			wantCreated := first == "old"
			if got := len(be.created) == 1; got != wantCreated {
				t.Errorf("reconciling %s first: backend create = %v, want %v", first, got, wantCreated)
			}
		}
	})
	t.Run("admitted beats older", func(t *testing.T) {
		older := claimBox("team-a", "older", "shared", 0, false)
		admitted := claimBox("team-b", "admitted", "shared", time.Hour, true)
		cl := claimClient(t, older, admitted)
		be := &fakeBackend{}
		reconcileTwice(t, cl, be, "team-a", "older")
		if len(be.created) != 0 {
			t.Fatal("a never-admitted Box displaced an admitted one by being older")
		}
	})
	t.Run("same time, lowest namespace and name", func(t *testing.T) {
		a := claimBox("team-a", "x", "shared", 0, false)
		b := claimBox("team-b", "x", "shared", 0, false)
		cl := claimClient(t, a, b)
		be := &fakeBackend{}
		reconcileTwice(t, cl, be, "team-b", "x")
		if len(be.created) != 0 {
			t.Fatal("tie was not broken by namespace")
		}
	})
}

// A Box whose tenant defaults to its name conflicts with a Box that names that
// tenant explicitly.
func TestDefaultedTenantConflictsWithExplicitTenant(t *testing.T) {
	holder := claimBox("team-a", "victim", "", 0, true) // tenant defaults to "victim"
	intruder := claimBox("team-b", "other", "victim", time.Hour, false)
	cl := claimClient(t, holder, intruder)
	be := &fakeBackend{}

	_, got := reconcileBox(t, cl, be, "team-b", "other")

	if len(be.created) != 0 || got.Status.Phase != containariumv1alpha1.BoxFailed {
		t.Fatalf("explicit claim on a defaulted tenant was admitted: created=%v phase=%q", be.created, got.Status.Phase)
	}
}

// Once the holder is gone the refused Box takes the tenant on its next pass:
// refused while the holder exists and while the holder is being torn down,
// then admitted, created and no longer Failed.
func TestRefusedBoxTakesTenantWhenHolderIsGone(t *testing.T) {
	holder := claimBox("team-a", "holder", "shared", 0, true)
	waiter := claimBox("team-b", "waiting", "shared", time.Hour, false)
	cl := claimClient(t, holder, waiter)
	be := &fakeBackend{}
	ctx := context.Background()

	reconcileBox(t, cl, be, "team-a", "holder")
	_, got := reconcileBox(t, cl, be, "team-b", "waiting")
	if got.Status.Phase != containariumv1alpha1.BoxFailed || controllerutil.ContainsFinalizer(&got, boxFinalizer) {
		t.Fatalf("the waiting Box was not refused: phase=%q finalizers=%v", got.Status.Phase, got.Finalizers)
	}
	if len(be.created) != 1 {
		t.Fatalf("backend creates = %d, want 1 (the holder only)", len(be.created))
	}

	// The holder is deleted. Until its teardown pass has run it still holds the
	// tenant, so the waiter stays refused.
	if err := cl.Delete(ctx, holder); err != nil {
		t.Fatal(err)
	}
	_, got = reconcileBox(t, cl, be, "team-b", "waiting")
	if got.Status.Phase != containariumv1alpha1.BoxFailed || len(be.created) != 1 {
		t.Fatalf("the waiter took the tenant mid-teardown: phase=%q creates=%d", got.Status.Phase, len(be.created))
	}
	reconcileBox(t, cl, be, "team-a", "holder")
	if len(be.deleted) != 1 || be.deleted[0] != "shared" {
		t.Fatalf("holder teardown deleted %v, want [shared]", be.deleted)
	}

	got = reconcileTwice(t, cl, be, "team-b", "waiting")
	if len(be.created) != 2 || be.created[1].Ref.Tenant != "shared" {
		t.Fatalf("the waiter was not created once the tenant was free: %v", be.created)
	}
	if !controllerutil.ContainsFinalizer(&got, boxFinalizer) {
		t.Error("the waiter was not admitted (no finalizer)")
	}
	if got.Status.Phase != containariumv1alpha1.BoxRunning {
		t.Errorf("phase = %q, want Running", got.Status.Phase)
	}
	ready := meta.FindStatusCondition(got.Status.Conditions, "Ready")
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason == "TenantAlreadyClaimed" {
		t.Errorf("the refusal was not cleared: %+v", ready)
	}
}

// A Box that was admitted with one tenant and is then pointed at a tenant a
// younger Box holds does not take that tenant over: it is refused with no
// backend call, the younger Box keeps working, and deleting the changed Box
// tears down the box of the tenant it was admitted with, not the other one.
// This is the reconciler half of "the tenant is fixed"; the CRD rule may not
// be applied on a cluster.
func TestChangedTenantDoesNotTakeOverAnotherBox(t *testing.T) {
	a := claimBox("team-a", "a", "t", 0, false)
	b := claimBox("team-b", "b", "u", time.Hour, false)
	cl := claimClient(t, a, b)
	be := &fakeBackend{}
	ctx := context.Background()

	reconcileTwice(t, cl, be, "team-a", "a")
	reconcileTwice(t, cl, be, "team-b", "b")
	if len(be.created) != 2 {
		t.Fatalf("setup: backend creates = %v, want one for t and one for u", be.created)
	}

	var cur containariumv1alpha1.Box
	if err := cl.Get(ctx, types.NamespacedName{Namespace: "team-a", Name: "a"}, &cur); err != nil {
		t.Fatal(err)
	}
	cur.Spec.Tenant = "u"
	if err := cl.Update(ctx, &cur); err != nil {
		t.Fatal(err)
	}

	_, got := reconcileBox(t, cl, be, "team-a", "a")
	if len(be.created) != 2 {
		t.Fatalf("a Box whose tenant was changed reached the backend: %v", be.created[2:])
	}
	if got.Status.Phase != containariumv1alpha1.BoxFailed {
		t.Errorf("phase = %q, want Failed", got.Status.Phase)
	}
	ready := meta.FindStatusCondition(got.Status.Conditions, "Ready")
	if ready == nil || ready.Reason != "TenantChanged" {
		t.Errorf("Ready condition = %+v, want reason TenantChanged", ready)
	}

	// The younger Box still holds its tenant.
	_, gotB := reconcileBox(t, cl, be, "team-b", "b")
	if gotB.Status.Phase != containariumv1alpha1.BoxRunning {
		t.Errorf("the Box that holds the tenant is %q, want Running", gotB.Status.Phase)
	}
	if len(be.created) != 3 || be.created[2].Ref.Tenant != "u" {
		t.Errorf("the holder of u was not reconciled: %v", be.created)
	}

	// The tenant the changed Box was admitted with stays held by it, so a new
	// Box cannot take over the backend objects it left there.
	c := claimBox("team-c", "c", "t", 2*time.Hour, false)
	if err := cl.Create(ctx, c); err != nil {
		t.Fatal(err)
	}
	_, gotC := reconcileBox(t, cl, be, "team-c", "c")
	if gotC.Status.Phase != containariumv1alpha1.BoxFailed || len(be.created) != 3 {
		t.Errorf("a new Box took the tenant the changed Box still owns: phase=%q creates=%v", gotC.Status.Phase, be.created)
	}

	// Deleting the changed Box removes the box of the tenant it owns.
	if err := cl.Delete(ctx, &got); err != nil {
		t.Fatal(err)
	}
	reconcileBox(t, cl, be, "team-a", "a")
	if len(be.deleted) != 1 || be.deleted[0] != "t" {
		t.Fatalf("deleting the changed Box deleted %v, want [t]", be.deleted)
	}
}

// Changing the tenant back makes the Box reconcile again.
func TestTenantChangedBackReconcilesAgain(t *testing.T) {
	a := claimBox("team-a", "a", "t", 0, false)
	cl := claimClient(t, a)
	be := &fakeBackend{}
	ctx := context.Background()
	got := reconcileTwice(t, cl, be, "team-a", "a")

	got.Spec.Tenant = "u"
	if err := cl.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	_, got = reconcileBox(t, cl, be, "team-a", "a")
	if got.Status.Phase != containariumv1alpha1.BoxFailed || len(be.created) != 1 {
		t.Fatalf("changed tenant was not refused: phase=%q creates=%v", got.Status.Phase, be.created)
	}

	got.Spec.Tenant = "t"
	if err := cl.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	_, got = reconcileBox(t, cl, be, "team-a", "a")
	if got.Status.Phase != containariumv1alpha1.BoxRunning || len(be.created) != 2 || be.created[1].Ref.Tenant != "t" {
		t.Fatalf("restored tenant did not reconcile: phase=%q creates=%v", got.Status.Phase, be.created)
	}
}

// A Box admitted before the tenant was recorded (it has the finalizer and no
// record) gets its record on the next pass, and is held to it afterwards.
func TestAdmittedBoxWithoutRecordIsHeldToItsTenant(t *testing.T) {
	a := claimBox("team-a", "a", "t", 0, true)
	b := claimBox("team-b", "b", "u", time.Hour, true)
	cl := claimClient(t, a, b)
	be := &fakeBackend{}
	ctx := context.Background()

	_, got := reconcileBox(t, cl, be, "team-a", "a")
	reconcileBox(t, cl, be, "team-b", "b")
	if len(be.created) != 2 {
		t.Fatalf("setup: creates = %v", be.created)
	}

	got.Spec.Tenant = "u"
	if err := cl.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	_, got = reconcileBox(t, cl, be, "team-a", "a")
	if len(be.created) != 2 || got.Status.Phase != containariumv1alpha1.BoxFailed {
		t.Fatalf("an older admitted Box took over a tenant by changing spec.tenant: phase=%q creates=%v", got.Status.Phase, be.created)
	}
	_, gotB := reconcileBox(t, cl, be, "team-b", "b")
	if gotB.Status.Phase != containariumv1alpha1.BoxRunning {
		t.Errorf("the holder is %q, want Running", gotB.Status.Phase)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
