// Package controller holds the Box CRD reconciler — the operator half of the
// Kubernetes agent-box control plane (#995). It reconciles a containarium.dev
// Box into the per-tenant bundle by delegating to a box.BoxBackend, the same
// Create/Delete the imperative API uses, so both paths converge on one builder.
package controller

import (
	"context"
	"fmt"
	"sort"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	containariumv1alpha1 "github.com/footprintai/containarium/apis/containarium/v1alpha1"
	box "github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/naming"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// boxFinalizer makes the reconciler tear the box down via the backend before
// the Box CR is removed from the API server.
const boxFinalizer = "containarium.dev/box"

// tenantAdmittedCondition records, in the Box's status, the tenant the Box was
// admitted with: its Message is that tenant. The reconciler holds the Box to
// it, so a later change of spec.tenant cannot move the Box onto a tenant
// another Box holds. It lives in status because status is a subresource (an
// update of the Box itself cannot rewrite it), and in a condition because the
// condition list is in every version of the Box CRD, so the record is kept on
// a cluster whose CRD has not been updated.
const (
	tenantAdmittedCondition = "TenantAdmitted"
	tenantAdmittedReason    = "Admitted"
)

// requeueInterval refreshes status while a box is still coming up.
const requeueInterval = 30 * time.Second

// BoxReconciler reconciles a Box into the per-tenant agent-box bundle
// (Sandbox + Pipe + Secret + NetworkPolicy) by delegating to a box.BoxBackend.
// It owns only the Box CR's finalizer and status; the backend owns the
// downstream objects.
type BoxReconciler struct {
	client.Client
	Backend box.BoxBackend

	// Now is the clock for TTL expiry. Nil means time.Now (tests inject one).
	Now func() time.Time
}

func (r *BoxReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// markBoxFailed records a terminal reason on the Box's Ready condition and
// stops, without calling the backend.
func (r *BoxReconciler) markBoxFailed(ctx context.Context, b *containariumv1alpha1.Box, reason, message string) (ctrl.Result, error) {
	b.Status.Phase = containariumv1alpha1.BoxFailed
	meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: b.Generation,
	})
	_ = r.Status().Update(ctx, b)
	return ctrl.Result{}, nil
}

// +kubebuilder:rbac:groups=containarium.dev,resources=boxes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=containarium.dev,resources=boxes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=containarium.dev,resources=boxes/finalizers,verbs=update

// Reconcile drives the cluster toward the Box's spec.
func (r *BoxReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var b containariumv1alpha1.Box
	if err := r.Get(ctx, req.NamespacedName, &b); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// The tenant this Box was admitted with is the one it holds, whatever its
	// spec says now: the backend objects it may own carry that name.
	admitted := admittedTenantOf(&b)
	tenantChanged := admitted != "" && admitted != tenantOf(&b)
	ref := box.BoxRef{Tenant: heldTenantOf(&b)}

	// The tenant names the backend objects (box, SSH route, keys), and the
	// backend keys them by that name alone, so one Box may hold a tenant at a
	// time. Which one is decided here, across every namespace.
	owner, err := r.tenantOwner(ctx, &b)
	if err != nil {
		return ctrl.Result{}, err
	}
	holdsTenant := owner == nil

	// Deletion: tear down via the backend, then drop the finalizer. A Box that
	// does not hold its tenant owns nothing in the backend, so deleting it must
	// not delete the holder's box.
	if !b.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&b, boxFinalizer) {
			if holdsTenant {
				if err := r.Backend.Delete(ctx, ref, false); err != nil {
					return ctrl.Result{}, fmt.Errorf("delete box %q: %w", ref.Tenant, err)
				}
			}
			controllerutil.RemoveFinalizer(&b, boxFinalizer)
			if err := r.Update(ctx, &b); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// The tenant is fixed once a Box is admitted. A Box whose spec now resolves
	// to another tenant is refused without touching the backend: it does not
	// claim the new tenant (which another Box may hold), and it keeps holding
	// the one it was admitted with until it is deleted or its spec is restored.
	// The CRD has the same rule, but a cluster may run without it.
	if tenantChanged {
		return r.markBoxFailed(ctx, &b, "TenantChanged",
			fmt.Sprintf("the tenant of a Box cannot change (it was admitted as %q and now resolves to %q): restore it, or delete the Box and create a new one",
				admitted, tenantOf(&b)))
	}

	// Another Box already holds this tenant: refuse, without a finalizer and
	// without touching the backend. The refusal names no namespace or owner,
	// since the creator of this Box may not be allowed to see the other one.
	if !holdsTenant {
		if _, err := r.markBoxFailed(ctx, &b, "TenantAlreadyClaimed",
			fmt.Sprintf("tenant %q is already held by another Box", ref.Tenant)); err != nil {
			return ctrl.Result{}, err
		}
		// Look again later: the holder may be deleted, which frees the tenant.
		return ctrl.Result{RequeueAfter: requeueInterval}, nil
	}

	// A brand-new Box (no finalizer yet) must pass the shared naming rule;
	// existing Boxes keep reconciling - they are audited, not rejected (#3630).
	if !controllerutil.ContainsFinalizer(&b, boxFinalizer) {
		if err := naming.ValidateTenantName(ref.Tenant); err != nil {
			b.Status.Phase = containariumv1alpha1.BoxFailed
			meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
				Type:               "Ready",
				Status:             metav1.ConditionFalse,
				Reason:             "InvalidTenantName",
				Message:            err.Error(),
				ObservedGeneration: b.Generation,
			})
			_ = r.Status().Update(ctx, &b)
			return ctrl.Result{}, nil
		}
	}

	// Record the tenant this Box is admitted with, before the finalizer and so
	// before anything exists in the backend. A Box admitted by an earlier
	// version (finalizer, no record) gets its record here, on its first pass.
	if admitted == "" {
		meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
			Type:               tenantAdmittedCondition,
			Status:             metav1.ConditionTrue,
			Reason:             tenantAdmittedReason,
			Message:            ref.Tenant,
			ObservedGeneration: b.Generation,
		})
		if err := r.Status().Update(ctx, &b); err != nil {
			return ctrl.Result{}, fmt.Errorf("record the tenant of box %q: %w", ref.Tenant, err)
		}
	}

	// Ensure the finalizer before creating anything the backend must clean up.
	if controllerutil.AddFinalizer(&b, boxFinalizer) {
		if err := r.Update(ctx, &b); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{Requeue: true}, nil //nolint:staticcheck // SA1019: Requeue is still the immediate-requeue form here; moving to RequeueAfter changes timing
	}

	// Kubernetes has no VM to offer: refuse vm rather than run the box as a
	// shared-kernel pod (#3688).
	if b.Spec.Isolation == isolationVM {
		return r.markBoxFailed(ctx, &b, "IsolationUnsupported",
			`isolation "vm" is not supported on Kubernetes: a pod has no VM to offer`)
	}

	// TTL (#3688): an expired box is deleted; a live one is requeued for its expiry.
	var ttlRequeue time.Duration
	if b.Spec.TTLSeconds != nil && *b.Spec.TTLSeconds > 0 {
		expiry := b.CreationTimestamp.Add(time.Duration(*b.Spec.TTLSeconds) * time.Second)
		now := r.now()
		if !now.Before(expiry) {
			if err := r.Delete(ctx, &b); err != nil {
				return ctrl.Result{}, fmt.Errorf("expire box %q: %w", ref.Tenant, err)
			}
			return ctrl.Result{}, nil
		}
		ttlRequeue = expiry.Sub(now)
	}

	// Create/ensure the box (idempotent) — the single convergent builder.
	st, err := r.Backend.Create(ctx, specFromBox(&b))
	if err != nil {
		b.Status.Phase = containariumv1alpha1.BoxFailed
		meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionFalse,
			Reason:             "CreateFailed",
			Message:            err.Error(),
			ObservedGeneration: b.Generation,
		})
		_ = r.Status().Update(ctx, &b)
		return ctrl.Result{}, fmt.Errorf("ensure box %q: %w", ref.Tenant, err)
	}

	r.applyStatus(ctx, &b, st)
	if err := r.Status().Update(ctx, &b); err != nil {
		return ctrl.Result{}, err
	}
	// Re-check while the pod may still be starting.
	if b.Status.Phase != containariumv1alpha1.BoxRunning {
		return ctrl.Result{RequeueAfter: requeueInterval}, nil
	}
	// Wake at the TTL expiry so an idle box still expires (#3688).
	return ctrl.Result{RequeueAfter: ttlRequeue}, nil
}

// applyStatus maps the backend's BoxStatus onto the Box CR's status subresource.
func (r *BoxReconciler) applyStatus(ctx context.Context, b *containariumv1alpha1.Box, st *box.BoxStatus) {
	b.Status.ObservedGeneration = b.Generation
	b.Status.PodName = st.Ref.Name
	b.Status.Phase = phaseFromState(st.State)
	if ep, err := r.Backend.Resolve(ctx, box.BoxRef{Tenant: tenantOf(b)}); err == nil && ep != nil {
		b.Status.Endpoint = endpointString(ep)
	}
	ready, reason := metav1.ConditionFalse, "Provisioning"
	if b.Status.Phase == containariumv1alpha1.BoxRunning {
		ready, reason = metav1.ConditionTrue, "Running"
	}
	meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             ready,
		Reason:             reason,
		Message:            fmt.Sprintf("box is %s", b.Status.Phase),
		ObservedGeneration: b.Generation,
	})
}

// SetupWithManager registers the reconciler with a controller-runtime manager.
func (r *BoxReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&containariumv1alpha1.Box{}).
		Named("box").
		Complete(r)
}

// tenantOwner returns the Box that holds b's tenant when that is not b, or nil
// when b holds it. A Box's tenant here is the one it was admitted with (see
// heldTenantOf), so a Box whose spec.tenant was changed afterwards still
// counts for its first tenant and not for the new one. Among the Boxes of one
// tenant, an admitted Box (one
// that already has the finalizer, so it may own backend objects) beats one that
// is not, then the oldest wins, then the lowest namespace/name, so every pass
// and every replica reaches the same answer. A Box being deleted keeps its
// claim until its finalizer is gone, so its tenant cannot be taken mid-teardown.
func (r *BoxReconciler) tenantOwner(ctx context.Context, b *containariumv1alpha1.Box) (*containariumv1alpha1.Box, error) {
	var all containariumv1alpha1.BoxList
	if err := r.List(ctx, &all); err != nil {
		return nil, fmt.Errorf("list boxes to resolve tenant %q: %w", heldTenantOf(b), err)
	}
	tenant := heldTenantOf(b)
	claimants := []*containariumv1alpha1.Box{b}
	for i := range all.Items {
		o := &all.Items[i]
		if o.UID == b.UID && o.Namespace == b.Namespace && o.Name == b.Name {
			continue
		}
		if heldTenantOf(o) == tenant {
			claimants = append(claimants, o)
		}
	}
	sort.SliceStable(claimants, func(i, j int) bool { return claimsBefore(claimants[i], claimants[j]) })
	if first := claimants[0]; first != b {
		return first, nil
	}
	return nil, nil
}

// claimsBefore orders two Boxes that name the same tenant by who holds it.
func claimsBefore(a, b *containariumv1alpha1.Box) bool {
	if af, bf := controllerutil.ContainsFinalizer(a, boxFinalizer), controllerutil.ContainsFinalizer(b, boxFinalizer); af != bf {
		return af
	}
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	return a.Name < b.Name
}

// tenantOf resolves the routing key: spec.tenant, defaulting to the CR name.
func tenantOf(b *containariumv1alpha1.Box) string {
	if b.Spec.Tenant != "" {
		return b.Spec.Tenant
	}
	return b.Name
}

// admittedTenantOf returns the tenant recorded when the Box was admitted, or ""
// when it has no record yet.
func admittedTenantOf(b *containariumv1alpha1.Box) string {
	c := meta.FindStatusCondition(b.Status.Conditions, tenantAdmittedCondition)
	if c == nil || c.Status != metav1.ConditionTrue {
		return ""
	}
	return c.Message
}

// heldTenantOf is the tenant a Box holds or asks for: the one it was admitted
// with, or the one its spec resolves to when it has not been admitted.
func heldTenantOf(b *containariumv1alpha1.Box) string {
	if t := admittedTenantOf(b); t != "" {
		return t
	}
	return tenantOf(b)
}

// specFromBox translates a Box CR into the runtime-neutral box.BoxSpec.
func specFromBox(b *containariumv1alpha1.Box) box.BoxSpec {
	autoStart := true
	if b.Spec.AutoStart != nil {
		autoStart = *b.Spec.AutoStart
	}
	return box.BoxSpec{
		Ref:   box.BoxRef{Tenant: tenantOf(b)},
		Image: b.Spec.Image,
		Mode:  b.Spec.Mode,
		Resources: box.ResourceLimits{
			CPU:          b.Spec.Resources.CPU,
			Memory:       b.Spec.Resources.Memory,
			Disk:         b.Spec.Resources.Disk,
			StorageClass: b.Spec.Resources.StorageClass,
		},
		SSHKeys:       b.Spec.SSHKeys,
		Labels:        b.Spec.Labels,
		Stack:         b.Spec.Stack,
		StackParams:   b.Spec.StackParams,
		GitSource:     b.Spec.GitSource,
		GitRef:        b.Spec.GitRef,
		WorkspacePath: b.Spec.WorkspacePath,
		AutoStart:     autoStart,
		Isolation:     isolationFromString(b.Spec.Isolation),
		TTL:           ttlFromSeconds(b.Spec.TTLSeconds),
	}
}

// phaseFromState maps the backend's container state onto a Box phase.
func phaseFromState(s pb.ContainerState) containariumv1alpha1.BoxPhase {
	switch s {
	case pb.ContainerState_CONTAINER_STATE_RUNNING:
		return containariumv1alpha1.BoxRunning
	case pb.ContainerState_CONTAINER_STATE_STOPPED, pb.ContainerState_CONTAINER_STATE_FROZEN:
		return containariumv1alpha1.BoxSuspended
	case pb.ContainerState_CONTAINER_STATE_ERROR:
		return containariumv1alpha1.BoxFailed
	default:
		return containariumv1alpha1.BoxPending
	}
}

// endpointString renders a BoxEndpoint as the human-facing connect target.
func endpointString(ep *box.BoxEndpoint) string {
	if ep.SSHHost == "" {
		return ep.DirectIP
	}
	if ep.SSHUser != "" {
		return fmt.Sprintf("%s@%s", ep.SSHUser, ep.SSHHost)
	}
	return ep.SSHHost
}
