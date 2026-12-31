package controller

import (
	"context"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/client/config"

	containariumv1alpha1 "github.com/footprintai/containarium/apis/containarium/v1alpha1"
	box "github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/naming"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// BoxWriter upserts a Box CR from a runtime-neutral box.BoxSpec. It is the
// convergence primitive (#995, slice 4): when the operator is enabled, the
// imperative create path writes a Box CR through this instead of calling the
// backend directly, so the reconciler is the single builder for both the
// imperative and the declarative (kubectl apply / GitOps) paths.
type BoxWriter struct {
	client    ctrlclient.Client
	namespace string
}

// NewBoxWriter builds a BoxWriter with a direct (uncached) client. namespace is
// where Box CRs are created.
func NewBoxWriter(namespace string) (*BoxWriter, error) {
	cfg, err := ctrlconfig.GetConfig()
	if err != nil {
		return nil, err
	}
	scheme := runtime.NewScheme()
	if err := containariumv1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	cl, err := ctrlclient.New(cfg, ctrlclient.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	return NewBoxWriterWithClient(cl, namespace), nil
}

// NewBoxWriterWithClient builds a BoxWriter over cl, whose scheme must know the
// Box types.
func NewBoxWriterWithClient(cl ctrlclient.Client, namespace string) *BoxWriter {
	return &BoxWriter{client: cl, namespace: namespace}
}

// Upsert creates or updates the tenant's Box CR to match spec.
func (w *BoxWriter) Upsert(ctx context.Context, spec box.BoxSpec) error {
	return upsertBox(ctx, w.client, w.namespace, spec)
}

// Exists reports whether the tenant's Box CR is there, built or not.
func (w *BoxWriter) Exists(ctx context.Context, tenant string) (bool, error) {
	var b containariumv1alpha1.Box
	err := w.client.Get(ctx, ctrlclient.ObjectKey{Namespace: w.namespace, Name: tenant}, &b)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// upsertBox is the testable core: a client + namespace + spec.
func upsertBox(ctx context.Context, cl ctrlclient.Client, namespace string, spec box.BoxSpec) error {
	desired := boxFromSpec(spec, namespace)
	var existing containariumv1alpha1.Box
	err := cl.Get(ctx, ctrlclient.ObjectKey{Namespace: namespace, Name: desired.Name}, &existing)
	if apierrors.IsNotFound(err) {
		if err := naming.ValidateTenantName(spec.Ref.Tenant); err != nil {
			return err
		}
		return cl.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	existing.Spec = desired.Spec
	return cl.Update(ctx, &existing)
}

// boxFromSpec maps a runtime-neutral box.BoxSpec onto a Box CR — the inverse of
// specFromBox in the reconciler.
func boxFromSpec(spec box.BoxSpec, namespace string) *containariumv1alpha1.Box {
	autoStart := spec.AutoStart
	return &containariumv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Name: spec.Ref.Tenant, Namespace: namespace},
		Spec: containariumv1alpha1.BoxSpec{
			Tenant:  spec.Ref.Tenant,
			Image:   spec.Image,
			Mode:    spec.Mode,
			SSHKeys: spec.SSHKeys,
			Resources: containariumv1alpha1.BoxResources{
				CPU:          spec.Resources.CPU,
				Memory:       spec.Resources.Memory,
				Disk:         spec.Resources.Disk,
				StorageClass: spec.Resources.StorageClass,
			},
			Stack:         spec.Stack,
			StackParams:   spec.StackParams,
			GitSource:     spec.GitSource,
			GitRef:        spec.GitRef,
			WorkspacePath: spec.WorkspacePath,
			Labels:        spec.Labels,
			AutoStart:     &autoStart,
			Isolation:     isolationString(spec.Isolation),
			TTLSeconds:    ttlSecondsOf(spec.TTL),
		},
	}
}

// isolationVM is the Box spec value for a VM-isolated box (#3688).
const isolationVM = "vm"

// isolationString maps the backend isolation enum onto the Box spec value.
// Anything that is not VM is the default, container.
func isolationString(iso pb.IsolationType) string {
	if iso == pb.IsolationType_ISOLATION_TYPE_VM {
		return isolationVM
	}
	return "container"
}

// isolationFromString is the inverse of isolationString. An empty or unknown
// value reads as container, the default.
func isolationFromString(s string) pb.IsolationType {
	if s == isolationVM {
		return pb.IsolationType_ISOLATION_TYPE_VM
	}
	return pb.IsolationType_ISOLATION_TYPE_CONTAINER
}

// ttlSecondsOf returns the Box spec TTLSeconds for a backend TTL; nil means none.
func ttlSecondsOf(d time.Duration) *int64 {
	if d <= 0 {
		return nil
	}
	s := int64(d / time.Second)
	return &s
}

// ttlFromSeconds is the inverse of ttlSecondsOf; nil or zero means none.
func ttlFromSeconds(s *int64) time.Duration {
	if s == nil || *s <= 0 {
		return 0
	}
	return time.Duration(*s) * time.Second
}
