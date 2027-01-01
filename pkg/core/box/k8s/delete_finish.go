package k8s

import (
	"context"
	"fmt"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/footprintai/containarium/pkg/core/box"
)

// unfinishedDeleteAnnotation, on a tenant namespace, says that a delete of the
// tenant's box started and did not complete (#4878). Secrets without a Sandbox
// do not say it: a create has them too, before it makes its Sandbox.
const unfinishedDeleteAnnotation = "containarium.dev/unfinished-delete"

var _ box.DeleteFinisher = (*Backend)(nil)

// setUnfinishedDelete records, or withdraws, that a delete is unfinished. A
// namespace that does not exist has nothing to record.
func (b *Backend) setUnfinishedDelete(ctx context.Context, tenant string, unfinished bool) error {
	value := "null"
	if unfinished {
		value = `"true"`
	}
	patch := fmt.Appendf(nil, `{"metadata":{"annotations":{%q:%s}}}`, unfinishedDeleteAnnotation, value)
	_, err := b.clientset.CoreV1().Namespaces().Patch(ctx, b.namespaceFor(tenant), types.MergePatchType, patch, metav1.PatchOptions{})
	return ignoreNotFound(err)
}

func (b *Backend) hasUnfinishedDelete(ctx context.Context, tenant string) (bool, error) {
	ns, err := b.clientset.CoreV1().Namespaces().Get(ctx, b.namespaceFor(tenant), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, unfinished := ns.Annotations[unfinishedDeleteAnnotation]
	return unfinished, nil
}

// takeOverUnfinishedDelete makes what a partial delete left the create's own.
func (b *Backend) takeOverUnfinishedDelete(ctx context.Context, tenant string) error {
	unfinished, err := b.hasUnfinishedDelete(ctx, tenant)
	if err != nil || !unfinished {
		return err
	}
	return b.setUnfinishedDelete(ctx, tenant, false)
}

// createLock is held shared by the tenant's creates, and exclusively while a
// delete is being finished.
func (b *Backend) createLock(tenant string) *sync.RWMutex {
	l, _ := b.createLocks.LoadOrStore(tenant, &sync.RWMutex{})
	return l.(*sync.RWMutex)
}

// FinishDelete completes a delete that failed part-way and reports whether
// there was one. It leaves alone what a create in progress is using.
func (b *Backend) FinishDelete(ctx context.Context, ref box.BoxRef) (bool, error) {
	lock := b.createLock(ref.Tenant)
	if !lock.TryLock() {
		return false, nil
	}
	defer lock.Unlock()
	unfinished, err := b.hasUnfinishedDelete(ctx, ref.Tenant)
	if err != nil {
		return false, fmt.Errorf("k8s: look for an unfinished delete: %w", err)
	}
	if !unfinished {
		return false, nil
	}
	return true, b.Delete(ctx, ref, true)
}
