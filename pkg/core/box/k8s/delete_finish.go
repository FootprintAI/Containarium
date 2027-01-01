package k8s

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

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
// giveBack, never nil, is for a create that then makes no Sandbox: it puts the
// record back, also when the create's own ctx has ended.
func (b *Backend) takeOverUnfinishedDelete(ctx context.Context, tenant string) (giveBack func(), err error) {
	unfinished, err := b.hasUnfinishedDelete(ctx, tenant)
	if err != nil || !unfinished {
		return func() {}, err
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := b.setUnfinishedDelete(ctx, tenant, true); err != nil {
			log.Printf("[k8s] box %q: the create failed, and the earlier unfinished delete could not be recorded again: %v", tenant, err)
		}
	}, b.setUnfinishedDelete(ctx, tenant, false)
}

// createLock is held shared by the tenant's creates, and exclusively while a
// delete is being finished.
func (b *Backend) createLock(tenant string) *sync.RWMutex {
	l, _ := b.createLocks.LoadOrStore(tenant, &sync.RWMutex{})
	return l.(*sync.RWMutex)
}

// FinishDelete completes a delete that failed part-way and reports whether
// there was one. It leaves alone what a create in progress is using, and a box
// whose Sandbox exists, which is Delete's to remove. The route needs no look:
// Delete removes it before the Sandbox, and a create adds it after.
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
	// Read here, not by the caller: another process may have made it since.
	st, err := b.Get(ctx, ref)
	if err != nil {
		return false, fmt.Errorf("k8s: look for the box of an unfinished delete: %w", err)
	}
	if st != nil {
		return false, nil
	}
	return true, b.deleteLeftovers(ctx, ref.Tenant)
}
