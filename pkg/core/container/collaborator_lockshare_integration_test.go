//go:build integration

package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
	"github.com/footprintai/containarium/pkg/core/incus"
)

func lockShareStore(t *testing.T) *collaborator.Store {
	t.Helper()
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping — a skipped test looks exactly like a passing one.")
	}
	store, err := collaborator.NewStore(context.Background(), dsn)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

// holdInStep2 makes the jump-server step of every account whose name starts
// with prefix block until the returned release is called, and reports each
// arrival on arrived.
func holdInStep2(t *testing.T, prefix string) (arrived chan struct{}, release func()) {
	t.Helper()
	arrived = make(chan struct{}, 10*collaborator.MaxLockConns)
	gate := make(chan struct{})
	stubHostJumpAccounts(t, func(account, _, _ string, _ bool) error {
		if strings.HasPrefix(account, prefix) {
			arrived <- struct{}{}
			<-gate
		}
		return nil
	})
	return arrived, func() { close(gate) }
}

func waitArrivals(t *testing.T, arrived <-chan struct{}, n int) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case <-arrived:
		case <-deadline:
			t.Fatalf("only %d/%d adds reached step 2", i, n)
		}
	}
}

// #4264: MaxLockConns adds of one box that never return leave slots for the
// other boxes: an add on another box succeeds at once.
func TestAddCollaborator_HungBoxDoesNotBlockOtherBoxes(t *testing.T) {
	store := lockShareStore(t)
	id := time.Now().UnixNano() % 1_000_000
	hungOwner, freeOwner := fmt.Sprintf("h%d", id), fmt.Sprintf("f%d", id)
	arrived, release := holdInStep2(t, hungOwner)
	cm := &CollaboratorManager{manager: &Manager{incus: newAccountBackend()}, store: store}

	hung := make(chan error, collaborator.MaxLockConns)
	for i := 0; i < collaborator.MaxLockConns; i++ {
		user := fmt.Sprintf("c%d", i)
		go func() {
			_, err := cm.AddCollaborator(hungOwner, user, []string{rbKey}, false, false)
			hung <- err
		}()
	}
	waitArrivals(t, arrived, collaborator.MaxLockConnsPerBox)

	start := time.Now()
	_, err := cm.AddCollaborator(freeOwner, "alice", []string{rbKey}, false, false)
	if err != nil {
		t.Errorf("add on another box: %v", err)
	}
	if took := time.Since(start); took > accountLockWait/2 {
		t.Errorf("add on another box took %s", took)
	}

	release()
	for i := 0; i < collaborator.MaxLockConns; i++ {
		if err := <-hung; err != nil {
			t.Errorf("held add after release: %v", err)
		}
	}
	for _, owner := range []string{hungOwner, freeOwner} {
		if _, err := store.RemoveByContainer(context.Background(), owner+"-container"); err != nil {
			t.Errorf("clean up %s: %v", owner, err)
		}
	}
}

// #4264: with every slot of the process taken by other boxes, a remove revokes
// after removeSlotWait instead of waiting out accountLockWait.
func TestRemoveCollaborator_AllSlotsTakenRevokesQuickly(t *testing.T) {
	store := lockShareStore(t)
	id := time.Now().UnixNano() % 1_000_000
	victim := fmt.Sprintf("v%d", id)
	prefix := fmt.Sprintf("h%d", id)
	arrived, release := holdInStep2(t, prefix)
	fake := newAccountBackend()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, store: store}

	if _, err := cm.AddCollaborator(victim, "alice", []string{rbKey}, false, false); err != nil {
		t.Fatalf("seed the collaborator to remove: %v", err)
	}
	const boxes = collaborator.MaxLockConns / collaborator.MaxLockConnsPerBox
	held := make(chan error, collaborator.MaxLockConns)
	for b := 0; b < boxes; b++ {
		for i := 0; i < collaborator.MaxLockConnsPerBox; i++ {
			owner, user := fmt.Sprintf("%s%c", prefix, 'a'+b), fmt.Sprintf("c%d", i)
			go func() {
				_, err := cm.AddCollaborator(owner, user, []string{rbKey}, false, false)
				held <- err
			}()
		}
	}
	waitArrivals(t, arrived, collaborator.MaxLockConns)

	start := time.Now()
	if err := cm.RemoveCollaborator(victim, "alice"); err != nil {
		t.Errorf("remove: %v", err)
	}
	took := time.Since(start)
	if took < removeSlotWait {
		t.Errorf("remove took %s, less than the slot wait %s: the slots were not all taken", took, removeSlotWait)
	}
	if limit := removeSlotWait + 5*time.Second; took > limit {
		t.Errorf("remove took %s, want at most %s", took, limit)
	}
	fake.mu.Lock()
	if fake.accounts[victim+"-container-alice"] {
		t.Error("the account is still in the box after the remove")
	}
	fake.mu.Unlock()

	release()
	for i := 0; i < collaborator.MaxLockConns; i++ {
		if err := <-held; err != nil {
			t.Errorf("held add after release: %v", err)
		}
	}
	for b := 0; b < boxes; b++ {
		_, _ = store.RemoveByContainer(context.Background(), fmt.Sprintf("%s%c-container", prefix, 'a'+b))
	}
}

func (f *hangingBackend) accountCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.accounts)
}

// #4264: a remove waits for an add of the same account that is in progress,
// also when the box's two slots are both busy, and never runs beside it. When
// both have returned, the account is gone from the box and from the database.
func TestRemoveCollaborator_WaitsForAddOfSameAccount(t *testing.T) {
	cases := []struct {
		name string
		// hold makes every add of owner's box stop part-way, and returns the
		// backend, a wait for n adds to have stopped, and the release.
		hold func(t *testing.T, owner string) (incus.Backend, func(n int), func())
	}{
		{"add held in adduser", func(t *testing.T, owner string) (incus.Backend, func(int), func()) {
			stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
			fake := newHangingBackend(t, "adduser")
			return fake, func(n int) {
				deadline := time.Now().Add(20 * time.Second)
				for fake.accountCount() < n {
					if time.Now().After(deadline) {
						t.Fatalf("only %d/%d adds reached adduser", fake.accountCount(), n)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}, fake.resume
		}},
		{"add held in the jump-server step", func(t *testing.T, owner string) (incus.Backend, func(int), func()) {
			arrived, release := holdInStep2(t, owner)
			return newAccountBackend(), func(n int) { waitArrivals(t, arrived, n) }, release
		}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := lockShareStore(t)
			owner := fmt.Sprintf("w%d%c", time.Now().UnixNano()%1_000_000, 'a'+i)
			backend, waitHeld, release := tc.hold(t, owner)
			cm := &CollaboratorManager{manager: &Manager{incus: backend}, store: store}

			adds := make(chan error, 2)
			for _, user := range []string{"alice", "bob"} {
				go func() {
					_, err := cm.AddCollaborator(owner, user, []string{rbKey}, false, false)
					adds <- err
				}()
			}
			waitHeld(2) // both of the box's slots are busy

			removed := make(chan error, 1)
			go func() { removed <- cm.RemoveCollaborator(owner, "alice") }()
			select {
			case err := <-removed:
				t.Errorf("the remove returned beside a running add of the same account: %v", err)
				removed <- err
			case <-time.After(removeSlotWait + 2*time.Second):
			}

			release()
			for i := 0; i < 2; i++ {
				if err := <-adds; err != nil {
					t.Errorf("add: %v", err)
				}
			}
			if err := <-removed; err != nil {
				t.Errorf("remove: %v", err)
			}
			account := owner + "-container-alice"
			if out, _, err := backend.ExecWithOutput("", []string{"getent", "passwd", account}); err == nil {
				t.Errorf("the account is still in the box after the remove: %s", out)
			}
			if _, err := store.Get(context.Background(), owner+"-container", "alice"); !errors.Is(err, collaborator.ErrNotFound) {
				t.Errorf("the row is still there after the remove: err = %v", err)
			}
			if _, err := store.RemoveByContainer(context.Background(), owner+"-container"); err != nil {
				t.Errorf("clean up: %v", err)
			}
		})
	}
}
