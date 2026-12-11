//go:build integration

package container

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
)

// #4205 review round 3: the account lock must not draw on the store's pool. If
// it did, as many adds of different collaborators as the pool has connections
// would each hold one for the lock and wait forever for a second one to write
// their row, and every other user of the pool (the SSH key registry, SSH
// authorization) would stall behind them. With a real store capped at
// MaxConns, MaxConns concurrent adds of distinct collaborators all return.
func TestAddCollaborator_PoolSizedConcurrentAddsAllReturn(t *testing.T) {
	const maxConns = 4
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping — a skipped test looks exactly like a passing one.")
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	store, err := collaborator.NewStore(context.Background(), fmt.Sprintf("%s%spool_max_conns=%d", dsn, sep, maxConns))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// A deadlocked add keeps its connection, and Close would wait for it.
	t.Cleanup(func() {
		if !t.Failed() {
			store.Close()
		}
	})
	if got := store.Pool().Config().MaxConns; got != maxConns {
		t.Fatalf("pool MaxConns = %d, want %d", got, maxConns)
	}

	// Every add pauses in step 2 (account made, no row yet) until all of them
	// are there, so all of them hold their account lock at once.
	var arrived sync.WaitGroup
	arrived.Add(maxConns)
	release := make(chan struct{})
	stubHostJumpAccounts(t, func(string, string, bool) error {
		arrived.Done()
		<-release
		return nil
	})

	// A fresh owner per run, so rows from an earlier run never collide.
	owner := fmt.Sprintf("p%d", time.Now().UnixNano()%1_000_000_000)
	cm := &CollaboratorManager{manager: &Manager{incus: newAccountBackend()}, store: store}

	done := make(chan error, maxConns)
	for i := 0; i < maxConns; i++ {
		user := fmt.Sprintf("c%d", i)
		go func() {
			_, err := cm.AddCollaborator(owner, user, []string{rbKey}, false, false)
			done <- err
		}()
	}

	allArrived := make(chan struct{})
	go func() { arrived.Wait(); close(allArrived) }()
	select {
	case <-allArrived:
	case <-time.After(20 * time.Second):
		t.Fatal("not every add reached step 2")
	}
	close(release)

	deadline := time.After(20 * time.Second)
	for i := 0; i < maxConns; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("add: %v", err)
			}
		case <-deadline:
			st := store.Pool().Stat()
			t.Fatalf("only %d/%d adds returned; pool acquired=%d max=%d", i, maxConns, st.AcquiredConns(), st.MaxConns())
		}
	}

	// The pool still serves other readers once the adds are done.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := store.List(ctx, owner+"-container")
	if err != nil {
		t.Fatalf("list after the adds: %v", err)
	}
	if len(list) != maxConns {
		t.Errorf("rows after the adds = %d, want %d", len(list), maxConns)
	}
	for i := 0; i < maxConns; i++ {
		_ = store.Remove(context.Background(), owner+"-container", fmt.Sprintf("c%d", i))
	}
}
