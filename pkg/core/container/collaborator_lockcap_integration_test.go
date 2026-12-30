//go:build integration

package container

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/footprintai/containarium/internal/collaborator"
)

// #4259: each add or remove in flight holds one Postgres connection of its own
// for the account lock. Without a bound, a burst of concurrent adds opens one
// per call and can fill max_connections, starving every other store on the
// database. With the per-process cap, a burst of many more adds than the cap
// never has more than pool + cap backends open, every add returns, and the
// store's own pool keeps serving reads during the burst.
func TestAddCollaborator_BurstOfAddsStaysWithinLockConnCap(t *testing.T) {
	const (
		maxConns = 4
		lockCap  = collaborator.MaxLockConns
		adds     = 5 * lockCap
		// One box may hold only its share of the cap (#4264): spread the burst
		// over enough boxes that together they ask for more than the cap.
		boxes = lockCap
	)
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping — a skipped test looks exactly like a passing one.")
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	// The store's pool and its lock connections share this application_name
	// (the lock connection copies the pool's settings), so pg_stat_activity can
	// count exactly this store's backends.
	appName := fmt.Sprintf("lockcap%d", time.Now().UnixNano()%1_000_000_000)
	store, err := collaborator.NewStore(context.Background(),
		fmt.Sprintf("%s%spool_max_conns=%d&application_name=%s", dsn, sep, maxConns, appName))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			store.Close()
		}
	})

	sampler, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatalf("sampler connect: %v", err)
	}
	defer func() { _ = sampler.Close(context.Background()) }()

	// Every add holds its lock for a while in step 2, so a burst without a cap
	// has all of them open at once.
	stubHostJumpAccounts(t, func(string, string, string, bool) error {
		time.Sleep(100 * time.Millisecond)
		return nil
	})

	run := time.Now().UnixNano() % 1_000_000_000
	ownerOf := func(i int) string { return fmt.Sprintf("q%d%c", run, 'a'+i%boxes) }
	cm := &CollaboratorManager{manager: &Manager{incus: newAccountBackend()}, store: store}

	burstDone := make(chan struct{})
	var samplerWG sync.WaitGroup

	// Sample this store's backends and granted advisory locks until the burst ends.
	var maxBackends, maxLocks int64
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		for {
			var backends, locks int64
			err := sampler.QueryRow(context.Background(), `
				SELECT
				  (SELECT count(*) FROM pg_stat_activity WHERE application_name = $1),
				  (SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
				    WHERE l.locktype = 'advisory' AND l.granted AND a.application_name = $1)`,
				appName).Scan(&backends, &locks)
			if err == nil {
				if backends > maxBackends {
					maxBackends = backends
				}
				if locks > maxLocks {
					maxLocks = locks
				}
			}
			select {
			case <-burstDone:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()

	// Read through the store's own pool while the burst runs.
	var reads, failedReads atomic.Int64
	var firstReadErr atomic.Value
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := store.List(ctx, ownerOf(0)+"-container")
			cancel()
			reads.Add(1)
			if err != nil {
				failedReads.Add(1)
				firstReadErr.CompareAndSwap(nil, err.Error())
			}
			select {
			case <-burstDone:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()

	done := make(chan error, adds)
	for i := 0; i < adds; i++ {
		owner, user := ownerOf(i), fmt.Sprintf("c%d", i)
		go func() {
			_, err := cm.AddCollaborator(owner, user, []string{rbKey}, false, false)
			done <- err
		}()
	}

	var failed []error
	deadline := time.After(60 * time.Second)
	for i := 0; i < adds; i++ {
		select {
		case err := <-done:
			if err != nil {
				failed = append(failed, err)
			}
		case <-deadline:
			close(burstDone)
			samplerWG.Wait()
			t.Fatalf("only %d/%d adds returned", i, adds)
		}
	}
	close(burstDone)
	samplerWG.Wait()

	t.Logf("%d adds, cap %d, pool %d: peak backends %d, peak advisory locks %d, %d reads during the burst",
		adds, lockCap, maxConns, maxBackends, maxLocks, reads.Load())
	if maxBackends > maxConns+lockCap {
		t.Errorf("peak backends = %d, want at most pool %d + cap %d", maxBackends, maxConns, lockCap)
	}
	if maxLocks > lockCap {
		t.Errorf("peak granted advisory locks = %d, want at most %d", maxLocks, lockCap)
	}
	if n := failedReads.Load(); n > 0 {
		t.Errorf("%d/%d reads through the store's pool failed during the burst; first: %v", n, reads.Load(), firstReadErr.Load())
	}

	// Every add either succeeded with its row, or failed and left no row.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows := 0
	for b := 0; b < boxes; b++ {
		list, err := store.List(ctx, ownerOf(b)+"-container")
		if err != nil {
			t.Fatalf("list after the burst: %v", err)
		}
		rows += len(list)
	}
	if want := adds - len(failed); rows != want {
		t.Errorf("rows after the burst = %d, want %d (%d adds failed)", rows, want, len(failed))
	}
	for _, err := range failed {
		t.Errorf("add failed under the cap: %v", err)
	}
	for i := 0; i < adds; i++ {
		_ = store.Remove(context.Background(), ownerOf(i)+"-container", fmt.Sprintf("c%d", i))
	}
}
