package trace

import (
	"context"
	"testing"
)

// The switch survives a new store over the same database (a daemon restart),
// and a cleared box is gone from the list.
func TestWatchStore(t *testing.T) {
	_, pool, box := testStore(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM workspace_watches WHERE container_name LIKE $1`, box+"%")
	})
	s, err := NewWatchStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewWatchStore: %v", err)
	}
	if _, ok, err := s.Get(ctx, box+"-a"); err != nil || ok {
		t.Fatalf("Get before Set = %v, %v; want off", ok, err)
	}
	if err := s.Set(ctx, box+"-a", "/workspace"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, box+"-a", "/srv/app"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, box+"-b", "/workspace"); err != nil {
		t.Fatal(err)
	}

	again, err := NewWatchStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok, err := again.Get(ctx, box+"-a"); err != nil || !ok || p != "/srv/app" {
		t.Fatalf("Get after restart = %q, %v, %v; want /srv/app", p, ok, err)
	}
	if err := again.Clear(ctx, box+"-b"); err != nil {
		t.Fatal(err)
	}
	if err := again.Clear(ctx, box+"-b"); err != nil {
		t.Fatalf("second Clear: %v", err)
	}
	all, err := again.WorkspaceWatches(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if all[box+"-a"] != "/srv/app" {
		t.Errorf("list = %v, want %s-a on /srv/app", all, box)
	}
	if _, ok := all[box+"-b"]; ok {
		t.Errorf("cleared %s-b still listed", box)
	}
}
