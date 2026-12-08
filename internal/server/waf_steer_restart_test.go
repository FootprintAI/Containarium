//go:build !containarium_client

package server

import (
	"os"
	"slices"
	"testing"
)

// The steerer's part in a daemon restart that leaves the programs attached
// (#4099): what it tells the enforcer about stopping and about taking over.

// restart is the next daemon: a steerer and kernel maps of its own, over the
// same policies, steer-set file and host. The file was written at the clock's
// present time.
func (h *wafSteerHarness) restart() {
	h.t.Helper()
	if _, err := os.Stat(h.path); err == nil {
		if err := os.Chtimes(h.path, h.now, h.now); err != nil {
			h.t.Fatal(err)
		}
	}
	cfg := h.s.cfg
	h.kernel = newFakeWafKernel()
	h.s = newWafSteerer(cfg)
	h.s.attach(h.kernel)
}

func TestWafSteerRestart_StopKeepsSteeringOnlyWhileSomethingIsFlagged(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.pass()
	if h.s.steering() {
		t.Fatal("steering with no policy")
	}
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	if !h.s.steering() {
		t.Fatal("not steering with a closed tenant flagged")
	}
	h.delete("alice")
	h.pass()
	if h.s.steering() {
		t.Fatal("still steering after the policy was removed")
	}
}

func TestWafSteerRestart_HandoverWaitsUntilClosedDestinationsAreFlagged(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.restart()

	if h.s.handoverReady() {
		t.Fatal("ready before a pass, with the earlier daemon's steer set listing a tenant")
	}
	// The policies cannot be read: this run's maps stay empty.
	store := h.store
	h.s.cfg.Policies = func() WafPolicyStore { return nil }
	h.pass()
	if h.s.handoverReady() || len(h.kernel.steer) != 0 {
		t.Fatalf("ready=%v with %d entries flagged while the policies cannot be read", h.s.handoverReady(), len(h.kernel.steer))
	}
	h.s.cfg.Policies = func() WafPolicyStore { return store }
	h.pass()
	want := []string{"2:0/t7+block+closed", "2:8080/t7+block+closed", "3:0/t7+block+closed", "3:8080/t7+block+closed"}
	if got := h.flagged(); !slices.Equal(got, want) {
		t.Fatalf("flagged %v, want %v", got, want)
	}
	if !h.s.handoverReady() || !h.kernel.enabled {
		t.Fatalf("ready=%v enabled=%v once every closed destination is flagged", h.s.handoverReady(), h.kernel.enabled)
	}
}

func TestWafSteerRestart_HandoverDoesNotWaitWithNothingToProtect(t *testing.T) {
	// No steer set: no earlier daemon steered.
	h := newWafSteerHarness(t, true)
	if !h.s.handoverReady() {
		t.Fatal("not ready with no steer-set file")
	}
	// A set that lists no tenant.
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.delete("alice")
	h.pass()
	h.restart()
	if !h.s.handoverReady() {
		t.Fatal("not ready with an empty steer set")
	}
	// An object that cannot steer will not get any readier.
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.restart()
	h.kernel.unsupported = true
	h.pass()
	if !h.s.handoverReady() {
		t.Fatal("not ready with an object that cannot steer")
	}
}

func TestWafSteerRestart_UnreadableSteerSetCountsAsSteering(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.restart()
	if err := os.WriteFile(h.path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if h.s.handoverReady() {
		t.Fatal("ready with a steer set that cannot be read")
	}
	h.pass()
	if !h.s.handoverReady() {
		t.Fatal("not ready after a pass that flagged the closed destinations")
	}
}

// A destination that fails open is flagged only once the process has had time
// to read the set. Across a restart it already has, unless the set changed.
func TestWafSteerRestart_OpenDestinationsDoNotSettleAgain(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafOpen, 8080))
	h.pass()
	h.pass()
	want := []string{"2:0/t7+block", "2:8080/t7+block", "3:0/t7+block", "3:8080/t7+block"}
	if got := h.flagged(); !slices.Equal(got, want) {
		t.Fatalf("flagged %v, want %v", got, want)
	}

	h.restart()
	h.pass()
	if got := h.flagged(); !slices.Equal(got, want) {
		t.Fatalf("first pass after a restart flagged %v, want %v", got, want)
	}
	if len(h.audits) != 0 {
		t.Fatalf("audited %d degradations", len(h.audits))
	}

	// A box came while the daemon was away: the set is new to the process.
	h.restart()
	h.boxes = append(h.boxes, testWafBox("a-late", "alice", 7, 5))
	h.pass()
	if got := h.flagged(); len(got) != 0 {
		t.Fatalf("flagged %v before the process could read the changed set", got)
	}
	h.pass()
	if got := h.flagged(); len(got) != 6 {
		t.Fatalf("flagged %v, want all three boxes", got)
	}
}
