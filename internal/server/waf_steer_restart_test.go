//go:build !containarium_client

package server

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"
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

// The earlier daemon refused connections to a closed tenant's box. The next
// one's first pass may not know that box, or its address: it goes on refusing
// that address, so the handover opens nothing (#4141 review).
func TestWafSteerRestart_EarlierClosedAddressStaysRefused(t *testing.T) {
	both := []string{"2:0/t7+block+closed", "2:8080/t7+block+closed", "3:0/t7+block+closed", "3:8080/t7+block+closed"}
	for name, forget := range map[string]func(h *wafSteerHarness){
		"address unknown": func(h *wafSteerHarness) {
			h.boxes[1].HasAddr, h.boxes[1].Addr = false, [4]byte{}
		},
		"box missing from the pass": func(h *wafSteerHarness) {
			h.boxes = slices.Delete(h.boxes, 1, 2)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newWafSteerHarness(t, true)
			h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
			h.pass()
			h.restart()
			forget(h)
			h.pass()
			if got := h.flagged(); !slices.Equal(got, both) {
				t.Fatalf("first pass flagged %v, want a-server's earlier address refused too: %v", got, both)
			}
			if !h.s.handoverReady() {
				t.Fatal("not ready with every earlier closed address flagged")
			}
			// The process is not told an address the host does not know.
			if got := h.steerSet().GetTenants()[0].GetAddresses(); slices.Contains(got, "10.0.0.3") {
				t.Fatalf("steer set lists %v", got)
			}
			h.pass()
			if got := h.flagged(); !slices.Equal(got, both) {
				t.Fatalf("a later pass flagged %v, want %v", got, both)
			}

			// Another tenant's box has the address now: it is not alice's to refuse.
			taken := testWafBox("b-late", "bob", 8, 3)
			h.boxes = append(h.boxes, taken)
			h.pass()
			if got, want := h.flagged(), both[:2]; !slices.Equal(got, want) {
				t.Fatalf("with the address in another tenant's hands, flagged %v, want %v", got, want)
			}
		})
	}
}

// The earlier daemon's closed tenant has no box this pass knows, so no tenant id
// to flag her addresses with. No sender of hers is on this run's programs
// either, so the handover does not wait for her (it could wait for ever: she may
// have no box left). Her addresses are kept, and flagged with her first box.
func TestWafSteerRestart_EarlierClosedTenantWithNoKnownBoxDoesNotHoldTheHandover(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.restart()
	all := h.boxes
	h.boxes = all[2:]
	h.pass()
	if !h.s.handoverReady() || len(h.flagged()) != 0 {
		t.Fatalf("ready=%v flagged=%v with no box of alice's known", h.s.handoverReady(), h.flagged())
	}
	// One of her boxes is back, the other is not: both addresses are refused.
	h.boxes = append([]wafBox{all[0]}, all[2:]...)
	h.pass()
	if got := h.flagged(); len(got) != 4 {
		t.Fatalf("flagged %v once a box of hers is known, want both earlier addresses", got)
	}
	// And a second restart in between does not lose them.
	h.restart()
	h.boxes = all[2:]
	h.pass()
	h.restart()
	h.boxes = append([]wafBox{all[0]}, all[2:]...)
	h.pass()
	if got := h.flagged(); len(got) != 4 {
		t.Fatalf("after two restarts flagged %v, want both earlier addresses", got)
	}
}

// A destination the earlier daemon was refusing because the host had stopped
// knowing its address is not in the steer set (the process must not dial it).
// It is carried across the stop all the same (#4141 review).
func TestWafSteerRestart_LostDestinationIsStillRefusedAfterARestart(t *testing.T) {
	both := []string{"2:0/t7+block+closed", "2:8080/t7+block+closed", "3:0/t7+block+closed", "3:8080/t7+block+closed"}
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.boxes[1].HasAddr, h.boxes[1].Addr = false, [4]byte{}
	h.pass()
	if got := h.steerSet().GetTenants()[0].GetAddresses(); !slices.Equal(got, []string{"10.0.0.2"}) {
		t.Fatalf("steer set lists %v", got)
	}
	for restart := 1; restart <= 2; restart++ {
		h.restart()
		h.pass()
		if got := h.flagged(); !slices.Equal(got, both) {
			t.Fatalf("restart %d: flagged %v, want the lost destination refused too: %v", restart, got, both)
		}
		if !h.s.handoverReady() {
			t.Fatalf("restart %d: not ready", restart)
		}
		if got := h.steerSet().GetTenants()[0].GetAddresses(); !slices.Equal(got, []string{"10.0.0.2"}) {
			t.Fatalf("restart %d: steer set lists %v", restart, got)
		}
	}
	// Nothing is carried once nothing is refused.
	h.delete("alice")
	h.pass()
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.restart()
	h.pass()
	if got := h.flagged(); !slices.Equal(got, both[:2]) {
		t.Fatalf("after the policy was removed and set again, flagged %v, want %v", got, both[:2])
	}
}

// A tenant that stopped failing closed while the daemon was away has nothing
// of the earlier daemon's to keep refusing.
func TestWafSteerRestart_EarlierAddressOfATenantNoLongerClosedIsDropped(t *testing.T) {
	h := newWafSteerHarness(t, true)
	h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
	h.pass()
	h.restart()
	h.set(wafInHostPolicy("alice", wafBlock, wafOpen, 8080))
	h.boxes = slices.Delete(h.boxes, 1, 2)
	h.pass()
	h.pass()
	if got, want := h.flagged(), []string{"2:0/t7+block", "2:8080/t7+block"}; !slices.Equal(got, want) {
		t.Fatalf("flagged %v, want %v", got, want)
	}
	if !h.s.handoverReady() {
		t.Fatal("not ready")
	}
}

// A daemon that is stopping cancels the pass it is in. What that pass leaves is
// what the programs go on deciding by, so it must leave things as they were:
// seen on a 6.8 kernel, the cancelled plumbing check took every sender out and
// the closed tenant was refused for the whole stop (#4141).
func TestWafSteerRestart_ACancelledPassLeavesTheSteeringAsItWas(t *testing.T) {
	for name, cancelDuring := range map[string]bool{"before the pass": false, "during the plumbing check": true} {
		t.Run(name, func(t *testing.T) {
			h := newWafSteerHarness(t, true)
			h.set(wafInHostPolicy("alice", wafBlock, wafClosed, 8080))
			h.set(wafInHostPolicy("bob", wafBlock, wafOpen, 8080))
			h.pass()
			h.pass()
			flagged, senders, audits := h.flagged(), h.senders(), len(h.audits)
			if len(flagged) != 6 || len(senders) != 3 {
				t.Fatalf("before: flagged %v, senders %v", flagged, senders)
			}

			ctx, cancel := context.WithCancel(context.Background())
			if cancelDuring {
				h.host.onEnsure = cancel
			} else {
				cancel()
			}
			h.now = h.now.Add(10 * time.Second)
			h.beat()
			h.s.Reconcile(ctx, h.boxes)
			if got := h.senders(); !slices.Equal(got, senders) {
				t.Fatalf("senders %v after a cancelled pass, want %v", got, senders)
			}
			if got := h.flagged(); !slices.Equal(got, flagged) {
				t.Fatalf("flagged %v after a cancelled pass, want %v", got, flagged)
			}
			if len(h.audits) != audits {
				t.Fatalf("a cancelled pass audited %d degradations", len(h.audits)-audits)
			}
			if !h.s.steering() {
				t.Fatal("not steering after a cancelled pass")
			}
		})
	}
}
