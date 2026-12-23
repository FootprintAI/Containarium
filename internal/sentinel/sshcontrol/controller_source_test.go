package sshcontrol

import (
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const mainListener = pb.SSHBanListener_SSH_BAN_LISTENER_MAIN

// acquireFrom opens a fresh connection from host and asks for a lease on
// endpoint.
func (f *controlFixture) acquireFrom(host, id, endpoint string) (*pb.SSHUpstreamConnection, string, *pb.AcquireSSHUpstreamResponse) {
	f.t.Helper()
	ref := f.openFrom(f.client, mainListener, id, host)
	token := f.route(f.client, ref)
	return ref, token, f.acquire(f.client, ref, token, endpoint)
}

// One client address cannot take more than its share of a backend's budget,
// even while the backend as a whole still has room, and another client is
// unaffected.
func TestControlOneSourceCannotSpendTheWholeBudget(t *testing.T) {
	f := newControlFixture(t) // budget 2, one attempt costs 1: a source's share is 1

	_, _, first := f.acquireFrom("198.51.100.1", "probe-1", "127.0.0.1:22")
	if !first.Admitted {
		t.Fatal("a source's first setup was refused")
	}
	_, _, second := f.acquireFrom("198.51.100.1", "probe-2", "127.0.0.1:22")
	if second.Admitted {
		t.Fatal("one source started a second setup while its first was still pending")
	}
	if second.Reason != pb.SSHUpstreamAdmissionReason_SSH_UPSTREAM_ADMISSION_REASON_BUDGET_EXHAUSTED {
		t.Errorf("reason = %v, want BUDGET_EXHAUSTED", second.Reason)
	}
	if second.RetryAt == nil || !second.RetryAt.AsTime().After(f.clock.now()) {
		t.Errorf("refusal carries no usable retry time: %v", second.RetryAt)
	}
	// The backend still had room, so a different client gets through.
	if _, _, other := f.acquireFrom("198.51.100.2", "client-2", "127.0.0.1:22"); !other.Admitted {
		t.Fatal("a second source was refused although the backend budget had room")
	}
}

// A setup that is never reported keeps the source's share until its lease
// deadline plus a window, then returns it.
func TestControlAbandonedSetupHoldsShareForOneWindow(t *testing.T) {
	f := newControlFixture(t)
	if _, _, l := f.acquireFrom("198.51.100.1", "abandoned", "127.0.0.1:22"); !l.Admitted {
		t.Fatal("first setup refused")
	}
	// Past the 5s lease deadline, well inside the 1m window.
	f.clock.advance(10 * time.Second)
	if _, _, l := f.acquireFrom("198.51.100.1", "retry-early", "127.0.0.3:22"); !l.Admitted {
		t.Fatal("a different backend must not share the source's hold")
	}
	if _, _, l := f.acquireFrom("198.51.100.1", "retry-same", "127.0.0.1:22"); l.Admitted {
		t.Fatal("an abandoned setup released the source's share before its window ended")
	}
	f.clock.advance(2 * time.Minute)
	if _, _, l := f.acquireFrom("198.51.100.1", "retry-late", "127.0.0.1:22"); !l.Admitted {
		t.Fatal("the source's share did not return after the window")
	}
}

// A setup that finishes, or is rejected on authentication (which the ban
// counters already limit), returns the source's share at once.
func TestControlFinishedSetupReleasesSourceShare(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome pb.SSHUpstreamOutcome
	}{
		{"ready", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SSH_READY},
		{"client auth rejected", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_CLIENT_AUTH_REJECTED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newControlFixture(t)
			ref, token, l := f.acquireFrom("198.51.100.1", "first", "127.0.0.1:22")
			if !l.Admitted {
				t.Fatal("first setup refused")
			}
			f.finish(ref, token, l, tc.outcome)
			if _, _, again := f.acquireFrom("198.51.100.1", "second", "127.0.0.1:22"); !again.Admitted {
				t.Fatalf("a setup that ended %s did not return the source's share", tc.name)
			}
		})
	}
}

// A setup that fails without a verdict keeps the share for the window.
func TestControlUnclassifiedFailureKeepsSourceShare(t *testing.T) {
	f := newControlFixture(t)
	ref, token, l := f.acquireFrom("198.51.100.1", "first", "127.0.0.1:22")
	if !l.Admitted {
		t.Fatal("first setup refused")
	}
	f.finish(ref, token, l, pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SETUP_FAILED)
	f.clock.advance(time.Second) // past the backend's cooldown, inside the window
	if _, _, again := f.acquireFrom("198.51.100.1", "second", "127.0.0.1:22"); again.Admitted {
		t.Fatal("an unclassified failure returned the source's share at once")
	}
	if _, _, other := f.acquireFrom("198.51.100.2", "other", "127.0.0.1:22"); !other.Admitted {
		t.Fatal("another source was refused after one source's failure")
	}
}

func TestSourceRiskCap_IsAQuarterOfTheBudgetNeverBelowOneAttempt(t *testing.T) {
	for _, tc := range []struct {
		budget, risk uint32
		want         int
	}{
		{1, 1, 1}, {2, 1, 1}, {4, 1, 1}, {7, 1, 1}, {8, 1, 2}, {20, 1, 5},
		{20, 2, 4}, // 10 attempts, a quarter is 2, each costing 2
		{6, 3, 3},  // 2 attempts: never below one
	} {
		c := &Controller{cfg: Config{Policy: &pb.SSHUpstreamPolicy{FailureBudget: tc.budget, RiskPerAttempt: tc.risk}}}
		if got := c.sourceRiskCap(); got != tc.want {
			t.Errorf("budget %d, risk %d: cap = %d, want %d", tc.budget, tc.risk, got, tc.want)
		}
	}
}
