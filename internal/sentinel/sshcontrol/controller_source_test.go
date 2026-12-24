package sshcontrol

import (
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	mainListener = pb.SSHBanListener_SSH_BAN_LISTENER_MAIN
	shareDenied  = pb.SSHUpstreamAdmissionReason_SSH_UPSTREAM_ADMISSION_REASON_SOURCE_SHARE_EXHAUSTED
	budgetDenied = pb.SSHUpstreamAdmissionReason_SSH_UPSTREAM_ADMISSION_REASON_BUDGET_EXHAUSTED
)

// acquireFrom opens a fresh connection from host and asks for a lease on
// endpoint.
func (f *controlFixture) acquireFrom(host, id, endpoint string) (*pb.SSHUpstreamConnection, string, *pb.AcquireSSHUpstreamResponse) {
	f.t.Helper()
	ref := f.openFrom(f.client, mainListener, id, host)
	token := f.route(f.client, ref)
	return ref, token, f.acquire(f.client, ref, token, endpoint)
}

// refusedUntil requires a source-share refusal whose retry time is exactly at.
func (f *controlFixture) refusedUntil(r *pb.AcquireSSHUpstreamResponse, at time.Time) {
	f.t.Helper()
	if r.Admitted {
		f.t.Fatal("the source's setup was admitted past its share")
	}
	if r.Reason != shareDenied {
		f.t.Fatalf("reason = %v, want SOURCE_SHARE_EXHAUSTED", r.Reason)
	}
	if got := r.GetRetryAt().AsTime(); !got.Equal(at) {
		f.t.Fatalf("retry at %v, want %v", got, at)
	}
}

// shares is the number of client addresses holding part of some budget.
func (f *controlFixture) shares() int {
	f.server.mu.Lock()
	defer f.server.mu.Unlock()
	return len(f.server.sourceShares)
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
	// The pending setup's share is held until its deadline plus a window.
	f.refusedUntil(second, first.GetDeadline().AsTime().Add(time.Minute))
	// The backend still had room, so a different client gets through.
	if _, _, other := f.acquireFrom("198.51.100.2", "client-2", "127.0.0.1:22"); !other.Admitted {
		t.Fatal("a second source was refused although the backend budget had room")
	}
	// Now the backend itself is exhausted: a third address, holding nothing,
	// gets the backend-wide reason, not the per-address one.
	if _, _, third := f.acquireFrom("198.51.100.3", "client-3", "127.0.0.1:22"); third.Admitted || third.Reason != budgetDenied {
		t.Fatalf("third source = %v, want refused with BUDGET_EXHAUSTED", third)
	}
}

// A setup that is never reported keeps the source's share until its lease
// deadline plus a window, then returns it, and the share table drains.
func TestControlAbandonedSetupHoldsShareForOneWindow(t *testing.T) {
	f := newControlFixture(t)
	_, _, l := f.acquireFrom("198.51.100.1", "abandoned", "127.0.0.1:22")
	if !l.Admitted {
		t.Fatal("first setup refused")
	}
	held := l.GetDeadline().AsTime().Add(time.Minute)
	// Past the 5s lease deadline, well inside the 1m window.
	f.clock.advance(10 * time.Second)
	if _, _, l := f.acquireFrom("198.51.100.1", "other-backend", "127.0.0.3:22"); !l.Admitted {
		t.Fatal("a different backend must not share the source's hold")
	}
	_, _, early := f.acquireFrom("198.51.100.1", "retry-early", "127.0.0.1:22")
	f.refusedUntil(early, held)
	f.clock.advance(held.Sub(f.clock.now()))
	ref, token, late := f.acquireFrom("198.51.100.1", "retry-late", "127.0.0.1:22")
	if !late.Admitted {
		t.Fatal("the source's share did not return at the end of the window")
	}
	f.finish(ref, token, late, pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SSH_READY)
	// The other backend's abandoned setup ages out too; the next reap empties
	// the table.
	f.clock.advance(2 * time.Minute)
	f.openFrom(f.client, mainListener, "reap", "198.51.100.9")
	if n := f.shares(); n != 0 {
		t.Fatalf("%d source shares remain after every window ended", n)
	}
}

// The source keeps its share for exactly the outcomes the gate charges to the
// backend for a window, and gets it back for the ones the gate does not.
func TestControlSourceShareFollowsTheGatesCharge(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome pb.SSHUpstreamOutcome
		kept    bool
	}{
		{"ready", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SSH_READY, false},
		{"tcp refused", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_TCP_REFUSED, false},
		{"connect failed", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_CONNECT_FAILED, false},
		{"setup failed", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SETUP_FAILED, true},
		{"host key failed", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_HOST_KEY_FAILED, true},
		{"client auth rejected", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_CLIENT_AUTH_REJECTED, true},
		{"proxy auth rejected", pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_PROXY_AUTH_REJECTED, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newControlFixture(t)
			ref, token, l := f.acquireFrom("198.51.100.1", "first", "127.0.0.1:22")
			if !l.Admitted {
				t.Fatal("first setup refused")
			}
			f.finish(ref, token, l, tc.outcome)
			done := f.clock.now()
			f.clock.advance(time.Second) // past the backend's first backoff
			_, _, again := f.acquireFrom("198.51.100.1", "second", "127.0.0.1:22")
			if !tc.kept {
				if !again.Admitted {
					t.Fatalf("a setup that ended %s did not return the source's share: %v", tc.name, again)
				}
				return
			}
			f.refusedUntil(again, done.Add(time.Minute))
			if _, _, other := f.acquireFrom("198.51.100.2", "other", "127.0.0.1:22"); !other.Admitted {
				t.Fatal("another source was refused after one source's failure")
			}
		})
	}
}

// A setup ended by a new route on the same connection, or by a pipe-creation
// error, is a failure without a verdict: the share is kept for a window.
func TestControlEndedSetupKeepsSourceShare(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(f *controlFixture, ref *pb.SSHUpstreamConnection)
	}{
		{"new route", func(f *controlFixture, ref *pb.SSHUpstreamConnection) { _ = f.route(f.client, ref) }},
		{"pipe create", func(f *controlFixture, ref *pb.SSHUpstreamConnection) {
			_ = f.count(ref, pb.SSHUpstreamFailureKind_SSH_UPSTREAM_FAILURE_KIND_PIPE_CREATE)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newControlFixture(t)
			ref, _, l := f.acquireFrom("198.51.100.1", "first", "127.0.0.1:22")
			if !l.Admitted {
				t.Fatal("first setup refused")
			}
			f.clock.advance(2 * time.Second)
			tc.end(f, ref)
			done := f.clock.now()
			f.clock.advance(time.Second)
			_, _, again := f.acquireFrom("198.51.100.1", "second", "127.0.0.1:22")
			f.refusedUntil(again, done.Add(time.Minute))
		})
	}
}

// A completion that arrives after the lease deadline is not accepted; the
// share stays until the deadline plus a window, as the gate's charge does.
func TestControlLateCompletionKeepsSourceShare(t *testing.T) {
	f := newControlFixture(t)
	ref, token, l := f.acquireFrom("198.51.100.1", "late", "127.0.0.1:22")
	if !l.Admitted {
		t.Fatal("first setup refused")
	}
	held := l.GetDeadline().AsTime().Add(time.Minute)
	f.clock.advance(6 * time.Second) // past the 5s lease deadline
	r, err := f.client.CompleteSSHUpstream(t.Context(), &pb.CompleteSSHUpstreamRequest{Connection: ref, RouteToken: token, LeaseToken: l.LeaseToken, Outcome: pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SSH_READY})
	if err == nil && r.GetAccepted() {
		t.Fatal("a completion after the lease deadline was accepted")
	}
	f.clock.advance(5 * time.Second)
	_, _, again := f.acquireFrom("198.51.100.1", "again", "127.0.0.1:22")
	f.refusedUntil(again, held)
	f.clock.advance(held.Sub(f.clock.now()))
	if _, _, after := f.acquireFrom("198.51.100.1", "after", "127.0.0.1:22"); !after.Admitted {
		t.Fatal("the share did not return at the deadline plus a window")
	}
}

// With a budget large enough for a share above one attempt, the source may
// hold several, is refused at its share with the time its oldest one ages out,
// and gets back exactly the part that expired.
func TestControlShareAboveOneAttempt(t *testing.T) {
	f := newControlFixtureWith(t, func(p *pb.SSHUpstreamPolicy) { p.FailureBudget = 8 }) // share: 2 attempts
	reject := func(id string) time.Time {
		ref, token, l := f.acquireFrom("198.51.100.1", id, "127.0.0.1:22")
		if !l.Admitted {
			t.Fatalf("%s refused inside the source's share", id)
		}
		f.finish(ref, token, l, pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_CLIENT_AUTH_REJECTED)
		return f.clock.now()
	}
	first := reject("a1")
	f.clock.advance(10 * time.Second)
	second := reject("a2")
	f.clock.advance(10 * time.Second)
	_, _, third := f.acquireFrom("198.51.100.1", "a3", "127.0.0.1:22")
	f.refusedUntil(third, first.Add(time.Minute))
	ref, token, other := f.acquireFrom("198.51.100.2", "b1", "127.0.0.1:22")
	if !other.Admitted {
		t.Fatal("another source was refused while the backend had room")
	}
	f.finish(ref, token, other, pb.SSHUpstreamOutcome_SSH_UPSTREAM_OUTCOME_SSH_READY)
	f.clock.advance(first.Add(time.Minute).Sub(f.clock.now()))
	reject("a4") // the first share aged out; the second is still held
	_, _, fifth := f.acquireFrom("198.51.100.1", "a5", "127.0.0.1:22")
	f.refusedUntil(fifth, second.Add(time.Minute))
}

// The share is per client address, not per spelling or listener: an
// IPv4-mapped IPv6 form and the anonymous listener use the same share.
func TestControlShareIsPerAddressAcrossFormsAndListeners(t *testing.T) {
	f := newControlFixture(t)
	_, _, first := f.acquireFrom("198.51.100.1", "plain", "127.0.0.1:22")
	if !first.Admitted {
		t.Fatal("first setup refused")
	}
	held := first.GetDeadline().AsTime().Add(time.Minute)
	_, _, mapped := f.acquireFrom("[::ffff:198.51.100.1]", "mapped", "127.0.0.1:22")
	f.refusedUntil(mapped, held)

	anon := f.openFrom(f.client, pb.SSHBanListener_SSH_BAN_LISTENER_ANONYMOUS, "anonymous", "198.51.100.1")
	if _, err := f.client.RegisterSSHAnonymousRoute(t.Context(), &pb.RegisterSSHAnonymousRouteRequest{Connection: anon, BoxName: "box", Endpoint: "127.0.0.1:2222"}); err != nil {
		t.Fatal(err)
	}
	f.refusedUntil(f.acquire(f.client, anon, f.route(f.client, anon), "127.0.0.1:2222"), held)
}

func TestSourceShareCap(t *testing.T) {
	for _, tc := range []struct {
		budget, risk uint32
		want         int
	}{
		{1, 1, 1},  // one attempt: the share is the whole budget
		{2, 1, 1},  // the default: never the whole budget
		{3, 1, 2},  // floor of two attempts, one left for others
		{4, 1, 2},  //
		{7, 1, 2},  //
		{8, 1, 2},  //
		{12, 1, 3}, // a quarter
		{20, 1, 5}, //
		{20, 2, 4}, // 10 attempts: two, each costing 2
		{6, 3, 3},  // 2 attempts: one, never the whole budget
		{9, 3, 6},  // 3 attempts: two
	} {
		c := &Controller{cfg: Config{Policy: &pb.SSHUpstreamPolicy{FailureBudget: tc.budget, RiskPerAttempt: tc.risk}}}
		if got := c.sourceShareCap(); got != tc.want {
			t.Errorf("budget %d, risk %d: cap = %d, want %d", tc.budget, tc.risk, got, tc.want)
		}
	}
}
