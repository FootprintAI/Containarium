package audit

import (
	"context"
	"strings"
	"testing"
	"time"
)

// #3772: a chain that is already behind the anchor when the daemon starts is
// reported once, at startup, with the way out, instead of after the first tick
// (15 minutes later by default) and then once per tick.
func TestAnchorManager_DetectsAResetChainAtStartup(t *testing.T) {
	logs := captureLog(t)
	ctx := context.Background()
	sink := tempSink(t)
	if err := sink.PublishRoot(ctx, 1036, "hash-at-1036"); err != nil {
		t.Fatal(err)
	}
	store := &fakeChainStore{maxID: 106, hashes: map[int64]string{106: "root-106"}}
	var changes []AnchorState
	m := NewAnchorManager(store, sink, AnchorOptions{OnStateChange: func(st AnchorState) { changes = append(changes, st) }})

	m.checkAtStartup(ctx)

	st := m.State()
	if !st.Refused || st.Checkpoint != 106 || st.LastAnchored != 1036 {
		t.Fatalf("state = %+v, want refused at 106 behind 1036", st)
	}
	if st.Refusals != 0 {
		t.Errorf("Refusals = %d; a startup detection is not a refused publish", st.Refusals)
	}
	if len(changes) != 1 || !changes[0].Refused {
		t.Fatalf("state changes = %+v, want exactly one, to refused", changes)
	}
	out := logs.String()
	for _, want := range []string{"at startup", "checkpoint 106", "last checkpoint 1036", "audit anchor new-epoch", "OPERATOR-SECURITY-RUNBOOK.md"} {
		if !strings.Contains(out, want) {
			t.Errorf("startup message lacks %q:\n%s", want, out)
		}
	}

	// The ticks that follow must not say it again.
	for range 3 {
		m.tick(ctx)
	}
	if n := strings.Count(logs.String(), "DEGRADED"); n != 1 {
		t.Errorf("DEGRADED logged %d times across startup and 3 ticks, want once:\n%s", n, logs.String())
	}
	if len(changes) != 1 {
		t.Errorf("state changes = %d after the ticks, want still 1", len(changes))
	}
	if got := m.State().Refusals; got != 3 {
		t.Errorf("Refusals = %d after 3 refused ticks, want 3", got)
	}
}

// A database recreated empty has no rows at all, which is the same reset.
func TestAnchorManager_DetectsAnEmptyChainAtStartup(t *testing.T) {
	captureLog(t)
	ctx := context.Background()
	sink := tempSink(t)
	if err := sink.PublishRoot(ctx, 50, "r50"); err != nil {
		t.Fatal(err)
	}
	m := NewAnchorManager(&fakeChainStore{maxID: 0}, sink, AnchorOptions{})
	m.checkAtStartup(ctx)
	if st := m.State(); !st.Refused || st.Checkpoint != 0 || st.LastAnchored != 50 {
		t.Fatalf("state = %+v, want refused: empty chain behind anchor 50", st)
	}
}

func TestAnchorManager_StartupCheckLeavesAHealthyChainAlone(t *testing.T) {
	cases := []struct {
		name   string
		anchor int64
		maxID  int64
	}{
		{"nothing anchored yet", 0, 10},
		{"chain at the anchor", 50, 50},
		{"chain ahead of the anchor", 50, 80},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			ctx := context.Background()
			sink := tempSink(t)
			if tc.anchor > 0 {
				if err := sink.PublishRoot(ctx, tc.anchor, "r"); err != nil {
					t.Fatal(err)
				}
			}
			var changes int
			m := NewAnchorManager(&fakeChainStore{maxID: tc.maxID}, sink, AnchorOptions{OnStateChange: func(AnchorState) { changes++ }})
			m.checkAtStartup(ctx)
			if st := m.State(); st.Refused || changes != 0 || strings.Contains(logs.String(), "DEGRADED") {
				t.Errorf("state %+v, %d changes, log %q: want nothing reported", st, changes, logs.String())
			}
		})
	}
}

// Start runs the check right away, not after the first interval.
func TestAnchorManager_StartRunsTheStartupCheck(t *testing.T) {
	captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := tempSink(t)
	if err := sink.PublishRoot(ctx, 1036, "r"); err != nil {
		t.Fatal(err)
	}
	m := NewAnchorManager(&fakeChainStore{maxID: 106}, sink, AnchorOptions{Interval: time.Hour})
	m.Start(ctx)
	defer m.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for !m.State().Refused {
		if time.Now().After(deadline) {
			t.Fatal("no refusal reported within 2s of Start with an hour-long interval")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
