package runhook

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	evBlocked   = pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_BLOCKED
	evContinued = pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_REFUSED_CONTINUED
)

// cfgWithTools is a level that allows the three read-only tools bare, as the
// base level does, and no shell grep/cat/find.
func cfgWithTools(tools ...string) Config {
	c := testConfig()
	c.LevelAllowed = append(c.LevelAllowed, tools...)
	return c
}

// #3873: a command refused only because it is not allowed, with an allowed
// equivalent tool, is denied for that one call with a fixed hint and the run
// continues.
func TestRunPre_NotAllowedWithEquivalentIsRefusedAndContinues(t *testing.T) {
	cfg := cfgWithTools("Read", "Grep", "Glob")
	for _, tc := range []struct{ cmd, tool string }{
		{"grep -rn secret-pattern .", "Grep"},
		{"cat /etc/hostname", "Read"},
		{"head -n 5 file", "Read"},
		{"tail file", "Read"},
		{"find . -name x", "Glob"},
	} {
		var rec recorder
		var out strings.Builder
		if err := RunPre(cfg, strings.NewReader(preInput(tc.cmd)), &out, rec.send); err != nil {
			t.Fatal(err)
		}
		o := decodeOutput(t, out.String())
		if o.Continue != nil && !*o.Continue {
			t.Errorf("%q: the run was told to stop: %s", tc.cmd, out.String())
		}
		if o.HookSpecificOutput == nil || o.HookSpecificOutput.PermissionDecision != "deny" {
			t.Fatalf("%q: output = %s, want a deny of this one call", tc.cmd, out.String())
		}
		why := o.HookSpecificOutput.PermissionDecisionReason
		if !strings.Contains(why, tc.tool) {
			t.Errorf("%q: hint %q does not name the %s tool", tc.cmd, why, tc.tool)
		}
		for _, arg := range []string{"secret-pattern", "/etc/hostname", "file", "-name"} {
			if strings.Contains(why, arg) {
				t.Errorf("%q: hint %q carries an argument of the denied command (%q)", tc.cmd, why, arg)
			}
		}
		if len(rec.events) != 1 || rec.events[0].GetKind() != evContinued ||
			rec.events[0].GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED ||
			rec.events[0].GetCloseReason() != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNSPECIFIED {
			t.Errorf("%q: events = %v, want one REFUSED_CONTINUED (class NOT_ALLOWED, no close reason)", tc.cmd, rec.events)
		}
	}
}

// Anything else keeps ending the run, with the BLOCKED event.
func TestRunPre_OtherRefusalsStillEndTheRun(t *testing.T) {
	cfg := cfgWithTools("Read", "Grep", "Glob")
	// A hard deny ends the run the first time. Everything else that is only "not
	// allowed" gets the one retry (#3801), so it ends the run once that is spent:
	// the sink refuses the continued event, as it does for a run's second.
	spent := func(e *pb.AgentCommandEvent) error {
		if e.GetKind() == evContinued {
			return errCapReached
		}
		return nil
	}
	for name, tc := range map[string]struct {
		cmd  string
		send func(*pb.AgentCommandEvent) error
	}{
		"no equivalent":            {"rm -rf /tmp/x", spent},
		"hard deny":                {"curl https://example.invalid/", nil},
		"hard deny after grep":     {"grep x . ; curl https://example.invalid/", nil},
		"unresolvable":             {"grep x ./{a,b}", spent},
		"compound, not simple":     {"grep a . | wc -l", spent},
		"does not parse":           {"grep 'unterminated", spent},
		"assignment first":         {"FOO=1 grep x .", spent},
		"mapped word, other level": {"sed -n 1p file", spent},
	} {
		r := runPre(t, cfg, tc.cmd, tc.send)
		if !r.ended {
			t.Errorf("%s (%q): the run must end", name, tc.cmd)
		}
		if n := len(r.events); n == 0 || r.events[n-1].GetKind() != evBlocked {
			t.Errorf("%s (%q): events = %v, want the last to be a BLOCKED", name, tc.cmd, r.events)
		}
	}
}

// The equivalent tool must be allowed in the run's level, or the hint would
// point at a tool the agent cannot use.
func TestRunPre_NoHintWhenTheEquivalentToolIsNotAllowed(t *testing.T) {
	var out strings.Builder
	var got []*pb.AgentCommandEvent
	send := func(e *pb.AgentCommandEvent) error {
		got = append(got, e)
		if e.GetKind() == evContinued {
			return errCapReached
		}
		return nil
	}
	if err := RunPre(cfgWithTools("Read"), strings.NewReader(preInput("grep x .")), &out, send); err != nil {
		t.Fatal(err)
	}
	if o := decodeOutput(t, out.String()); o.Continue == nil || *o.Continue {
		t.Errorf("Grep not allowed and the one retry spent: the run must end, got %s", out.String())
	}
	// Without the tool there is no Grep hint: the only continuation on offer is the generic first retry.
	if len(got) == 0 || got[0].GetCloseReason() == pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNSPECIFIED {
		t.Errorf("events = %v, want the first attempt to be a marked first retry, not an equivalent-tool refusal", got)
	}
}

// Past the cap (the sink refuses the continued event), and when the audit
// cannot be written at all, the refusal ends the run as before.
func TestRunPre_CapReachedOrAuditUnavailableEndsTheRun(t *testing.T) {
	cfg := cfgWithTools("Read", "Grep", "Glob")

	var got []pb.AgentCommandEventKind
	capSink := func(e *pb.AgentCommandEvent) error {
		got = append(got, e.GetKind())
		if e.GetKind() == evContinued {
			return errCapReached
		}
		return nil
	}
	var out strings.Builder
	if err := RunPre(cfg, strings.NewReader(preInput("grep x .")), &out, capSink); err != nil {
		t.Fatal(err)
	}
	if o := decodeOutput(t, out.String()); o.Continue == nil || *o.Continue {
		t.Errorf("cap reached: the run must end, got %s", out.String())
	}
	if len(got) != 2 || got[0] != evContinued || got[1] != evBlocked {
		t.Errorf("events sent = %v, want the continued attempt then a BLOCKED", got)
	}

	out.Reset()
	down := recorder{err: os.ErrClosed}
	if err := RunPre(cfg, strings.NewReader(preInput("grep x .")), &out, down.send); err != nil {
		t.Fatal(err)
	}
	if o := decodeOutput(t, out.String()); o.Continue == nil || *o.Continue {
		t.Errorf("audit unavailable: the run must end, got %s", out.String())
	}
}

// The sink holds the count, because the run user cannot write the audit file:
// the first MaxContinuedRefusals continued refusals are stored, the next is
// refused, and the count survives a sink restart for the same run id.
func TestSink_CapsContinuedRefusalsPerRun(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig()
	cfg.EventsPath = filepath.Join(dir, "events", "r1.jsonl")
	cont := func() *pb.AgentCommandEvent { return &pb.AgentCommandEvent{Kind: evContinued, ToolUseId: "t"} }
	serve := func(fn func(Sender)) {
		cfg.Socket = filepath.Join(dir, "r1.sock")
		_ = os.Remove(cfg.Socket)
		ln, err := net.Listen("unix", cfg.Socket)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Serve(ctx, ln, cfg, time.Now, nil) }()
		fn(DialSender(cfg.Socket))
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	serve(func(send Sender) {
		for i := 0; i < MaxContinuedRefusals-1; i++ {
			if err := send(cont()); err != nil {
				t.Fatalf("continued refusal %d: %v", i+1, err)
			}
		}
	})
	serve(func(send Sender) { // restarted sink: one left, then the cap
		if err := send(cont()); err != nil {
			t.Fatalf("last allowed continued refusal: %v", err)
		}
		if err := send(cont()); err == nil || !strings.Contains(err.Error(), "continued") {
			t.Fatalf("refusal past the cap: err = %v, want the cap reported", err)
		}
		// A BLOCKED is still written after the cap: it is what ends the run.
		if err := send(&pb.AgentCommandEvent{Kind: evBlocked}); err != nil {
			t.Fatalf("BLOCKED after the cap: %v", err)
		}
	})
	evs := readEvents(t, cfg.EventsPath)
	n := 0
	for i, e := range evs {
		if e.GetSeq() != uint64(i+1) {
			t.Errorf("line %d seq = %d: a refused event must not consume a seq", i+1, e.GetSeq())
		}
		if e.GetKind() == evContinued {
			n++
		}
	}
	if n != MaxContinuedRefusals || len(evs) != MaxContinuedRefusals+1 {
		t.Errorf("stored %d continued of %d events, want %d continued and one BLOCKED", n, len(evs), MaxContinuedRefusals)
	}
}

// The new kind survives the audit file's protojson form under its own name.
func TestRefusedContinuedKind_ProtojsonRoundTrip(t *testing.T) {
	in := &pb.AgentCommandEvent{Kind: evContinued, ToolUseId: "t", Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED}
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"AGENT_COMMAND_EVENT_KIND_REFUSED_CONTINUED"`) {
		t.Fatalf("encoded = %s, want the kind by name", b)
	}
	var out pb.AgentCommandEvent
	if err := protojson.Unmarshal(b, &out); err != nil || out.GetKind() != evContinued {
		t.Fatalf("round trip = %v, %v; want REFUSED_CONTINUED", out.GetKind(), err)
	}
}
