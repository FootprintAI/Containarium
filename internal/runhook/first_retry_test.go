package runhook

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3801: at an unset action, the first command nothing else decides
// is refused for that one call, with a fixed hint, and the run continues; the
// second ends the run. An explicit END_RUN has no retry: it ends at the first. Equivalent-tool refusals (#3873) and REFUSE_CONTINUE
// (#3897) keep their own rules.

func TestRunPre_FirstUnlistedRefusalContinuesUnderAnUnsetAction(t *testing.T) {
	for _, act := range []pb.AgentUnlistedAction{actUnset} {
		cfg := cfgWithAction(act, "Read", "Grep", "Glob")
		for _, cmd := range []string{"python3 script.py", "which go", "sed -n 1p file", "rm -rf /tmp/x", "grep a . | wc -l"} {
			r := runPre(t, cfg, cmd, nil)
			if r.ended || !r.denied || r.hint != unlistedContinueHint {
				t.Errorf("action %v, %q: ended=%v denied=%v hint=%q, want one refused call with the fixed hint", act, cmd, r.ended, r.denied, r.hint)
			}
			if len(r.events) != 1 || r.events[0].GetKind() != evContinued ||
				r.events[0].GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED ||
				r.events[0].GetCloseReason() != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_NOT_ALLOWED {
				t.Errorf("action %v, %q: events = %v, want one REFUSED_CONTINUED carrying the NOT_ALLOWED close reason (the first-retry marker)", act, cmd, r.events)
			}
			for _, arg := range []string{"script.py", "/tmp/x", "1p"} {
				if strings.Contains(r.hint, arg) {
					t.Errorf("%q: hint %q carries an argument", cmd, r.hint)
				}
			}
		}
	}
}

// A line that does not parse or cannot be resolved is the first refusal too, with the hint that says to write plain commands.
func TestRunPre_FirstUnresolvableRefusalContinues(t *testing.T) {
	for _, cmd := range []string{"echo 'unterminated", "echo ./{a,b}"} {
		r := runPre(t, cfgWithAction(actUnset, "Read"), cmd, nil)
		if r.ended || !r.denied || r.hint != unresolvableContinueHint {
			t.Errorf("%q: ended=%v denied=%v hint=%q, want the unresolvable hint and a continued run", cmd, r.ended, r.denied, r.hint)
		}
	}
}

// What is not merely "not allowed" still ends the run on the first occurrence.
func TestRunPre_FirstRetryNeverCoversHardDenyGuardOrCallerDeny(t *testing.T) {
	cfg := cfgWithAction(actEndRun, "Read", "Grep", "Glob")
	cfg.Deny = []string{"make clean"}
	for _, cmd := range []string{
		"curl https://example.invalid/", "git push origin main", "sudo ls", "cat ~/.ssh/id_rsa", "make clean",
	} {
		r := runPre(t, cfg, cmd, nil)
		if !r.ended || len(r.events) != 1 || r.events[0].GetKind() != evBlocked {
			t.Errorf("%q: ended=%v events=%v, want the run to end with one BLOCKED", cmd, r.ended, r.events)
		}
	}
}

// A command-mode run has no next call, and ALLOW_RECORDED keeps ending the run when a level deny refuses.
func TestRunPre_FirstRetryNotInCommandModeOrAllowRecorded(t *testing.T) {
	cfg := cfgWithAction(actEndRun, "Read")
	cfg.Command = "python3 script.py"
	if r := runPre(t, cfg, cfg.Command, nil); !r.ended {
		t.Errorf("command mode: ended=%v, want the run to end", r.ended)
	}
	rec := cfgWithAction(actAllow, "Read")
	rec.LevelDenied = append(rec.LevelDenied, "Bash(python3 *)")
	if r := runPre(t, rec, "python3 script.py", nil); !r.ended {
		t.Errorf("ALLOW_RECORDED with a level deny: ended=%v, want the run to end", r.ended)
	}
}

// The equivalent-tool hint wins over the generic one, and its event stays unmarked.
func TestRunPre_EquivalentToolHintKeepsItsOwnEvent(t *testing.T) {
	r := runPre(t, cfgWithAction(actEndRun, "Read", "Grep", "Glob"), "grep -rn x .", nil)
	if r.ended || !strings.Contains(r.hint, "Grep") || len(r.events) != 1 ||
		r.events[0].GetCloseReason() != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNSPECIFIED {
		t.Errorf("ended=%v hint=%q events=%v, want the Grep hint on an unmarked event", r.ended, r.hint, r.events)
	}
}

// The sink holds the count: one first-retry event is stored per run, the second
// is refused (so the hook ends the run), the count survives a sink restart, and
// equivalent-tool refusals are not counted against it.
func TestSink_AllowsOneFirstRetryPerRun(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig()
	cfg.EventsPath = filepath.Join(dir, "events", "r1.jsonl")
	retry := func() *pb.AgentCommandEvent {
		return &pb.AgentCommandEvent{Kind: evContinued, ToolUseId: "t",
			CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_NOT_ALLOWED}
	}
	equiv := func() *pb.AgentCommandEvent { return &pb.AgentCommandEvent{Kind: evContinued, ToolUseId: "t"} }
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
		if err := send(equiv()); err != nil {
			t.Fatalf("equivalent-tool refusal: %v", err)
		}
		if err := send(retry()); err != nil {
			t.Fatalf("first retry: %v", err)
		}
	})
	serve(func(send Sender) { // restarted sink
		if err := send(retry()); err == nil {
			t.Fatal("a second retry was stored after a sink restart")
		}
		if err := send(equiv()); err != nil {
			t.Fatalf("equivalent-tool refusal after the retry was spent: %v", err)
		}
		if err := send(&pb.AgentCommandEvent{Kind: evBlocked}); err != nil {
			t.Fatalf("BLOCKED after the retry was spent: %v", err)
		}
	})
}

// Under REFUSE_CONTINUE the retry marker does not apply: the caller's cap does.
func TestSink_RefuseContinueIgnoresTheFirstRetryLimit(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig()
	cfg.UnlistedAction = actContinue
	cfg.EventsPath = filepath.Join(dir, "events", "r1.jsonl")
	cfg.Socket = filepath.Join(dir, "r1.sock")
	ln, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, cfg, time.Now, nil) }()
	send := DialSender(cfg.Socket)
	for i := 0; i < 2; i++ {
		e := &pb.AgentCommandEvent{Kind: evContinued, ToolUseId: "t",
			CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_NOT_ALLOWED}
		if err := send(e); err != nil {
			t.Fatalf("continued refusal %d under REFUSE_CONTINUE: %v", i+1, err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// An explicit END_RUN is the strict form: the first command nothing else decides ends the run, so a caller that
// wants a person to approve it can ask for exactly that. Only an unset action keeps the one retry (#3801).
func TestRunPre_ExplicitEndRunEndsAtTheFirstUnlistedRefusal(t *testing.T) {
	cfg := cfgWithAction(actEndRun, "Read", "Grep", "Glob")
	for _, cmd := range []string{"python3 script.py", "which go", "sed -n 1p file", "rm -rf /tmp/x", "grep a . | wc -l"} {
		r := runPre(t, cfg, cmd, nil)
		if !r.ended || len(r.events) != 1 || r.events[0].GetKind() != evBlocked {
			t.Errorf("%q: ended=%v events=%v, want the run to end with one BLOCKED", cmd, r.ended, r.events)
		}
		if r.hint == unlistedContinueHint || !strings.Contains(r.hint, "The run ends") {
			t.Errorf("%q: hint %q, want the refusal that says the run ends, not the continue hint", cmd, r.hint)
		}
	}
}

// A line that does not parse or cannot be resolved is a refusal like any other: it ends an explicit END_RUN run.
func TestRunPre_ExplicitEndRunEndsAtTheFirstUnresolvableRefusal(t *testing.T) {
	for _, cmd := range []string{"echo 'unterminated", "echo ./{a,b}"} {
		r := runPre(t, cfgWithAction(actEndRun, "Read"), cmd, nil)
		if !r.ended || len(r.events) != 1 || r.events[0].GetKind() != evBlocked {
			t.Errorf("%q: ended=%v events=%v, want the run to end with one BLOCKED", cmd, r.ended, r.events)
		}
	}
}

// What continues under every action still does: a command with an allowed engine-tool equivalent (#3873).
func TestRunPre_ExplicitEndRunStillContinuesAnEquivalentTool(t *testing.T) {
	r := runPre(t, cfgWithAction(actEndRun, "Read", "Grep", "Glob"), "grep -rn x .", nil)
	if r.ended || !strings.Contains(r.hint, "Grep") || len(r.events) != 1 || r.events[0].GetKind() != evContinued {
		t.Errorf("ended=%v hint=%q events=%v, want the Grep hint and a continued run", r.ended, r.hint, r.events)
	}
}

// A value this build does not know reads as an unset action, with its one retry: nothing about it changes.
func TestRunPre_UnknownActionKeepsTheOneRetry(t *testing.T) {
	r := runPre(t, cfgWithAction(pb.AgentUnlistedAction(99), "Read"), "python3 script.py", nil)
	if r.ended || !r.denied || r.hint != unlistedContinueHint {
		t.Errorf("unknown action: ended=%v denied=%v hint=%q, want the first refusal continued", r.ended, r.denied, r.hint)
	}
}
