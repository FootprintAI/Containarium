package runhook

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3903: ALLOW_RECORDED. A command nothing else decides is allowed, with its
// START recorded before it runs. Everything that refuses a command before the
// "nothing else decides" point still refuses it.

const actAllow = pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED

func allowRecordedCfg() Config {
	c := guardCfg() // a home and workdir for the guards
	c.LevelAllowed = append(c.LevelAllowed, "Read", "Grep", "Glob")
	c.UnlistedAction = actAllow
	return c
}

func TestDecide_AllowRecordedRunsUnlisted(t *testing.T) {
	cfg := allowRecordedCfg()
	for _, cmd := range []string{
		"python3 script.py", "pg_isready -h db", "make build", "sed -n 1p file",
		"python3 -c 'print(1)' | head", "go test ./...",
	} {
		d := Decide(cfg, cmd)
		if d.Verdict != VerdictAllow || d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_UNLISTED_ALLOWED {
			t.Errorf("%q: decision = %+v, want an allow of class UNLISTED_ALLOWED", cmd, d)
		}
	}
	// Without the action the same commands are refused: the action is what changes it.
	for _, a := range []pb.AgentUnlistedAction{actUnset, actEndRun, actContinue} {
		cfg.UnlistedAction = a
		if d := Decide(cfg, "python3 script.py"); d.Verdict != VerdictDeny {
			t.Errorf("action %v: python3 is %+v, want a deny", a, d)
		}
	}
	// A command the list or the level already decides keeps its own class.
	cfg.UnlistedAction = actAllow
	if d := Decide(cfg, "git status"); d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_LEVEL {
		t.Errorf("a level command: class = %v, want LEVEL", d.Class)
	}
	cfg.Allow = []string{"make *"}
	if d := Decide(cfg, "make build"); d.Class != pb.AgentCommandClass_AGENT_COMMAND_CLASS_ALLOWLISTED {
		t.Errorf("an allowlisted command: class = %v, want ALLOWLISTED", d.Class)
	}
}

func TestRunPre_AllowRecordedWritesStartBeforeAllow(t *testing.T) {
	cfg := allowRecordedCfg()
	r := runPre(t, cfg, "python3 script.py", nil)
	if r.ended || r.denied {
		t.Fatalf("ended=%v denied=%v, want the command allowed", r.ended, r.denied)
	}
	if len(r.events) != 1 || r.events[0].GetKind() != pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_START ||
		r.events[0].GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_UNLISTED_ALLOWED {
		t.Fatalf("events = %v, want one START of class UNLISTED_ALLOWED", r.events)
	}
	// The engine's own rules do not cover python3, so the hook must say allow itself.
	var out strings.Builder
	var rec recorder
	if err := RunPre(cfg, strings.NewReader(preInput("python3 script.py")), &out, rec.send); err != nil {
		t.Fatal(err)
	}
	o := decodeOutput(t, out.String())
	if o.HookSpecificOutput == nil || o.HookSpecificOutput.PermissionDecision != "allow" {
		t.Fatalf("output %q, want an explicit allow", out.String())
	}
	if strings.Contains(o.HookSpecificOutput.PermissionDecisionReason, "allowlist") {
		t.Errorf("reason %q claims an allowlist match", o.HookSpecificOutput.PermissionDecisionReason)
	}

	// The START is stored before the verdict: a sender that fails means no allow, and the run ends.
	failed := runPre(t, cfg, "python3 script.py", func(*pb.AgentCommandEvent) error { return errors.New("sink down") })
	if !failed.ended || !failed.denied {
		t.Fatalf("a START that could not be stored: ended=%v denied=%v, want the command refused and the run ended", failed.ended, failed.denied)
	}
	if strings.Contains(failed.hint, "sink down") == false && !strings.Contains(failed.hint, "could not be recorded") {
		t.Errorf("hint %q does not say the start could not be recorded", failed.hint)
	}
}

func TestRunPre_AllowRecordedStillGuarded(t *testing.T) {
	cfg := allowRecordedCfg()
	cfg.Deny = []string{"pg_dump"}
	cfg.LevelDenied = append(cfg.LevelDenied, "Bash(rm -rf *)")
	for _, tc := range []struct {
		name, cmd string
		class     pb.AgentCommandClass
	}{
		{"a hard deny", "curl http://example.com", pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED},
		{"git push", "git push origin main", pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED},
		{"a deny entry", "pg_dump mydb", pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED},
		{"a privilege guard", "sudo make install", pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED},
		{"a redirect outside the workdir", "echo x > /etc/hosts", pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED},
		{"a credential path", "cat ~/.ssh/id_rsa", pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED},
		{"a level deny rule", "rm -rf build", pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED},
		{"a level deny rule in one segment", "make build && rm -rf build", pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED},
		{"a line that does not parse", "echo 'unterminated", pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED},
		{"an unresolvable word", "{python3,-c,1}", pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED},
	} {
		d := Decide(cfg, tc.cmd)
		if d.Verdict != VerdictDeny || d.Class != tc.class {
			t.Errorf("%s (%q): decision = %+v, want a deny of class %v", tc.name, tc.cmd, d, tc.class)
		}
		// And it ends the run (as under END_RUN): nothing is continued, no START is written.
		r := runPre(t, cfg, tc.cmd, nil)
		if !r.ended || len(r.events) != 1 || r.events[0].GetKind() != evBlocked {
			t.Errorf("%s (%q): ended=%v events=%v, want the run ended with one BLOCKED", tc.name, tc.cmd, r.ended, r.events)
		}
	}
}

// ALLOW_RECORDED is meaningful in command mode too: the one command is decided by the hook.
func TestRunPre_AllowRecordedAppliesInCommandMode(t *testing.T) {
	cfg := allowRecordedCfg()
	cfg.Command = "python3 script.py"
	if d := Decide(cfg, cfg.Command); d.Verdict != VerdictAllow {
		t.Fatalf("decision = %+v, want an allow", d)
	}
}

func TestConfig_AllowRecordedRoundTripsThroughJSON(t *testing.T) {
	in := allowRecordedCfg()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.UnlistedAction != actAllow {
		t.Errorf("action after a round trip = %v, want ALLOW_RECORDED", out.UnlistedAction)
	}
}

// The sink stores the class as sent, reads it back from the audit file, and an
// END it writes itself for a START that never got one keeps that START's class.
func TestEvent_UnlistedAllowedClass(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "r1.sock")
	out := filepath.Join(dir, "events", "r1.jsonl")
	cfg := testConfig()
	cfg.Socket, cfg.EventsPath = sock, out
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, cfg, time.Now, nil) }()

	start := &pb.AgentCommandEvent{
		Kind: pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_START, ToolUseId: "toolu_1",
		Argv: []string{"python3", "x.py"}, Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_UNLISTED_ALLOWED,
	}
	if err := DialSender(sock)(start); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sink did not stop")
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want a START and the END the sink wrote:\n%s", len(lines), data)
	}
	for i, want := range []pb.AgentCommandEventKind{
		pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_START, pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_END,
	} {
		var e pb.AgentCommandEvent
		if err := protojson.Unmarshal([]byte(lines[i]), &e); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if e.GetKind() != want || e.GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_UNLISTED_ALLOWED {
			t.Errorf("line %d: kind %v class %v, want %v with class UNLISTED_ALLOWED", i, e.GetKind(), e.GetClass(), want)
		}
	}
}
