package runhook

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3902 through the pre hook: which refusals end the run and which continue it.

func readInput(tool string, in map[string]string) string {
	b, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": tool, "tool_use_id": "toolu_1", "tool_input": in,
	})
	return string(b)
}

func runPreInput(t *testing.T, cfg Config, input string, send func(*pb.AgentCommandEvent) error) preResult {
	t.Helper()
	var rec recorder
	var out strings.Builder
	s := rec.send
	if send != nil {
		s = func(e *pb.AgentCommandEvent) error { rec.events = append(rec.events, e); return send(e) }
	}
	if err := RunPre(cfg, strings.NewReader(input), &out, s); err != nil {
		t.Fatal(err)
	}
	o := decodeOutput(t, out.String())
	r := preResult{ended: o.Continue != nil && !*o.Continue, events: rec.events}
	if o.HookSpecificOutput != nil {
		r.denied = o.HookSpecificOutput.PermissionDecision == "deny"
		r.hint = o.HookSpecificOutput.PermissionDecisionReason
	}
	return r
}

func guardedCfg(a pb.AgentUnlistedAction) Config {
	c := guardCfg()
	c.LevelAllowed = append(c.LevelAllowed, "Read", "Grep", "Glob")
	c.UnlistedAction = a
	return c
}

// The run-ending guards end the run under EVERY action; the redirect guard and a deny entry end it under END_RUN
// and only refuse the one call under REFUSE_CONTINUE.
func TestRunPre_GuardsAndDenyEntriesEndOrContinueByAction(t *testing.T) {
	type tc struct {
		name, cmd string
		deny      []string
		class     pb.AgentCommandClass
		guard     pb.AgentCommandGuard
		endsUnder map[pb.AgentUnlistedAction]bool
	}
	always := map[pb.AgentUnlistedAction]bool{actUnset: true, actEndRun: true, actContinue: true}
	onlyWhenEnding := map[pb.AgentUnlistedAction]bool{actUnset: true, actEndRun: true, actContinue: false}
	for _, c := range []tc{
		{"privilege change", "sudo ls", nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED, gPrivilege, always},
		{"setuid chmod", "chmod 4755 f", nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED, gPrivilege, always},
		{"credential path", "cat ~/.ssh/id_rsa", nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED, gCredential, always},
		{"redirect outside the work directory", "echo x > /etc/motd", nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED, gRedirect, onlyWhenEnding},
		{"deny entry", "python3 x", []string{"python3"}, pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED, gNone, onlyWhenEnding},
	} {
		for act, ends := range c.endsUnder {
			cfg := guardedCfg(act)
			cfg.Deny = c.deny
			r := runPre(t, cfg, c.cmd, nil)
			if r.ended != ends || !r.denied {
				t.Errorf("%s under %v: ended=%v denied=%v, want ended=%v", c.name, act, r.ended, r.denied, ends)
			}
			if len(r.events) != 1 || r.events[0].GetClass() != c.class || r.events[0].GetGuard() != c.guard {
				t.Errorf("%s under %v: events = %v, want one event of class %v guard %v", c.name, act, r.events, c.class, c.guard)
				continue
			}
			wantKind, wantReason := evBlocked, pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_GUARD
			if c.class == pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED {
				wantReason = pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_ORG_DENY
			}
			if !ends {
				wantKind, wantReason = evContinued, pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNSPECIFIED
			}
			if r.events[0].GetKind() != wantKind || r.events[0].GetCloseReason() != wantReason {
				t.Errorf("%s under %v: kind %v reason %v, want %v and %v", c.name, act, r.events[0].GetKind(), r.events[0].GetCloseReason(), wantKind, wantReason)
			}
		}
	}
}

func TestRunPre_ContinuedGuardAndDenyHintsAreFixedTextWithNoArgument(t *testing.T) {
	cfg := guardedCfg(actContinue)
	cfg.Deny = []string{"python3"}
	for _, cmd := range []string{"python3 hunter2-secret", "echo hunter2-secret > /etc/hunter2-secret"} {
		r := runPre(t, cfg, cmd, nil)
		if r.ended || !r.denied {
			t.Fatalf("%q: ended=%v denied=%v", cmd, r.ended, r.denied)
		}
		if r.hint != orgDeniedContinueHint && r.hint != redirectContinueHint {
			t.Errorf("%q: hint %q is not one of the fixed texts", cmd, r.hint)
		}
		if strings.Contains(r.hint, "hunter2") || strings.Contains(r.hint, "/etc") {
			t.Errorf("%q: hint %q carries an argument", cmd, r.hint)
		}
	}
	// The run-ending ones say so with the engine's stop, not a hint to carry on.
	if r := runPre(t, cfg, "sudo hunter2-secret", nil); !r.ended || strings.Contains(r.hint, "hunter2") {
		t.Errorf("privilege guard: ended=%v hint=%q", r.ended, r.hint)
	}
}

// Past the cap, or with no audit, a refusal that would have continued ends the run as before.
func TestRunPre_ContinuedGuardPastTheCapOrWithoutAuditEndsTheRun(t *testing.T) {
	cfg := guardedCfg(actContinue)
	r := runPre(t, cfg, "echo x > /etc/motd", func(e *pb.AgentCommandEvent) error {
		if e.GetKind() == evContinued {
			return errCapReached
		}
		return nil
	})
	if !r.ended || len(r.events) != 2 || r.events[0].GetKind() != evContinued || r.events[1].GetKind() != evBlocked ||
		r.events[1].GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED || r.events[1].GetGuard() != gRedirect {
		t.Errorf("cap reached: ended=%v events=%v", r.ended, r.events)
	}
	down := &recorder{err: os.ErrClosed}
	var out strings.Builder
	if err := RunPre(cfg, strings.NewReader(preInput("echo x > /etc/motd")), &out, down.send); err != nil {
		t.Fatal(err)
	}
	if o := decodeOutput(t, out.String()); o.Continue == nil || *o.Continue {
		t.Errorf("audit unavailable: the run must end, got %s", out.String())
	}
}

// The credential guard also holds for the read-only engine tools, which are otherwise observed and never refused.
func TestRunPre_CredentialPathReadByAFileToolEndsTheRun(t *testing.T) {
	for _, act := range []pb.AgentUnlistedAction{actUnset, actEndRun, actContinue} {
		cfg := guardedCfg(act)
		for name, in := range map[string]string{
			"Read":     readInput("Read", map[string]string{"file_path": "/home/ctn-run/.ssh/id_rsa"}),
			"Read rel": readInput("Read", map[string]string{"file_path": "../../.netrc"}),
			"Grep":     readInput("Grep", map[string]string{"pattern": "BEGIN", "path": "/home/ctn-run/.aws"}),
			"Glob":     readInput("Glob", map[string]string{"pattern": "/home/ctn-run/.ssh/*"}),
		} {
			r := runPreInput(t, cfg, in, nil)
			if !r.ended || !r.denied || len(r.events) != 1 || r.events[0].GetKind() != evBlocked ||
				r.events[0].GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED || r.events[0].GetGuard() != gCredential ||
				r.events[0].GetTool() == pb.AgentToolKind_AGENT_TOOL_KIND_UNSPECIFIED {
				t.Errorf("%s under %v: ended=%v events=%v", name, act, r.ended, r.events)
			}
		}
	}
}

// A read that is not of a credential location is exactly as before: observed, recorded, never refused.
func TestRunPre_OrdinaryFileToolReadsAreStillOnlyObserved(t *testing.T) {
	cfg := guardedCfg(actContinue)
	for _, in := range []string{
		readInput("Read", map[string]string{"file_path": "/home/ctn-run/work/repo-run-1/main.go"}),
		readInput("Grep", map[string]string{"pattern": "TODO", "path": "/home/ctn-run/work/repo-run-1"}),
		readInput("Glob", map[string]string{"pattern": "**/*.go"}),
	} {
		r := runPreInput(t, cfg, in, nil)
		if r.ended || r.denied || len(r.events) != 1 || r.events[0].GetKind() != pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_START {
			t.Errorf("%s: ended=%v denied=%v events=%v, want one observed START", in, r.ended, r.denied, r.events)
		}
	}
}

// If the audit cannot record the refusal of a guarded read, the read is refused all the same.
func TestRunPre_GuardedReadIsRefusedEvenWhenTheAuditIsDown(t *testing.T) {
	cfg := guardedCfg(actUnset)
	down := &recorder{err: os.ErrClosed}
	var out strings.Builder
	in := readInput("Read", map[string]string{"file_path": "/home/ctn-run/.ssh/id_rsa"})
	if err := RunPre(cfg, strings.NewReader(in), &out, down.send); err != nil {
		t.Fatal(err)
	}
	if o := decodeOutput(t, out.String()); o.Continue == nil || *o.Continue {
		t.Errorf("the run must end: %s", out.String())
	}
}

func TestConfig_GuardFieldsRoundTripThroughJSON(t *testing.T) {
	in := Config{RunName: "r1", Deny: []string{"python3", "pip install *"}, Home: "/home/ctn-run", Workdir: "/home/ctn-run/work/x",
		ToolAccess: pb.BoxToolAccess_BOX_TOOL_ACCESS_FULL_SUDO}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Deny) != 2 || out.Home != in.Home || out.Workdir != in.Workdir || out.ToolAccess != in.ToolAccess {
		t.Errorf("round trip lost the fields: %s -> %+v", b, out)
	}
	var old Config
	if err := json.Unmarshal([]byte(`{"run_name":"r1"}`), &old); err != nil {
		t.Fatal(err)
	}
	if len(old.Deny) != 0 || old.Home != "" || old.Workdir != "" || old.ToolAccess != pb.BoxToolAccess_BOX_TOOL_ACCESS_UNSPECIFIED {
		t.Errorf("an older configuration must read as no deny entries and unset paths: %+v", old)
	}
}
