package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// report is `containarium audit trace --json`, decoded into the generated
// types (internal/tracereport's jsonReport).
type report struct {
	Container string
	Session   string
	Total     int
	Events    []entry
	Coverage  coverage
}

type entry struct {
	Event      *pb.TraceEvent
	NoToolCall bool
}

type coverage struct {
	Shown        int      `json:"shown"`
	Incomplete   int      `json:"incomplete"`
	Unattributed int      `json:"unattributed"`
	NoToolCall   int      `json:"no_tool_call"`
	Notes        []string `json:"notes"`
}

type wireReport struct {
	Container  string `json:"container"`
	Session    string `json:"session_id"`
	TotalCount int    `json:"total_count"`
	Events     []struct {
		Event      json.RawMessage `json:"event"`
		NoToolCall bool            `json:"no_tool_call"`
	} `json:"events"`
	Coverage *coverage `json:"coverage"`
}

func parseReport(raw []byte) (*report, error) {
	var w wireReport
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("audit trace --json output: %w", err)
	}
	if w.Coverage == nil {
		return nil, fmt.Errorf("audit trace --json output has no coverage section")
	}
	r := &report{Container: w.Container, Session: w.Session, Total: w.TotalCount, Coverage: *w.Coverage}
	for i, e := range w.Events {
		ev := &pb.TraceEvent{}
		if err := protojson.Unmarshal(e.Event, ev); err != nil {
			return nil, fmt.Errorf("event %d: %w", i, err)
		}
		r.Events = append(r.Events, entry{Event: ev, NoToolCall: e.NoToolCall})
	}
	return r, nil
}

// agentResult is what test/e2e/agenttrace/scriptedagent printed.
type agentResult struct {
	SessionID string   `json:"session_id"`
	Prompts   []string `json:"prompts"`
	ToolCalls []struct {
		ToolUseID string `json:"tool_use_id"`
		PromptID  string `json:"prompt_id"`
		Stdout    string `json:"stdout"`
	} `json:"tool_calls"`
	HookRuns map[string]int    `json:"hook_runs"`
	Outputs  map[string]string `json:"outputs"`
}

// inputs is everything one check run reads.
type inputs struct {
	agent    agentResult
	session  *report // the whole session
	prompt1  *report // the same session, --prompt <first prompt>
	text     string  // the session in the table form
	rawJSON  string  // the session's --json bytes, for the leak checks
	forbid   []string
	nonAgent string // argv[1] prefix of the concurrent non-agent shell's program
}

// result is one named check.
type result struct {
	name string
	err  error
}

const (
	echo     = "/bin/echo"
	toolP1   = "toolu_e2e_p1_secret"
	toolBG   = "toolu_e2e_p1_background"
	toolP2   = "toolu_e2e_p2_tool"
	masked   = "[REDACTED]"
	envPath  = "/usr/bin/env"
	bashName = "Bash"
)

// run returns every check, passed or not, in a fixed order, so the lane can
// count them.
func run(in inputs) []result {
	var out []result
	add := func(name string, err error) { out = append(out, result{name, err}) }
	if len(in.agent.Prompts) != 2 {
		add("the scripted agent ran two prompts", fmt.Errorf("it reports %d prompts", len(in.agent.Prompts)))
		return out
	}
	p1, p2 := in.agent.Prompts[0], in.agent.Prompts[1]
	s := in.session

	add("the scripted agent ran its session through the real hook", checkAgent(in.agent))
	add("the trace is the agent's session on the box", func() error {
		if s.Session != in.agent.SessionID {
			return fmt.Errorf("trace session %q, agent session %q", s.Session, in.agent.SessionID)
		}
		for _, e := range s.Events {
			if e.Event.GetSessionId() != in.agent.SessionID {
				return fmt.Errorf("event %s carries session %q", e.Event.GetEventId(), e.Event.GetSessionId())
			}
		}
		if s.Total != len(s.Events) {
			return fmt.Errorf("read %d of %d events", len(s.Events), s.Total)
		}
		return nil
	}())
	add("events are in time order", func() error {
		for i := 1; i < len(s.Events); i++ {
			if s.Events[i].Event.GetOccurredAt().AsTime().Before(s.Events[i-1].Event.GetOccurredAt().AsTime()) {
				return fmt.Errorf("event %d is older than event %d", i, i-1)
			}
		}
		return nil
	}())
	add("both prompts are recorded by the hook, direct, box-reported", func() error {
		for _, p := range []string{p1, p2} {
			ev, err := one(s, "prompt "+p, func(e *pb.TraceEvent) bool {
				return e.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT && e.GetPromptId() == p
			})
			if err != nil {
				return err
			}
			if err := hookRow(ev); err != nil {
				return fmt.Errorf("prompt %s: %w", p, err)
			}
		}
		return nil
	}())
	add("each Bash tool call is recorded under its prompt, direct, box-reported", func() error {
		for _, c := range []struct{ id, prompt string }{{toolP1, p1}, {toolBG, p1}, {toolP2, p2}} {
			ev, err := one(s, "tool call "+c.id, func(e *pb.TraceEvent) bool {
				return e.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL && e.GetToolUseId() == c.id
			})
			if err != nil {
				return err
			}
			if ev.GetToolName() != bashName || ev.GetPromptId() != c.prompt {
				return fmt.Errorf("tool call %s: tool %q prompt %q, want Bash under %s", c.id, ev.GetToolName(), ev.GetPromptId(), c.prompt)
			}
			if err := hookRow(ev); err != nil {
				return fmt.Errorf("tool call %s: %w", c.id, err)
			}
		}
		return nil
	}())
	add("the kernel saw the agent's programs start (PROCESS_EXEC from eBPF)", func() error {
		n := 0
		for _, e := range s.Events {
			ev := e.Event
			if ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC {
				continue
			}
			if ev.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF {
				return fmt.Errorf("exec event %s has source %s", ev.GetEventId(), ev.GetSource())
			}
			n++
		}
		if n == 0 {
			return fmt.Errorf("no PROCESS_EXEC events in the trace")
		}
		return nil
	}())
	add("no kernel event is DIRECT", func() error {
		for _, e := range s.Events {
			ev := e.Event
			if ev.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK && ev.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT {
				return fmt.Errorf("event %s (%s, %v) is DIRECT", ev.GetEventId(), ev.GetSource(), ev.GetArgv())
			}
		}
		return nil
	}())
	add("prompt 1's Bash program is tied to prompt 1 by process lineage", agentExec(s, "e2e-p1-tool", p1, false))
	add("prompt 2's Bash program is tied to prompt 2 by process lineage", agentExec(s, "e2e-p2-tool", p2, false))
	add("a program the client started with no tool call is flagged no-tool-call", agentExec(s, "e2e-client-own", p2, true))
	add("a background process that outlived prompt 1 stays with prompt 1", func() error {
		if err := agentExec(s, "e2e-bg-late", p1, false); err != nil {
			return err
		}
		late, _ := one(s, "e2e-bg-late", isEcho("e2e-bg-late"))
		prompt2, err := one(s, "prompt "+p2, func(e *pb.TraceEvent) bool {
			return e.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT && e.GetPromptId() == p2
		})
		if err != nil {
			return err
		}
		if !late.GetOccurredAt().AsTime().After(prompt2.GetOccurredAt().AsTime()) {
			return fmt.Errorf("e2e-bg-late started at %s, not after prompt 2 at %s: the check proves nothing",
				late.GetOccurredAt().AsTime().Format(time.RFC3339Nano), prompt2.GetOccurredAt().AsTime().Format(time.RFC3339Nano))
		}
		return nil
	}())
	add("a concurrent non-agent shell is shown beside the session, not attributed", func() error {
		n := 0
		for _, e := range s.Events {
			ev := e.Event
			a := ev.GetArgv()
			if ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC || len(a) < 2 || a[0] != echo || !strings.HasPrefix(a[1], in.nonAgent) {
				continue
			}
			n++
			if ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED || ev.GetPromptId() != "" || e.NoToolCall {
				return fmt.Errorf("non-agent exec %v is %s with prompt %q", a, ev.GetAttribution(), ev.GetPromptId())
			}
		}
		if n == 0 {
			return fmt.Errorf("no exec of the non-agent shell (%s %s...) is in the session's trace", echo, in.nonAgent)
		}
		return nil
	}())
	add("the secret in a command is masked in the tool call and in the exec", func() error {
		tc, err := one(s, "tool call "+toolP1, func(e *pb.TraceEvent) bool {
			return e.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL && e.GetToolUseId() == toolP1
		})
		if err != nil {
			return err
		}
		if !strings.Contains(strings.Join(tc.GetArgv(), " "), "API_TOKEN="+masked) {
			return fmt.Errorf("tool call %s argv %q does not show the masked assignment", toolP1, tc.GetArgv())
		}
		env, err := one(s, "the env exec", func(e *pb.TraceEvent) bool {
			a := e.GetArgv()
			return e.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC && len(a) >= 2 && a[0] == envPath
		})
		if err != nil {
			return err
		}
		if env.GetArgv()[1] != "API_TOKEN="+masked {
			return fmt.Errorf("exec %q does not show the masked assignment", env.GetArgv())
		}
		return nil
	}())
	add("no prompt text and no secret anywhere in the output", func() error {
		for _, f := range in.forbid {
			if f == "" {
				continue
			}
			if strings.Contains(in.text, f) || strings.Contains(in.rawJSON, f) {
				return fmt.Errorf("%q is in the audit trace output", f)
			}
		}
		return nil
	}())
	add("the coverage section is printed and reports the gaps", func() error {
		if !strings.Contains(in.text, "\nCoverage:\n") {
			return fmt.Errorf("the table form has no Coverage section")
		}
		// "trace: " opens the coverage the daemon computed (#4385); a daemon
		// that sends none prints a note instead.
		if !strings.Contains(in.text, "\n  trace: ") {
			return fmt.Errorf("the Coverage section does not show the daemon's coverage")
		}
		for _, want := range []string{"#4378", "unattributed", "no-tool-call", "box_reported"} {
			if !strings.Contains(in.text, want) {
				return fmt.Errorf("the Coverage section does not mention %q", want)
			}
		}
		if s.Coverage.Unattributed == 0 || s.Coverage.NoToolCall == 0 || len(s.Coverage.Notes) == 0 {
			return fmt.Errorf("coverage counts unattributed=%d no_tool_call=%d notes=%d", s.Coverage.Unattributed, s.Coverage.NoToolCall, len(s.Coverage.Notes))
		}
		return nil
	}())
	// Every hook in the run fired and wrote its row (#4385): matching the
	// kernel's hook starts to their rows, through the box's pid namespace, and
	// PostToolUse rows to PreToolUse rows, must report no gap here.
	add("no hook is reported as not having fired", func() error {
		for _, reason := range []string{"hook_no_row", "pre_tool_use_missed"} {
			if strings.Contains(in.text, reason) {
				return fmt.Errorf("the Coverage section reports a %s gap in a run where every hook fired", reason)
			}
		}
		return nil
	}())
	add("--prompt shows only that prompt's events, the late background process included", func() error {
		r := in.prompt1
		if len(r.Events) == 0 {
			return fmt.Errorf("--prompt %s returned no events", p1)
		}
		for _, e := range r.Events {
			if e.Event.GetPromptId() != p1 {
				return fmt.Errorf("--prompt %s returned an event of prompt %q", p1, e.Event.GetPromptId())
			}
		}
		for _, m := range []string{"e2e-p1-tool", "e2e-bg-late"} {
			if _, err := one(r, m, isEcho(m)); err != nil {
				return fmt.Errorf("--prompt %s: %w", p1, err)
			}
		}
		return nil
	}())
	return out
}

func checkAgent(a agentResult) error {
	var got []string
	for _, c := range a.ToolCalls {
		got = append(got, c.ToolUseID+"="+c.Stdout)
	}
	want := []string{toolP1 + "=e2e-p1-tool", toolBG + "=", toolP2 + "=e2e-p2-tool"}
	if !slices.Equal(got, want) {
		return fmt.Errorf("tool calls %q, want %q", got, want)
	}
	if a.Outputs["client-own"] != "e2e-client-own" || a.Outputs["bg-late"] != "e2e-bg-late" {
		return fmt.Errorf("outputs %v", a.Outputs)
	}
	for _, ev := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolBatch"} {
		if a.HookRuns[ev] == 0 {
			return fmt.Errorf("the hook never ran for %s", ev)
		}
	}
	return nil
}

// hookRow checks what every row from the hook must say.
func hookRow(ev *pb.TraceEvent) error {
	if ev.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK ||
		ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT ||
		ev.GetIdentitySource() != pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED {
		return fmt.Errorf("source %s attribution %s identity %s, want HOOK/DIRECT/BOX_REPORTED", ev.GetSource(), ev.GetAttribution(), ev.GetIdentitySource())
	}
	return nil
}

func isEcho(arg string) func(*pb.TraceEvent) bool {
	return func(e *pb.TraceEvent) bool {
		a := e.GetArgv()
		return e.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC && len(a) == 2 && a[0] == echo && a[1] == arg
	}
}

// agentExec checks the one exec of `/bin/echo <arg>`: process lineage, the
// prompt, box-reported, complete, and the no-tool-call flag as wanted.
func agentExec(r *report, arg, prompt string, noToolCall bool) error {
	var found *entry
	for i := range r.Events {
		if isEcho(arg)(r.Events[i].Event) {
			if found != nil {
				return fmt.Errorf("%s %s started more than once in the trace", echo, arg)
			}
			found = &r.Events[i]
		}
	}
	if found == nil {
		return fmt.Errorf("no exec of %s %s in the trace", echo, arg)
	}
	ev := found.Event
	switch {
	case ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE:
		return fmt.Errorf("%s: attribution %s, want PROCESS_LINEAGE", arg, ev.GetAttribution())
	case ev.GetPromptId() != prompt:
		return fmt.Errorf("%s: prompt %q, want %q", arg, ev.GetPromptId(), prompt)
	case ev.GetIdentitySource() != pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED:
		return fmt.Errorf("%s: identity %s, want BOX_REPORTED", arg, ev.GetIdentitySource())
	case ev.GetIncomplete():
		return fmt.Errorf("%s: marked incomplete", arg)
	case found.NoToolCall != noToolCall:
		return fmt.Errorf("%s: no-tool-call %v, want %v", arg, found.NoToolCall, noToolCall)
	}
	return nil
}

// one returns the single event that matches.
func one(r *report, what string, match func(*pb.TraceEvent) bool) (*pb.TraceEvent, error) {
	var found *pb.TraceEvent
	for _, e := range r.Events {
		if match(e.Event) {
			if found != nil {
				return nil, fmt.Errorf("%s is in the trace more than once", what)
			}
			found = e.Event
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%s is not in the trace", what)
	}
	return found, nil
}
