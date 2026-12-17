package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/tracereport"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	tSession = "sess-e2e"
	tP1      = "prompt-1"
	tP2      = "prompt-2"
	tBox     = "alice-container"
	tSecret  = "e2e-canary-secret-0042"
	tPrompt  = "PROMPT-CANARY-do-not-store"
)

var t0 = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

type traceBuilder struct {
	evs []*pb.TraceEvent
	sec int
}

func (b *traceBuilder) at() *timestamppb.Timestamp {
	b.sec++
	return timestamppb.New(t0.Add(time.Duration(b.sec) * time.Second))
}

func (b *traceBuilder) hook(typ pb.TraceEventType, prompt, tool string, argv ...string) *pb.TraceEvent {
	ev := &pb.TraceEvent{SessionId: tSession, PromptId: prompt, ContainerName: tBox, Type: typ,
		Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK, Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
		IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED, OccurredAt: b.at(), Argv: argv}
	if tool != "" {
		ev.ToolName, ev.ToolUseId = bashName, tool
	}
	b.evs = append(b.evs, ev)
	return ev
}

func (b *traceBuilder) exec(attr pb.TraceAttribution, prompt string, argv ...string) *pb.TraceEvent {
	ev := &pb.TraceEvent{SessionId: tSession, PromptId: prompt, ContainerName: tBox,
		Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
		Attribution: attr, IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
		OccurredAt: b.at(), Argv: argv, Process: &pb.TraceProcess{HostPid: 4242}}
	b.evs = append(b.evs, ev)
	return ev
}

const (
	lineage = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE
	unattr  = pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED
)

// goodSession is what the lane expects from a correct daemon: the same events
// the scripted agent produces, in its order.
func goodSession() *traceBuilder {
	b := &traceBuilder{}
	b.exec(unattr, "", echo, "e2e-non-agent-1")
	b.hook(pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, tP1, "")
	b.hook(pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, tP1, toolP1, "/usr/bin/env API_TOKEN="+tSecret+" /bin/echo e2e-p1-tool")
	b.exec(lineage, tP1, envPath, "API_TOKEN="+tSecret, echo, "e2e-p1-tool")
	b.exec(lineage, tP1, echo, "e2e-p1-tool")
	b.hook(pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, tP1, toolBG, "nohup /bin/sh -c ...")
	b.exec(lineage, tP1, "/bin/sh", "-c", "read go < fifo")
	b.exec(unattr, "", echo, "e2e-non-agent-2")
	b.hook(pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, tP2, "")
	b.exec(lineage, tP2, echo, "e2e-client-own")
	b.exec(lineage, tP1, echo, "e2e-bg-late")
	b.hook(pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, tP2, toolP2, "/bin/echo e2e-p2-tool")
	b.exec(lineage, tP2, echo, "e2e-p2-tool")
	return b
}

func goodAgent() agentResult {
	var a agentResult
	a.SessionID = tSession
	a.Prompts = []string{tP1, tP2}
	for _, c := range []struct{ id, p, out string }{{toolP1, tP1, "e2e-p1-tool"}, {toolBG, tP1, ""}, {toolP2, tP2, "e2e-p2-tool"}} {
		a.ToolCalls = append(a.ToolCalls, struct {
			ToolUseID string `json:"tool_use_id"`
			PromptID  string `json:"prompt_id"`
			Stdout    string `json:"stdout"`
		}{c.id, c.p, c.out})
	}
	a.HookRuns = map[string]int{"SessionStart": 1, "UserPromptSubmit": 2, "PreToolUse": 3, "PostToolUse": 3, "PostToolBatch": 2}
	a.Outputs = map[string]string{"client-own": "e2e-client-own", "bg-late": "e2e-bg-late"}
	return a
}

// inputsFor renders the events through the CLI's own formatter, as the lane
// reads them.
func inputsFor(t *testing.T, b *traceBuilder) inputs {
	t.Helper()
	return inputsWithCoverage(t, b, &pb.TraceCoverage{})
}

func inputsWithCoverage(t *testing.T, b *traceBuilder, cov *pb.TraceCoverage) inputs {
	t.Helper()
	full := &tracereport.Report{Container: tBox, Session: tSession, Events: b.evs, Total: len(b.evs), Coverage: cov}
	var p1Evs []*pb.TraceEvent
	for _, ev := range b.evs {
		if ev.GetPromptId() == tP1 {
			p1Evs = append(p1Evs, ev)
		}
	}
	p1 := &tracereport.Report{Container: tBox, Session: tSession, Prompt: tP1, Events: p1Evs, Total: len(p1Evs)}
	in := inputs{agent: goodAgent(), forbid: []string{tSecret, tPrompt}, nonAgent: "e2e-non-agent"}
	raw, err := tracereport.JSON(full)
	if err != nil {
		t.Fatal(err)
	}
	in.rawJSON = string(raw)
	if in.session, err = parseReport(raw); err != nil {
		t.Fatal(err)
	}
	raw, err = tracereport.JSON(p1)
	if err != nil {
		t.Fatal(err)
	}
	if in.prompt1, err = parseReport(raw); err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	if err := tracereport.Render(&text, full); err != nil {
		t.Fatal(err)
	}
	in.text = text.String()
	return in
}

func failures(rs []result) map[string]string {
	out := map[string]string{}
	for _, r := range rs {
		if r.err != nil {
			out[r.name] = r.err.Error()
		}
	}
	return out
}

func TestRun_CorrectTracePasses(t *testing.T) {
	rs := run(inputsFor(t, goodSession()))
	if f := failures(rs); len(f) != 0 {
		t.Fatalf("a correct trace failed: %v", f)
	}
	if len(rs) != 17 {
		t.Fatalf("%d checks, want 17: the lane's expected count must change with this", len(rs))
	}
}

func find(b *traceBuilder, match func(*pb.TraceEvent) bool) *pb.TraceEvent {
	for _, ev := range b.evs {
		if match(ev) {
			return ev
		}
	}
	panic("fixture has no such event")
}

// Each broken behaviour must fail its own check, so the lane can fail.
func TestRun_BrokenBehaviourFails(t *testing.T) {
	cases := []struct {
		name   string
		check  string
		mutate func(b *traceBuilder, in *inputs)
	}{
		{"background process takes the prompt open at its exec", "a background process that outlived prompt 1 stays with prompt 1",
			func(b *traceBuilder, _ *inputs) { find(b, isEcho("e2e-bg-late")).PromptId = tP2 }},
		{"background process loses its lineage", "a background process that outlived prompt 1 stays with prompt 1",
			func(b *traceBuilder, _ *inputs) {
				ev := find(b, isEcho("e2e-bg-late"))
				ev.Attribution, ev.PromptId = unattr, ""
			}},
		{"non-agent shell attributed to the agent", "a concurrent non-agent shell is shown beside the session, not attributed",
			func(b *traceBuilder, _ *inputs) {
				ev := find(b, isEcho("e2e-non-agent-2"))
				ev.Attribution, ev.PromptId = lineage, tP1
			}},
		{"non-agent shell not in the trace", "a concurrent non-agent shell is shown beside the session, not attributed",
			func(b *traceBuilder, in *inputs) { in.nonAgent = "never-started" }},
		{"kernel event marked DIRECT", "no kernel event is DIRECT",
			func(b *traceBuilder, _ *inputs) {
				find(b, isEcho("e2e-p2-tool")).Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT
			}},
		{"prompt 1 exec under prompt 2", "prompt 1's Bash program is tied to prompt 1 by process lineage",
			func(b *traceBuilder, _ *inputs) { find(b, isEcho("e2e-p1-tool")).PromptId = tP2 }},
		{"client's own program not flagged", "a program the client started with no tool call is flagged no-tool-call",
			func(b *traceBuilder, _ *inputs) {
				// A Bash call before it in prompt 2 clears the flag.
				ev := find(b, isEcho("e2e-p2-tool"))
				ev.OccurredAt = timestamppb.New(t0)
				b.hook(pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, tP2, "toolu_extra").OccurredAt = timestamppb.New(t0)
			}},
		{"incomplete agent exec", "prompt 2's Bash program is tied to prompt 2 by process lineage",
			func(b *traceBuilder, _ *inputs) { find(b, isEcho("e2e-p2-tool")).Incomplete = true }},
		{"no exec events at all", "the kernel saw the agent's programs start (PROCESS_EXEC from eBPF)",
			func(b *traceBuilder, _ *inputs) {
				var keep []*pb.TraceEvent
				for _, ev := range b.evs {
					if ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC {
						keep = append(keep, ev)
					}
				}
				b.evs = keep
			}},
		{"prompt text stored", "no prompt text and no secret anywhere in the output",
			func(b *traceBuilder, _ *inputs) {
				find(b, func(e *pb.TraceEvent) bool { return e.GetPromptId() == tP1 }).Path = tPrompt
			}},
		{"tool call row missing", "each Bash tool call is recorded under its prompt, direct, box-reported",
			func(b *traceBuilder, _ *inputs) {
				find(b, func(e *pb.TraceEvent) bool { return e.GetToolUseId() == toolBG }).ToolUseId = "other"
			}},
		{"secret not masked in the exec", "the secret in a command is masked in the tool call and in the exec",
			func(b *traceBuilder, _ *inputs) {
				find(b, func(e *pb.TraceEvent) bool { return len(e.GetArgv()) > 0 && e.GetArgv()[0] == envPath }).Argv[1] = "API_TOKEN"
			}},
		{"events out of order", "events are in time order",
			func(b *traceBuilder, _ *inputs) { b.evs[0], b.evs[1] = b.evs[1], b.evs[0] }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodSession()
			var override inputs
			c.mutate(b, &override)
			in := inputsFor(t, b)
			if override.nonAgent != "" {
				in.nonAgent = override.nonAgent
			}
			f := failures(run(in))
			if _, ok := f[c.check]; !ok {
				t.Fatalf("check %q did not fail; failures: %v", c.check, f)
			}
		})
	}
}

func TestRun_NoDaemonCoverageFails(t *testing.T) {
	in := inputsWithCoverage(t, goodSession(), nil)
	if _, ok := failures(run(in))["the coverage section is printed and reports the gaps"]; !ok {
		t.Fatal("a trace with no coverage from the daemon passed")
	}
}

func TestRun_NoCoverageSectionFails(t *testing.T) {
	in := inputsFor(t, goodSession())
	in.text, _, _ = strings.Cut(in.text, "\nCoverage:")
	if _, ok := failures(run(in))["the coverage section is printed and reports the gaps"]; !ok {
		t.Fatal("a trace with no coverage section passed")
	}
}

// #4385: a gap saying a hook did not fire, in a run where every hook did, is
// a false gap and fails the lane.
func TestRun_HookNotFiredGapFails(t *testing.T) {
	for _, line := range []string{
		"2026-12-16T08:00:00Z to 2026-12-16T08:00:00Z, box b, hook_no_row, agent, 1 lost",
		"2026-12-16T08:00:00Z to 2026-12-16T08:00:05Z, box b, pre_tool_use_missed, agent, 1 lost",
	} {
		in := inputsFor(t, goodSession())
		in.text += "\n  gap: " + line + "\n"
		if _, ok := failures(run(in))["no hook is reported as not having fired"]; !ok {
			t.Errorf("a trace reporting %q passed", line)
		}
	}
}
