// Package guardrailhook is the handler behind `containarium guardrail hook
// <event>`: a coding-agent hook that redacts what the agent gives the model,
// inside the box (docs/architecture/guardrail.md, "Coding-agent hooks").
//
// It reads one hook event as JSON, asks a guardrail engine what is sensitive,
// and answers in the agent's hook protocol: replace a tool result with a
// redacted copy, restore personal-data markers in a file edit, deny a call,
// or block a prompt. Nothing leaves the machine: the engine is on a local
// socket or a loopback address, and the marker key, the marker map and the findings
// spool live in a per-user state directory.
//
// The package detects nothing itself and never reads a credential.
package guardrailhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Defaults for a zero Config field.
//
// The three time limits nest, and all of them must fit inside the timeout
// the agent gives the hook (the documented configuration uses 15 s):
//
//   - EngineWait (3 s) is spent at most once, by PreToolUse, waiting for an
//     engine that is still starting. Past it the call is denied.
//   - ScanTimeout (2 s) bounds each engine scan. After the readiness wait
//     PreToolUse makes one only for a tool that writes a file that exists
//     (the designated-code check of the target); PostToolUse,
//     UserPromptSubmit and
//     InstructionsLoaded make exactly one.
//   - BatchBudget (10 s) bounds all the engine scans of one PostToolBatch,
//     which makes one per tool call. Each is still cut at ScanTimeout; once
//     the budget is spent the remaining calls are not scanned, so the turn
//     is stopped (NOT_SCANNED_TURN_STOPPED) unless what they carry is the
//     handler's own replacement.
//
// So the longest a hook waits on the engine is 5 s (PreToolUse), 2 s (the
// single-scan events) or 10 s (PostToolBatch). There is no in-process
// fallback: Containarium carries no detector (#3952), so text the engine
// did not scan is refused, withheld or stopped wherever it still can be,
// and recorded as not scanned where it cannot.
const (
	DefaultEngineWait       = 3 * time.Second
	DefaultScanTimeout      = 2 * time.Second
	DefaultBatchBudget      = 10 * time.Second
	DefaultFullScanMaxBytes = 16 << 10
	DefaultSpoolMaxBytes    = 1 << 20
)

// MarkerTTL is how long a marker stays in the map after it was last issued
// or restored. Past it the marker is unknown, and an unknown marker is
// denied.
const MarkerTTL = 30 * 24 * time.Hour

// Config is one invocation's settings. The zero value of every field but
// StateDir has a usable default.
type Config struct {
	// StateDir holds the marker key, the marker map, the stamps and the
	// findings spool. Created 0700 on first use.
	StateDir string
	// Engine does every scan. nil means guardrails are not configured:
	// PreToolUse denies every call, a prompt is refused, PostToolUse asks
	// for a tool result to be withheld where its shape is known
	// (NOT_SCANNED_PENDING), PostToolBatch stops the turn for a result that
	// is about to be sent unscanned (NOT_SCANNED_TURN_STOPPED), and an
	// instruction file, which cannot be stopped, is recorded as
	// NOT_SCANNED_DELIVERED. There is no built-in engine. An answer from the
	// mock engine (guardrail.MockEngineID) is refused like a failed scan.
	Engine guardrail.Engine
	// EngineWait is how long PreToolUse waits for the engine before it
	// denies the call.
	EngineWait time.Duration
	// ScanTimeout bounds one engine scan.
	ScanTimeout time.Duration
	// BatchBudget bounds the engine scans of one PostToolBatch, all tool
	// calls together.
	BatchBudget time.Duration
	// FullScanMaxBytes is the largest text the record-only scan
	// (InstructionsLoaded) sends to the engine. A larger file is not scanned
	// and is recorded as NOT_SCANNED_DELIVERED. A tool result (PostToolUse
	// and PostToolBatch) and a prompt go to the engine whatever their size,
	// because they can still be withheld, stopped or refused.
	FullScanMaxBytes int
	// SpoolMaxBytes bounds the findings spool. A row that would not fit is
	// dropped.
	SpoolMaxBytes int64
	// BlockOnBatchFinding makes a PostToolBatch finding (a value the engine
	// found in what is about to be sent) stop the turn and hold the session
	// until it is cleared. Off by default. It does not govern a result the
	// engine could not scan, or a finding in a result PostToolUse did not
	// scan: those always stop the turn.
	BlockOnBatchFinding bool
	// DisableCommandWrapper leaves Bash commands as they are. By default
	// PreToolUse prefixes each one with an EXIT trap that reports a non-zero
	// exit status and exits 0, so a failed command's output takes the
	// redacted PostToolUse path (#3765). On unless this is set.
	DisableCommandWrapper bool
	// SettingsFiles lists the Claude Code settings files whose permission
	// rules decide whether a Bash command may be wrapped, given the project
	// directory. A missing file holds no rules. Defaults to the managed, user
	// and project files (claudeSettingsFiles).
	SettingsFiles func(projectDir string) []SettingsFile

	// ReadFile reads an instruction file. Defaults to os.ReadFile.
	ReadFile func(string) ([]byte, error)
	// Getenv reads the agent's environment, which the hook inherits.
	// Defaults to os.Getenv.
	Getenv func(string) string
	// ParentPID and Proc locate the agent process for the stamp. Default to
	// os.Getppid and /proc.
	ParentPID int
	Proc      ProcTable
	// Trace records each prompt and tool call for the agent task trace
	// (#4383), with no prompt body and masked command text. Off by default.
	Trace bool
	// Now defaults to time.Now.
	Now func() time.Time
}

// Handler handles hook events under one Config.
type Handler struct {
	cfg Config
}

// New fills in the defaults. A nil Config.Engine stays nil: no engine is
// "guardrails not configured", never a built-in one.
func New(cfg Config) *Handler {
	if cfg.EngineWait <= 0 {
		cfg.EngineWait = DefaultEngineWait
	}
	if cfg.ScanTimeout <= 0 {
		cfg.ScanTimeout = DefaultScanTimeout
	}
	if cfg.BatchBudget <= 0 {
		cfg.BatchBudget = DefaultBatchBudget
	}
	if cfg.FullScanMaxBytes <= 0 {
		cfg.FullScanMaxBytes = DefaultFullScanMaxBytes
	}
	if cfg.SpoolMaxBytes <= 0 {
		cfg.SpoolMaxBytes = DefaultSpoolMaxBytes
	}
	if cfg.ReadFile == nil {
		cfg.ReadFile = os.ReadFile
	}
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	if cfg.SettingsFiles == nil {
		cfg.SettingsFiles = claudeSettingsFiles
	}
	if cfg.ParentPID == 0 {
		cfg.ParentPID = os.Getppid()
	}
	if cfg.Proc == nil {
		cfg.Proc = procFS{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Handler{cfg: cfg}
}

// hookInput is the hook event as the agent sends it. Only the fields the
// handler reads are named. tool_input and tool_response stay raw here: their
// shape belongs to each tool, so they are decoded where they are used.
type hookInput struct {
	SessionID string `json:"session_id"`
	PromptID  string `json:"prompt_id"`
	AgentID   string `json:"agent_id"`
	CWD       string `json:"cwd"`
	// PermissionMode is the session's mode: default, acceptEdits, plan,
	// bypassPermissions, dontAsk or auto.
	PermissionMode string `json:"permission_mode"`

	ToolName     string          `json:"tool_name"`
	ToolUseID    string          `json:"tool_use_id"`
	ToolInput    json.RawMessage `json:"tool_input"`
	ToolResponse json.RawMessage `json:"tool_response"`
	// Error is, for PostToolUseFailure, the text of the failed call.
	Error json.RawMessage `json:"error"`
	// PostToolBatch.
	ToolCalls []toolCall `json:"tool_calls"`
	// UserPromptSubmit.
	Prompt string `json:"prompt"`
	// SessionStart: startup, resume, clear, compact or fork.
	Source string `json:"source"`
	// InstructionsLoaded.
	FilePath string `json:"file_path"`
}

// toolCall is one call of a PostToolBatch. tool_response is not the tool's
// structured result (PostToolUse gets that): it is the content about to be
// sent to the model for the call, which PostToolBatch confirms.
type toolCall struct {
	ToolName     string          `json:"tool_name"`
	ToolUseID    string          `json:"tool_use_id"`
	ToolInput    json.RawMessage `json:"tool_input"`
	ToolResponse json.RawMessage `json:"tool_response"`
}

// hookOutput is what the handler prints. The field names and the decision
// values are the agent's hook protocol, not ours.
type hookOutput struct {
	Decision           string        `json:"decision,omitempty"`
	Reason             string        `json:"reason,omitempty"`
	HookSpecificOutput *hookSpecific `json:"hookSpecificOutput,omitempty"`
}

type hookSpecific struct {
	HookEventName            string                     `json:"hookEventName"`
	PermissionDecision       string                     `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string                     `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             map[string]json.RawMessage `json:"updatedInput,omitempty"`
	UpdatedToolOutput        json.RawMessage            `json:"updatedToolOutput,omitempty"`
	AdditionalContext        string                     `json:"additionalContext,omitempty"`
	SuppressOriginalPrompt   bool                       `json:"suppressOriginalPrompt,omitempty"`
}

const (
	decisionBlock  = "block"
	permissionDeny = "deny"
)

// eventNames maps the event to the name the agent uses for it.
var eventNames = map[pb.GuardrailHookEvent]string{
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_SESSION_START:         "SessionStart",
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_PRE_TOOL_USE:          "PreToolUse",
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE:         "PostToolUse",
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE_FAILURE: "PostToolUseFailure",
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_BATCH:       "PostToolBatch",
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT:    "UserPromptSubmit",
	pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_INSTRUCTIONS_LOADED:   "InstructionsLoaded",
}

// ParseEvent turns the agent's event name into the enum.
func ParseEvent(name string) (pb.GuardrailHookEvent, error) {
	names := make([]string, 0, len(eventNames))
	for ev, n := range eventNames {
		if n == name {
			return ev, nil
		}
		names = append(names, n)
	}
	return pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_UNSPECIFIED,
		fmt.Errorf("unknown hook event %q (supported: %s)", name, strings.Join(sortedStrings(names), ", "))
}

// call is one event being handled.
type call struct {
	h     *Handler
	ev    pb.GuardrailHookEvent
	in    hookInput
	state *state
	// readyEngine is what the engine named itself when PreToolUse asked it
	// whether it was ready; zero for any other event, or when none answered
	// (#3951). It labels that event's denial row and nothing else: a scan's
	// rows carry the label of their own scan (scanned.engine).
	readyEngine engineLabel
}

// engineLabel is an engine's id and version as it reported them. Never a
// stand-in: a call no engine answered has the zero label.
type engineLabel struct{ id, version string }

func labelOf(resp *pb.GuardrailScanResponse) engineLabel {
	return engineLabel{resp.GetEngineId(), resp.GetEngineVersion()}
}

// Handle runs one event and returns what to print on stdout: a JSON object,
// or nothing when the handler has nothing to say. A denial or a block is a
// normal answer. An error means the handler could not do its job; the caller
// must exit with status 2 and print nothing on stdout, never 0: an agent
// reads "exit 0 with no usable output" as "go ahead".
func (h *Handler) Handle(ctx context.Context, ev pb.GuardrailHookEvent, stdin []byte) ([]byte, error) {
	if _, ok := eventNames[ev]; !ok {
		return nil, fmt.Errorf("unsupported hook event %v", ev)
	}
	c := &call{h: h, ev: ev}
	if err := json.Unmarshal(stdin, &c.in); err != nil {
		return nil, fmt.Errorf("hook input is not valid JSON: %w", err)
	}
	st, err := openState(h.cfg)
	if err != nil {
		return nil, err
	}
	c.state = st
	st.touchStamp(stampPID(h.cfg.ParentPID, h.cfg.Proc))
	// Before the event is handled, so a refused call is recorded too.
	if h.cfg.Trace {
		c.recordTrace(ctx)
	}

	var out *hookOutput
	switch ev {
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_SESSION_START:
		out, err = c.sessionStart()
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_PRE_TOOL_USE:
		out, err = c.preToolUse(ctx)
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE:
		out, err = c.postToolUse(ctx)
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE_FAILURE:
		err = c.postToolUseFailure(ctx)
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_BATCH:
		out, err = c.postToolBatch(ctx)
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT:
		out, err = c.userPromptSubmit(ctx)
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_INSTRUCTIONS_LOADED:
		err = c.instructionsLoaded(ctx)
	}
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, nil
	}
	return marshalJSON(out)
}

func (c *call) eventName() string { return eventNames[c.ev] }

// requireTool rejects a tool event that does not name its tool: a rule that
// keys on the tool name must not run against an empty one.
func (c *call) requireTool() error {
	if c.in.ToolName == "" {
		return errors.New("hook input has no tool_name")
	}
	return nil
}

// record appends one row to the spool. Best effort by design: a full or
// unwritable spool drops the row and never fails the agent's call.
func (c *call) record(r *pb.GuardrailHookRecord) {
	r.SessionId = c.in.SessionID
	r.AgentId = c.in.AgentID
	r.Event = c.ev
	if r.ToolName == "" {
		r.ToolName = c.in.ToolName
	}
	if r.ToolUseId == "" {
		r.ToolUseId = c.in.ToolUseID
	}
	c.state.appendRecord(r)
}
