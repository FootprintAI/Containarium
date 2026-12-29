package guardrailhook

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/redact"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	// traceSpoolFile holds one TraceEvent per line, as protojson. The rows
	// name no box and no tenant: whoever collects them knows both.
	traceSpoolFile = "trace.jsonl"
	// traceDroppedFile exists once a row could not be recorded, so a trace
	// built from the spool can be reported as incomplete.
	traceDroppedFile = "trace.dropped"
)

// Names in the state directory that the daemon's collector shares with the
// hook.
const (
	StateDirName         = stateDirName
	TraceSpoolFileName   = traceSpoolFile
	TraceDroppedFileName = traceDroppedFile
	SpoolLockFileName    = spoolLockFile
)

// TraceSwitchPath is the per-box trace switch (#4383): while a regular file
// is there, the hook records trace rows as if started with --trace. It sits
// beside the pinned hook binary in a root-owned directory, so the daemon
// switches a box's trace on and off without changing the managed drop-in, and
// a hook binary too old to know the file keeps working and records nothing.
const TraceSwitchPath = "/usr/local/lib/containarium-guardrail/trace"

// TraceSwitchedOn reports whether the switch file at path is in place. A
// link or a directory there is not a switch.
func TraceSwitchedOn(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

var errTraceSpoolFull = errors.New("trace spool is full")

// recordTrace appends the event to the trace spool: a prompt, or a tool call
// about to run. Best effort: it never fails the agent's call, and a row it
// cannot write leaves traceDroppedFile behind.
func (c *call) recordTrace(ctx context.Context) {
	ev := &pb.TraceEvent{
		SessionId:      c.in.SessionID,
		PromptId:       c.in.PromptID,
		Source:         pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK,
		Attribution:    pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
		IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
		OccurredAt:     timestamppb.New(c.h.cfg.Now()),
	}
	switch c.ev {
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT:
		if s := os.Getenv(WrapperTraceSessionEnv); s != "" && s == c.in.SessionID {
			return // the wrapper that started this claude recorded the prompt
		}
		ev.Type = pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_PRE_TOOL_USE:
		ev.Type = pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL
		ev.ToolName, ev.ToolUseId = c.in.ToolName, c.in.ToolUseID
		var input struct {
			FilePath     string `json:"file_path"`
			NotebookPath string `json:"notebook_path"` // NotebookEdit
			Path         string `json:"path"`          // Grep, Glob
			Command      string `json:"command"`
		}
		// An input of another shape leaves both empty; the call is still recorded.
		_ = json.Unmarshal(c.in.ToolInput, &input)
		ev.Path = redact.Command(cmp.Or(input.FilePath, input.NotebookPath, input.Path))
		if input.Command != "" {
			ev.Argv = []string{redact.Command(input.Command)}
		}
	default:
		return
	}
	_ = recordTraceRow(ctx, c.h.cfg.StateDir, c.h.cfg.SpoolMaxBytes, ev)
}

// recordTraceRow appends ev to the trace spool in stateDir, or leaves
// traceDroppedFile behind and returns the error when it cannot.
func recordTraceRow(ctx context.Context, stateDir string, maxBytes int64, ev *pb.TraceEvent) error {
	err := appendTrace(ctx, stateDir, maxBytes, ev)
	if err != nil {
		_ = os.WriteFile(filepath.Join(stateDir, traceDroppedFile), nil, 0o600)
	}
	return err
}

// appendTrace gives ev a new event id unless it has one: a row that repeats an
// id adds to the event an earlier row made.
func appendTrace(ctx context.Context, stateDir string, maxBytes int64, ev *pb.TraceEvent) error {
	if ev.GetEventId() == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		ev.EventId = hex.EncodeToString(id[:])
	}
	row, err := protojson.Marshal(ev)
	if err != nil {
		return err
	}
	row = append(row, '\n')

	// The same lock as the findings spool, so a collector can rotate safely.
	unlock, err := lockSpool(ctx, stateDir)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(stateDir, traceSpoolFile)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size()+int64(len(row)) > maxBytes {
		return errTraceSpoolFull
	}
	_, err = f.Write(row)
	return err
}
