package guardrailhook

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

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

// Bounds on the text a trace row carries, well inside the collector's bound
// on a row (64 KiB): a row the collector skips for its size would leave a
// tool call with a PostToolUse row and no PreToolUse row, which reads as a
// hook that did not fire (#4385).
const (
	maxTraceCommandBytes = 16 << 10
	maxTracePathBytes    = 4 << 10
)

// recordTrace appends the event to the trace spool: a prompt, a tool call
// about to run, or a tool call that ran. Best effort: it never fails the
// agent's call, and a row it cannot write leaves traceDroppedFile behind.
//
// Every row the hook writes names its own process (hook_pid, in the box's
// pid namespace), so the daemon can tell a hook start the kernel saw that
// left no row (#4385).
func (c *call) recordTrace(ctx context.Context) {
	ev := &pb.TraceEvent{
		SessionId:      c.in.SessionID,
		PromptId:       c.in.PromptID,
		Source:         pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK,
		Attribution:    pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
		IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
		OccurredAt:     timestamppb.New(c.h.cfg.Now()),
		HookPid:        ownPID(),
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
		ev.Path = traceText(redact.Command(cmp.Or(input.FilePath, input.NotebookPath, input.Path)), maxTracePathBytes)
		if input.Command != "" {
			ev.Argv = []string{traceText(redact.Command(input.Command), maxTraceCommandBytes)}
		}
	case pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE:
		// Only which call ended: the daemon matches it to the call's
		// PreToolUse row. The tool's input and output are not recorded.
		ev.Type = pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT
		ev.ToolName, ev.ToolUseId = c.in.ToolName, c.in.ToolUseID
	default:
		return
	}
	_ = recordTraceRow(ctx, c.h.cfg.StateDir, c.h.cfg.SpoolMaxBytes, ev)
}

// ownPID is the hook's process id as the box sees it.
func ownPID() uint32 {
	pid := os.Getpid()
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return 0
	}
	return uint32(pid) // #nosec G115 -- range checked above
}

// traceText makes s storable and bounded: a NUL (which the trace store cannot
// keep) becomes U+FFFD, and text past limit bytes is cut at a character
// boundary and ends in "…".
func traceText(s string, limit int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
	if len(s) <= limit {
		return s
	}
	cut := limit - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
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

func appendTrace(ctx context.Context, stateDir string, maxBytes int64, ev *pb.TraceEvent) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	ev.EventId = hex.EncodeToString(id[:])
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
