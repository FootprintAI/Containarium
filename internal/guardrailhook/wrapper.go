package guardrailhook

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// This file is what the prompt wrapper (`containarium guardrail chat`, #4177)
// shares with the hook: it writes its findings to the hook's spool, and it
// asks the hook whether a session is held. Both run as the same user in the
// same binary, so the wrapper uses these functions instead of reading the
// state directory's private layout.

// WrapperFinding is one finding the prompt wrapper acted on before the
// prompt reached the agent. It has no field for text: a row says what kind
// of value was found and what was done about it, never the value.
type WrapperFinding struct {
	// SessionID is the agent session the prompt was for.
	SessionID string
	// Outcome is REDACTED (the value was replaced with a marker) or BLOCKED
	// (the prompt was refused). No other outcome is a wrapper's.
	Outcome pb.GuardrailHookOutcome
	// Kind and Type are the finding's, as the engine reported them
	// (GuardrailFinding.kind and type).
	Kind pb.GuardrailKind
	Type string
	// EngineID and EngineVersion name the engine that answered the scan, as
	// it named itself; both empty when none did.
	EngineID      string
	EngineVersion string
}

// AppendWrapperFinding adds one row for f to the findings spool in stateDir,
// with event WRAPPER and source PROMPT. It goes through the hook's own
// append, so the spool's size bound applies: maxBytes, or
// DefaultSpoolMaxBytes when it is 0 or less. A row that would not fit is
// dropped, as the hook drops its own, and that is not an error.
//
// It returns an error, and writes nothing, for a finding that is not a
// wrapper's (an outcome other than REDACTED or BLOCKED, no kind, no type),
// and for a state directory the hook would refuse (not private to the user).
func AppendWrapperFinding(stateDir string, maxBytes int64, f WrapperFinding) error {
	switch f.Outcome {
	case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED:
	default:
		return fmt.Errorf("guardrail wrapper finding: outcome %v is not REDACTED or BLOCKED", f.Outcome)
	}
	if f.Kind == pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED {
		return fmt.Errorf("guardrail wrapper finding: no kind")
	}
	if f.Type == "" {
		return fmt.Errorf("guardrail wrapper finding: no type")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolMaxBytes
	}
	if err := ensureStateDir(stateDir); err != nil {
		return err
	}
	s := &state{dir: stateDir, spoolMax: maxBytes, now: time.Now}
	s.appendRecord(&pb.GuardrailHookRecord{
		SessionId:     f.SessionID,
		Event:         pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_WRAPPER,
		Source:        pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT,
		Outcome:       f.Outcome,
		Kind:          f.Kind,
		Type:          f.Type,
		EngineId:      f.EngineID,
		EngineVersion: f.EngineVersion,
	})
	return nil
}

// SessionHeld reports whether the hook holds session in stateDir: a turn in
// it was stopped, the agent still has the result in its memory, and the hook
// refuses its prompts and tool calls until it is cleared. It reads the hold
// itself, never a block reason. It fails closed like the hook: a hold that
// cannot be read is a hold. It changes nothing, so asking does not keep a
// hold from expiring.
func SessionHeld(stateDir, session string) bool {
	if stateDir == "" {
		return true // no directory to read is a hold that cannot be read
	}
	return (&state{dir: stateDir}).sessionBlocked(session)
}

// WrapperTraceSessionEnv is set, to the session id, in the environment of a
// claude that the prompt wrapper started while it records trace rows (#4392).
// The wrapper has already recorded that session's prompt, so a hook that
// sees its own session id here records no second PROMPT row for it.
const WrapperTraceSessionEnv = "CONTAINARIUM_GUARDRAIL_CHAT_SESSION"

// AppendWrapperPrompt adds one PROMPT row, from the wrapper, to the trace
// spool in stateDir: the prompt's session and prompt ids and when it was
// given, never its text. It goes through the hook's own append, so the
// spool's size bound and lock apply (maxBytes, or DefaultSpoolMaxBytes when
// it is 0 or less). A row that cannot be written leaves the spool's dropped
// mark, as the hook's does, and is returned as an error. The row is returned
// with the error too, for AppendWrapperPromptRefused.
func AppendWrapperPrompt(ctx context.Context, stateDir string, maxBytes int64, sessionID, promptID string, at time.Time) (*pb.TraceEvent, error) {
	if sessionID == "" {
		return nil, fmt.Errorf("guardrail wrapper prompt: no session id")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolMaxBytes
	}
	ev := &pb.TraceEvent{
		SessionId:      sessionID,
		PromptId:       promptID,
		Type:           pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT,
		Source:         pb.TraceEventSource_TRACE_EVENT_SOURCE_WRAPPER,
		Attribution:    pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
		IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
		OccurredAt:     timestamppb.New(at),
	}
	if err := ensureStateDir(stateDir); err != nil {
		return ev, err
	}
	return ev, recordTraceRow(ctx, stateDir, maxBytes, ev)
}

// AppendWrapperPromptRefused records that claude refused the session of row,
// which AppendWrapperPrompt returned, as already in use (#4420). It appends
// the row again with the same event id and session_refused set, rather than
// changing the first one: the daemon may have collected that already, and its
// store puts the mark on the event it has. Bounds and errors are as for
// AppendWrapperPrompt.
func AppendWrapperPromptRefused(ctx context.Context, stateDir string, maxBytes int64, row *pb.TraceEvent) error {
	if row.GetSessionId() == "" {
		return fmt.Errorf("guardrail wrapper prompt: no prompt row to mark refused")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolMaxBytes
	}
	if err := ensureStateDir(stateDir); err != nil {
		return err
	}
	refused := proto.Clone(row).(*pb.TraceEvent)
	refused.SessionRefused = true
	return recordTraceRow(ctx, stateDir, maxBytes, refused)
}
