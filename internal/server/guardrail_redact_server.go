package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardraildropin"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// RedactBoxText (#3969; docs/architecture/guardrail.md, "Redaction through
// the daemon"): text in, the same text redacted by the engine of one box
// out, for a caller that cannot reach the box's engine socket.
//
// The text passes through the daemon and is kept nowhere: it is not logged,
// not written to the audit store, and not put in an error. The log line of
// a call holds the caller, the box, counts, and the engine id and version.

// guardrailRedactErrors maps what the manager reports to a code and a fixed
// message. The message is fixed because the cause can hold what the box
// wrote, and the box's command is given the text.
var guardrailRedactErrors = []struct {
	is      error
	code    codes.Code
	message string
}{
	{guardraildropin.ErrNoEngine, codes.FailedPrecondition, "guardrail redact: guardrails are not configured: this daemon names no engine for boxes (--guardrail-hook-engine); no text returned"},
	{guardraildropin.ErrHookOff, codes.FailedPrecondition, "guardrail redact: the guardrail hook is switched off for this box, so the box has nothing to redact with; no text returned"},
	{guardraildropin.ErrBoxNotRunning, codes.FailedPrecondition, "guardrail redact: the box is not running; no text returned"},
	{guardraildropin.ErrHookBinaryMissing, codes.FailedPrecondition, "guardrail redact: the guardrail hook binary is missing from the box (see its guardrail hook coverage); no text returned"},
	{guardraildropin.ErrUnsupportedRedactKind, codes.InvalidArgument, "guardrail redact: redact_kinds and block_kinds take PII and SECRET only"},
	{guardraildropin.ErrRedactTimeout, codes.DeadlineExceeded, "guardrail redact: the box's engine did not answer in time; no text returned"},
	{guardraildropin.ErrEngineFailed, codes.Unavailable, "guardrail redact: the box's engine could not be reached or could not redact the text; no text returned"},
	{guardraildropin.ErrBadEngineAnswer, codes.Internal, "guardrail redact: the box's answer cannot be used; no text returned"},
}

// guardrailRedactError maps a manager error and logs which one it was. Only
// the fixed message is logged, never the cause.
func guardrailRedactError(username string, err error) error {
	if errors.Is(err, guardraildropin.ErrBoxNotFound) {
		return status.Error(codes.NotFound, "box not found")
	}
	for _, e := range guardrailRedactErrors {
		if errors.Is(err, e.is) {
			log.Printf("[guardrail-redact] box %q: %s: %v", username, e.code, e.is)
			return status.Error(e.code, e.message)
		}
	}
	log.Printf("[guardrail-redact] box %q: internal error (%T)", username, err)
	return status.Error(codes.Internal, "guardrail redact: internal error; no text returned")
}

func (s *GuardrailHookServer) RedactBoxText(ctx context.Context, req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if req.GetUsername() == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.GetUsername()); err != nil {
		return nil, err
	}
	if err := guardrail.ValidateRedactRequest(&pb.GuardrailRedactRequest{
		Text: req.GetText(), RedactKinds: req.GetRedactKinds(), BlockKinds: req.GetBlockKinds(),
	}); err != nil {
		return nil, err
	}
	mgr, err := s.manager()
	if err != nil {
		return nil, err
	}
	resp, err := mgr.Redact(ctx, req)
	if err != nil {
		return nil, guardrailRedactError(req.GetUsername(), err)
	}
	subject, _, _ := auth.SubjectFromGRPCContext(ctx)
	switch r := resp.GetResult().(type) {
	case *pb.RedactBoxTextResponse_Redacted:
		log.Printf("[guardrail-redact] %q, box %q: redacted [%s], engine %s %s", subject, req.GetUsername(),
			loggableCounts(r.Redacted.GetRedacted()), loggableName(r.Redacted.GetEngineId()), loggableName(r.Redacted.GetEngineVersion()))
	case *pb.RedactBoxTextResponse_Refused:
		log.Printf("[guardrail-redact] %q, box %q: refused [%s]", subject, req.GetUsername(), loggableCounts(r.Refused.GetBlocked()))
	default:
		// Neither answer: not an empty success.
		return nil, guardrailRedactError(req.GetUsername(), guardraildropin.ErrBadEngineAnswer)
	}
	return resp, nil
}

// loggableNameRE is what an engine id, an engine version or a type name
// looks like. They come from inside the box, so anything else could be the
// text itself, or a forged log line.
var loggableNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:+/@-]{0,63}$`)

// loggableName returns a box-chosen name if it is safe to log.
func loggableName(name string) string {
	if !loggableNameRE.MatchString(name) {
		return "(unprintable)"
	}
	return name
}

// loggableCounts is kind, type and count per finding group, for the log.
func loggableCounts(cs []*pb.GuardrailRedactCount) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, fmt.Sprintf("%s %s: %d", strings.TrimPrefix(c.GetKind().String(), "GUARDRAIL_KIND_"), loggableName(c.GetType()), c.GetCount()))
	}
	return strings.Join(parts, ", ")
}
