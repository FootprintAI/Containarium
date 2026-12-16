// Package trace stores agent task trace events (#4382).
package trace

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/audit"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ErrInvalid wraps every rejected event.
var ErrInvalid = errors.New("invalid trace event")

const masked = "[REDACTED]"

var (
	// secretFlag matches a flag whose value is the next argument.
	secretFlag = regexp.MustCompile(`(?i)^--?[a-z-]*(password|passwd|token|secret|api[_-]?key|access[_-]?key)$`)
	// argPatterns are shapes a command line carries that audit.Redact, written
	// for log lines, does not cover.
	argPatterns = []struct {
		pattern *regexp.Regexp
		replace string
	}{
		{regexp.MustCompile(`(?i)\b(authorization\s*:\s*)(?:(?:bearer|basic|token)\s+)?\S+`), "${1}" + masked},
		{regexp.MustCompile(`(?i)(--?[a-z-]*(?:password|token|secret|key)=)\S+`), "${1}" + masked},
		// The same flags written inside one string, as in sh -c.
		{regexp.MustCompile(`(?i)(--?[a-z-]*(?:password|passwd|token|secret|api[_-]?key|access[_-]?key)\s+)("[^"]*"|'[^']*'|\S+)`), "${1}" + masked},
		{regexp.MustCompile(`(?i)(x-api-key\s*:\s*)\S+`), "${1}" + masked},
		{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`), "${1}" + masked + "@"},
		{regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})`), masked},
	}
)

func mask(s string) string {
	s = audit.Redact(s)
	for _, p := range argPatterns {
		s = p.pattern.ReplaceAllString(s, p.replace)
	}
	return s
}

func maskArgv(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		if i > 0 && secretFlag.MatchString(argv[i-1]) {
			out[i] = masked
			continue
		}
		out[i] = mask(a)
	}
	return out
}

// Prepare validates ev and returns the copy that may be stored: command
// arguments, path and comm masked, observed_at defaulted to now. ev is not
// modified.
func Prepare(ev *pb.TraceEvent, now time.Time) (*pb.TraceEvent, error) {
	missing := func(what string) error { return fmt.Errorf("%w: %s is required", ErrInvalid, what) }
	switch {
	case ev.GetContainerName() == "":
		return nil, missing("container_name")
	case ev.GetEventId() == "":
		return nil, missing("event_id")
	case ev.GetTenantId() == "":
		return nil, missing("tenant_id")
	case ev.GetSource() == pb.TraceEventSource_TRACE_EVENT_SOURCE_UNSPECIFIED:
		return nil, missing("source")
	case ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_UNSPECIFIED:
		return nil, missing("type")
	case ev.GetOccurredAt() == nil:
		return nil, missing("occurred_at")
	// An event filed under a session must say how strong that claim is.
	case ev.GetSessionId() != "" && ev.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_UNSPECIFIED:
		return nil, missing("attribution")
	case ev.GetSessionId() != "" && ev.GetIdentitySource() == pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_UNSPECIFIED:
		return nil, missing("identity_source")
	}
	out := proto.Clone(ev).(*pb.TraceEvent)
	out.Argv = maskArgv(out.Argv)
	out.Path = mask(out.Path)
	if out.Process != nil {
		out.Process.Comm = mask(out.Process.Comm)
	}
	if out.ObservedAt == nil {
		out.ObservedAt = timestamppb.New(now)
	}
	return out, nil
}
