// Package tracemode builds the per-box agent task trace switch request
// (#4383) for `containarium guardrail dropin trace` and the platform MCP tool
// that wraps it, so the two cannot drift.
package tracemode

import (
	"errors"
	"net/url"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Path is the REST route for one box's trace switch.
func Path(box string) string {
	return "/v1/containers/" + url.PathEscape(box) + "/trace-mode"
}

// SetInput is what an operator gives: the box, and exactly one of
// OneSession (the box runs one coding agent session at a time; record it)
// and Off.
type SetInput struct {
	Box        string
	OneSession bool
	Off        bool
}

// BuildSetRequest turns the input into the typed request.
func BuildSetRequest(in SetInput) (*pb.SetBoxTraceModeRequest, error) {
	if in.Box == "" {
		return nil, errors.New("a box is required")
	}
	if in.OneSession == in.Off {
		return nil, errors.New("give exactly one of one-session and off")
	}
	mode := pb.BoxTraceMode_BOX_TRACE_MODE_OFF
	if in.OneSession {
		mode = pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION
	}
	return &pb.SetBoxTraceModeRequest{Username: in.Box, Mode: mode}, nil
}
