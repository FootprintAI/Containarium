package mcp

import (
	"encoding/json"
	"fmt"

	"github.com/footprintai/containarium/internal/tracemode"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// traceModeTools (#4383): the per-box agent task trace switch, over the
// route `containarium guardrail dropin trace` calls, with the request built
// by internal/tracemode, the function the CLI uses.
func traceModeTools() []Tool {
	return []Tool{
		{
			Name: "guardrail_dropin_trace",
			Description: "Switch the agent task trace for a box. `one_session` declares that the box runs one " +
				"coding agent session at a time and switches its trace on: the box's guardrail hooks record " +
				"each prompt (never its text) and each tool call, with session and prompt ids and masked " +
				"command text, and the daemon collects them; `off` stops it. The guardrail hook must be on " +
				"for the box. Returns the box's hook coverage, with its trace mode. Admin-only. Mirrors " +
				"`containarium guardrail dropin trace <box> --one-session | --off`.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"container":   map[string]interface{}{"type": "string", "description": "Name of the box (container) whose trace to switch."},
					"one_session": map[string]interface{}{"type": "boolean", "description": "Switch the trace on: the box runs one coding agent session at a time."},
					"off":         map[string]interface{}{"type": "boolean", "description": "Switch the trace off."},
				},
				"required": []string{"container"},
			},
			Handler: handleGuardrailDropInTrace,
		},
	}
}

// traceModeSetInput is tracemode.SetInput with JSON tags, decoded once at
// the JSON-RPC boundary.
type traceModeSetInput struct {
	Box        string `json:"container"`
	OneSession bool   `json:"one_session"`
	Off        bool   `json:"off"`
}

func handleGuardrailDropInTrace(client API, args map[string]interface{}) (string, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	var in traceModeSetInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	req, err := tracemode.BuildSetRequest(tracemode.SetInput(in))
	if err != nil {
		return "", err
	}
	box, err := client.SetBoxTraceMode(req)
	if err != nil {
		return "", fmt.Errorf("set box trace mode: %w", err)
	}
	return marshalProto(box)
}

// SetBoxTraceMode writes PUT /v1/containers/{username}/trace-mode, the route
// the CLI's HTTP client writes, and returns the box's coverage.
func (c *Client) SetBoxTraceMode(req *pb.SetBoxTraceModeRequest) (*pb.GuardrailHookBoxCoverage, error) {
	out := &pb.SetBoxTraceModeResponse{}
	if err := c.filePolicyRoundTrip("PUT", tracemode.Path(req.GetUsername()), &pb.SetBoxTraceModeRequest{Mode: req.GetMode()}, out); err != nil {
		return nil, err
	}
	return out.GetBox(), nil
}
