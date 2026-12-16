package mcp

import (
	"fmt"
	"net/url"
	"strconv"

	"github.com/footprintai/containarium/internal/tracereport"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// auditTraceTools (#4384): one session's agent task trace, read with the
// internal/tracereport functions `containarium audit trace --json` uses.
func auditTraceTools() []Tool {
	return []Tool{{
		Name: "audit_trace",
		Description: "Read one coding agent session's task trace on a box, oldest first: prompts and tool " +
			"calls from the guardrail hook, and process starts and file opens observed for the session. " +
			"Each event carries its attribution and identity source; no_tool_call marks a process the agent " +
			"started with no Bash tool call before it in its prompt. The coverage notes say what is incomplete " +
			"and what the trace cannot contain (records with no session, network flows). Masked; never prompt " +
			"text or file contents. Read-only; needs audit:read and access to the box. Mirrors " +
			"`containarium audit trace --json`.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"container":  map[string]interface{}{"type": "string", "description": "Name of the box (container)."},
				"session_id": map[string]interface{}{"type": "string", "description": "The agent session id."},
				"prompt_id":  map[string]interface{}{"type": "string", "description": "Only this prompt's events (optional)."},
				"max":        map[string]interface{}{"type": "integer", "description": fmt.Sprintf("Read at most this many events (default %d).", tracereport.DefaultMax)},
			},
			"required": []string{"container", "session_id"},
		},
		Handler: handleAuditTrace,
	}}
}

func handleAuditTrace(client API, args map[string]interface{}) (string, error) {
	maxEvents, _ := getIntArg(args, "max")
	q := tracereport.Query{
		Container: getStringArg(args, "container", ""),
		Session:   getStringArg(args, "session_id", ""),
		Prompt:    getStringArg(args, "prompt_id", ""),
		Max:       maxEvents,
	}
	r, err := tracereport.Fetch(client, q)
	if err != nil {
		return "", fmt.Errorf("audit trace: %w", err)
	}
	b, err := tracereport.JSON(r)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// QueryTraceEvents reads one page of GET
// /v1/traces/{container}/sessions/{session}/events.
func (c *Client) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	q := url.Values{}
	if req.GetPromptId() != "" {
		q.Set("prompt_id", req.GetPromptId())
	}
	if req.GetLimit() != 0 {
		q.Set("limit", strconv.Itoa(int(req.GetLimit())))
	}
	if req.GetOffset() != 0 {
		q.Set("offset", strconv.Itoa(int(req.GetOffset())))
	}
	path := "/v1/traces/" + url.PathEscape(req.GetContainerName()) + "/sessions/" + url.PathEscape(req.GetSessionId()) + "/events"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	out := &pb.QueryTraceEventsResponse{}
	if err := c.filePolicyRoundTrip("GET", path, nil, out); err != nil {
		return nil, err
	}
	return out, nil
}
