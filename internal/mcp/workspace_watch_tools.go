package mcp

import (
	"encoding/json"
	"fmt"

	"github.com/footprintai/containarium/internal/workspacewatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// workspaceWatchTools (#4377): get / set over the routes
// `containarium security workspace-watch get|set|off` calls, with the
// requests built by internal/workspacewatch, the same functions the CLI uses.
func workspaceWatchTools() []Tool {
	return []Tool{
		{
			Name: "security_workspace_watch_get",
			Description: "Show whether a box's workspace watch is on and its path prefix. While it is on, " +
				"every open under the prefix in the box is stored as a trace record (path, access mode, " +
				"process; never contents). Read-only. Mirrors `containarium security workspace-watch get`.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"container": map[string]interface{}{"type": "string", "description": "Name of the box (container) whose workspace watch to use."},
				},
				"required": []string{"container"},
			},
			Handler: handleSecurityWorkspaceWatchGet,
		},
		{
			Name: "security_workspace_watch_set",
			Description: "Turn a box's workspace watch on (with `prefix`, default /workspace) or off (`off`). " +
				"While on, opens under the prefix are stored as trace records (a recorded open may still have been refused, and O_PATH opens are not seen); an open " +
				"does not show that data was read or written. Record only, nothing is refused. Takes " +
				"effect on the daemon's next reconcile. Admin-only. Mirrors `containarium security " +
				"workspace-watch set|off`.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"container": map[string]interface{}{"type": "string", "description": "Name of the box (container) whose workspace watch to use."},
					"prefix": map[string]interface{}{
						"type":        "string",
						"description": "Absolute path inside the box; omit for /workspace.",
					},
					"off": map[string]interface{}{"type": "boolean", "description": "Switch the watch off (give no prefix)."},
				},
				"required": []string{"container"},
			},
			Handler: handleSecurityWorkspaceWatchSet,
		},
	}
}

// workspaceWatchSetInput is workspacewatch.SetInput with JSON tags, decoded
// once at the JSON-RPC boundary.
type workspaceWatchSetInput struct {
	Container string `json:"container"`
	Prefix    string `json:"prefix"`
	Off       bool   `json:"off"`
}

func handleSecurityWorkspaceWatchGet(client API, args map[string]interface{}) (string, error) {
	container := getStringArg(args, "container", "")
	if container == "" {
		return "", fmt.Errorf("container is required")
	}
	resp, err := client.GetWorkspaceWatch(container)
	if err != nil {
		return "", fmt.Errorf("get workspace watch: %w", err)
	}
	return marshalProto(resp)
}

func handleSecurityWorkspaceWatchSet(client API, args map[string]interface{}) (string, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	var in workspaceWatchSetInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	req, err := workspacewatch.BuildSetRequest(workspacewatch.SetInput(in))
	if err != nil {
		return "", err
	}
	resp, err := client.SetWorkspaceWatch(req)
	if err != nil {
		return "", fmt.Errorf("set workspace watch: %w", err)
	}
	return marshalProto(resp)
}

// GetWorkspaceWatch reads GET /v1/security/workspace-watch/{container}.
func (c *Client) GetWorkspaceWatch(container string) (*pb.GetWorkspaceWatchResponse, error) {
	out := &pb.GetWorkspaceWatchResponse{}
	if err := c.filePolicyRoundTrip("GET", workspacewatch.Path(container), nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetWorkspaceWatch writes PUT /v1/security/workspace-watch/{container}; the
// route takes the watch as the body.
func (c *Client) SetWorkspaceWatch(req *pb.SetWorkspaceWatchRequest) (*pb.SetWorkspaceWatchResponse, error) {
	out := &pb.SetWorkspaceWatchResponse{}
	if err := c.filePolicyRoundTrip("PUT", workspacewatch.Path(req.GetContainer()), req.GetWatch(), out); err != nil {
		return nil, err
	}
	return out, nil
}
