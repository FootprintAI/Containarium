//go:build !windows

package agentbox

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type wantHints struct{ readOnly, destructive, openWorld bool }

// listedHints runs a real tools/list through the MCP server and decodes what a
// client would see.
func listedHints(t *testing.T, s *server.MCPServer) map[string]wantHints {
	t.Helper()
	msg := s.HandleMessage(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	raw, err := json.Marshal(msg)
	require.NoError(t, err)
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint    *bool `json:"readOnlyHint"`
					DestructiveHint *bool `json:"destructiveHint"`
					OpenWorldHint   *bool `json:"openWorldHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &resp))
	out := map[string]wantHints{}
	for _, tool := range resp.Result.Tools {
		a := tool.Annotations
		require.NotNil(t, a.ReadOnlyHint, "%s: readOnlyHint absent", tool.Name)
		require.NotNil(t, a.DestructiveHint, "%s: destructiveHint absent", tool.Name)
		require.NotNil(t, a.OpenWorldHint, "%s: openWorldHint absent", tool.Name)
		out[tool.Name] = wantHints{*a.ReadOnlyHint, *a.DestructiveHint, *a.OpenWorldHint}
	}
	return out
}

// TestToolAnnotations pins the whole in-box catalog. A new tool is missing from
// the table and fails here until someone decides its hints.
func TestToolAnnotations(t *testing.T) {
	read := wantHints{readOnly: true}
	local := wantHints{destructive: true}
	open := wantHints{destructive: true, openWorld: true}
	want := map[string]wantHints{
		"read_file":                 read,
		"list_directory":            read,
		"tail_log":                  read,
		"process_list":              read,
		"compose_discover":          read,
		"compose_autostart_status":  read,
		"shell_exec":                open,
		"process_start":             open,
		"compose_autostart_enable":  open,
		"write_file":                local,
		"move_file":                 local,
		"delete_file":               local,
		"process_kill":              local,
		"compose_autostart_disable": local,
	}

	s := server.NewMCPServer("agent-box-test", "0", server.WithToolCapabilities(false))
	prev := mcpServer
	t.Cleanup(func() { mcpServer = prev })
	RegisterTools(s)

	assert.Equal(t, want, listedHints(t, s))
}

// The approval prompt server is a second, separate tool catalog. It appends to
// the run's journal, so it is a write, but destroys nothing.
func TestApprovalToolAnnotations(t *testing.T) {
	a := approvalTool().Annotations
	require.NotNil(t, a.ReadOnlyHint)
	require.NotNil(t, a.DestructiveHint)
	require.NotNil(t, a.OpenWorldHint)
	assert.False(t, *a.ReadOnlyHint)
	assert.False(t, *a.DestructiveHint)
	assert.False(t, *a.OpenWorldHint)
}
