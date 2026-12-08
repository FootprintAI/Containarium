package mcp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/footprintai/containarium/internal/auth"
)

func scopedListServer(t *testing.T, scopes ...string) *Server {
	t.Helper()
	return newNotificationTestServer(t, makeUnsignedJWT(t, map[string]interface{}{"scopes": scopes}))
}

// box_logs accepts either logs:read or ssh:write; a logs:read token sees
// nothing else.
func TestToolsList_LogsRead(t *testing.T) {
	got := listedToolNames(t, scopedListServer(t, auth.ScopeLogsRead))
	assert.Equal(t, []string{"box_logs"}, got)
	for _, n := range []string{"put_file", "code_runs", "code_logs", "code_pending"} {
		assert.NotContains(t, got, n)
	}

	ssh := listedToolNames(t, scopedListServer(t, auth.ScopeSSHWrite))
	assert.Contains(t, ssh, "box_logs")
	assert.Contains(t, ssh, "put_file")

	assert.NotContains(t, listedToolNames(t, scopedListServer(t, auth.ScopeContainersRead)), "box_logs")
}

// tools/call applies the same filter as tools/list.
func TestToolsCall_LogsRead(t *testing.T) {
	call := func(s *Server, name string) *MCPResponse {
		return s.handleToolsCall(&MCPRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call",
			Params: map[string]interface{}{"name": name, "arguments": map[string]interface{}{}}})
	}
	s := scopedListServer(t, auth.ScopeLogsRead)
	// With no arguments the handler itself fails, which shows the call got
	// past the scope filter.
	if resp := call(s, "box_logs"); resp.Error != nil {
		assert.NotEqual(t, "insufficient scope", resp.Error.Data)
	}
	denied := call(s, "put_file")
	require.NotNil(t, denied.Error)
	assert.Equal(t, "insufficient scope", denied.Error.Data)

	denied = call(scopedListServer(t, auth.ScopeContainersRead), "box_logs")
	require.NotNil(t, denied.Error)
	assert.Equal(t, "insufficient scope", denied.Error.Data)
	assert.Contains(t, denied.Error.Message, `"logs:read" or "ssh:write"`)
}

// "" means "no scope needed" to auth.HasScope; as an alternative it must not
// open a tool to every token.
func TestToolAllowed_EmptyAlternativeGrantsNothing(t *testing.T) {
	tool := &Tool{RequiredScope: auth.ScopeLogsRead, AlternativeScopes: []string{""}}
	assert.False(t, toolAllowed([]string{auth.ScopeContainersRead}, tool))
}
