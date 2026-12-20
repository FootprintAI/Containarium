package mcp

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestServerCreation tests MCP server creation
func TestServerCreation(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
		Debug:     false,
	}

	server, err := NewServer(config)
	require.NoError(t, err)
	assert.NotNil(t, server)
	assert.Equal(t, config, server.config)
	assert.NotNil(t, server.client)
	// 30 base (+check_for_updates +upgrade_backend +get_upgrade_status, #354) + 3 runner-provision + 4 compose-autostart (#325) + 2 recipes + 3 backups + connect (#453) + 2 agent-skills (#562) + call_agent (#570) + 2 crews (#584) + delete_route + install_zap (#960) + set_metrics_export + get_metrics_export (#1069) + verify_backup (#1159) + list_passthrough_routes + add_passthrough_route + delete_passthrough_route (#1550) + security_sentry_status (#1640) + list_bad_destinations + add_bad_destination + remove_bad_destination (#1641) + list_security_sentry_findings + resolve_security_sentry_finding (#1643) + 4 code run/attach/status/stop (#1698) + add_collaborator + list_collaborators + remove_collaborator (#1145) + 6 tracker_get_issue/list_issues/get_change/comment/claim/set_labels (#1922) + tracker_submit_change (#1923) + tracker_route_list (#2021) + tracker_create_issue (#2024) + crew_logs (#2096) + mint_gateway_token (#1726) + code_runs + code_logs (#2123) + list_agent_engines (#2223) + network_guard_status (#2353) + guardrail_policy_get (#2368) + code_egress_policy (#2378) + terminate_user_sessions (#2522) + 3 security_process_policy_get/set/release (#2666) + install_clamav (#2659) + sprint_board + sprint_list + set_ssh_keys (#2945) + code_pending + code_answer (#2184) + 4 native Tenant tools (#3165) + restore_box_backup (#3358) + apply_box_skill_sets (#3511) + put_file (#3548) + box_logs (#3643) + query_flow_history (#3709) + zap_status (#3978) + 2 security_file_policy_get/set (#4006) + 5 WAF policy (#4061) + 4 virtual patch (#4114) + 2 security_workspace_watch_get/set (#4377) + guardrail_dropin_trace (#4383) + audit_trace (#4384).
	assert.Len(t, server.tools, 132, "Should have 132 tools registered") // +1 code_hook_refresh (#4481)
}

// TestServerTools tests tool registration
func TestServerTools(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	expectedTools := []string{
		"create_container",
		"list_containers",
		"get_container",
		"delete_container",
		"start_container",
		"stop_container",
		"get_metrics",
		"get_system_info",
	}

	// Check all expected tools are registered
	toolNames := make(map[string]bool)
	for _, tool := range server.tools {
		toolNames[tool.Name] = true
	}

	for _, expected := range expectedTools {
		assert.True(t, toolNames[expected], "Tool '%s' should be registered", expected)
	}
}

// TestHandleInitialize tests the initialize method
func TestHandleInitialize(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	req := &MCPRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params:  map[string]interface{}{},
	}

	resp := server.handleRequest(req)

	assert.Equal(t, "2.0", resp.JSONRPC)
	assert.Equal(t, 1, resp.ID)
	assert.Nil(t, resp.Error)
	assert.NotNil(t, resp.Result)

	// Check result structure
	result, ok := resp.Result.(map[string]interface{})
	require.True(t, ok)

	assert.Equal(t, "2024-11-05", result["protocolVersion"])
	assert.NotNil(t, result["serverInfo"])
	assert.NotNil(t, result["capabilities"])

	// Check server info — version comes from pkg/version (settable
	// via ldflags). Don't assert an exact value (would have to be
	// bumped on every release). Just confirm a non-empty version
	// string ships back.
	serverInfo := result["serverInfo"].(map[string]interface{})
	assert.Equal(t, "containarium-mcp-server", serverInfo["name"])
	assert.NotEmpty(t, serverInfo["version"], "serverInfo.version must be set from pkg/version")
}

// TestHandleToolsList tests the tools/list method
func TestHandleToolsList(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	req := &MCPRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "tools/list",
	}

	resp := server.handleRequest(req)

	assert.Equal(t, "2.0", resp.JSONRPC)
	assert.Equal(t, 2, resp.ID)
	assert.Nil(t, resp.Error)

	// Check tools list
	result, ok := resp.Result.(map[string]interface{})
	require.True(t, ok)

	tools, ok := result["tools"].([]map[string]interface{})
	require.True(t, ok)
	// See TestServerCreation's tally comment for the running count — 110.
	assert.Len(t, tools, 132)

	// Check first tool structure
	firstTool := tools[0]
	assert.NotEmpty(t, firstTool["name"])
	assert.NotEmpty(t, firstTool["description"])
	assert.NotNil(t, firstTool["inputSchema"])

	// Verify input schema is valid
	schema := firstTool["inputSchema"].(map[string]interface{})
	assert.Equal(t, "object", schema["type"])
	assert.NotNil(t, schema["properties"])
}

// TestHandleMethodNotFound tests unknown method handling
func TestHandleMethodNotFound(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	req := &MCPRequest{
		JSONRPC: "2.0",
		ID:      3,
		Method:  "unknown/method",
	}

	resp := server.handleRequest(req)

	assert.Equal(t, "2.0", resp.JSONRPC)
	assert.Equal(t, 3, resp.ID)
	assert.NotNil(t, resp.Error)
	assert.Nil(t, resp.Result)

	// Check error
	assert.Equal(t, -32601, resp.Error.Code)
	assert.Contains(t, resp.Error.Message, "Method not found")
}

// TestHandleToolsCallInvalidParams tests invalid parameters
func TestHandleToolsCallInvalidParams(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	tests := []struct {
		name   string
		params interface{}
	}{
		{
			name:   "missing name",
			params: map[string]interface{}{"arguments": map[string]interface{}{}},
		},
		{
			name:   "invalid name type",
			params: map[string]interface{}{"name": 123, "arguments": map[string]interface{}{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &MCPRequest{
				JSONRPC: "2.0",
				ID:      4,
				Method:  "tools/call",
				Params:  tt.params,
			}

			resp := server.handleRequest(req)

			assert.NotNil(t, resp.Error)
			assert.Equal(t, -32602, resp.Error.Code)
		})
	}
}

// TestHandleToolsCallToolNotFound tests tool not found error
func TestHandleToolsCallToolNotFound(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	req := &MCPRequest{
		JSONRPC: "2.0",
		ID:      5,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      "nonexistent_tool",
			"arguments": map[string]interface{}{},
		},
	}

	resp := server.handleRequest(req)

	assert.NotNil(t, resp.Error)
	assert.Equal(t, -32602, resp.Error.Code)
	assert.Contains(t, resp.Error.Data, "not found")
}

// TestHandleToolsCallSurfacesHandlerError verifies that when a tool's
// handler returns an error, the error string lands in JSON-RPC `message`
// (not only in `data`). MCP clients vary on which field they render;
// putting the diagnostic in `message` ensures every client sees it.
func TestHandleToolsCallSurfacesHandlerError(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}
	server, err := NewServer(config)
	require.NoError(t, err)

	// Replace one tool's handler with a deterministic failure so we can
	// assert on the surfaced message.
	const sentinel = "ssh key not readable at ~/.containarium/keys/voice-dev"
	for i := range server.tools {
		if server.tools[i].Name == "push" {
			server.tools[i].Handler = func(_ API, _ map[string]interface{}) (string, error) {
				return "", errors.New(sentinel)
			}
			break
		}
	}

	req := &MCPRequest{
		JSONRPC: "2.0",
		ID:      7,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      "push",
			"arguments": map[string]interface{}{"username": "voice-dev"},
		},
	}
	resp := server.handleRequest(req)

	require.NotNil(t, resp.Error)
	assert.Equal(t, -32603, resp.Error.Code)
	// The real diagnostic must appear in `message`, not only `data`.
	assert.Contains(t, resp.Error.Message, sentinel,
		"error message must include the underlying error for clients that only render `message`")
	// `data` should still carry it too (for clients that render both).
	assert.Contains(t, resp.Error.Data, sentinel)
}

// TestErrorResponse tests error response creation
func TestErrorResponse(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	req := &MCPRequest{
		JSONRPC: "2.0",
		ID:      6,
		Method:  "test",
	}

	resp := server.createErrorResponse(req.ID, -32603, "Test error", "Test data")

	assert.Equal(t, "2.0", resp.JSONRPC)
	assert.Equal(t, 6, resp.ID)
	assert.NotNil(t, resp.Error)
	assert.Equal(t, -32603, resp.Error.Code)
	assert.Equal(t, "Test error", resp.Error.Message)
	assert.Equal(t, "Test data", resp.Error.Data)
}

// TestToolInputSchemas tests that all tools have valid input schemas
func TestToolInputSchemas(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	for _, tool := range server.tools {
		t.Run(tool.Name, func(t *testing.T) {
			// Check schema exists
			assert.NotNil(t, tool.InputSchema)

			// Check schema is valid JSON Schema
			schema := tool.InputSchema
			assert.Equal(t, "object", schema["type"])
			assert.NotNil(t, schema["properties"])

			// Marshal to JSON to verify it's valid
			schemaJSON, err := json.Marshal(schema)
			require.NoError(t, err)
			assert.NotEmpty(t, schemaJSON)

			// Unmarshal back to verify structure
			var schemaCheck map[string]interface{}
			err = json.Unmarshal(schemaJSON, &schemaCheck)
			require.NoError(t, err)
		})
	}
}

// TestToolDescriptions tests that all tools have descriptions
func TestToolDescriptions(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	for _, tool := range server.tools {
		t.Run(tool.Name, func(t *testing.T) {
			assert.NotEmpty(t, tool.Name, "Tool name should not be empty")
			assert.NotEmpty(t, tool.Description, "Tool description should not be empty")
			assert.NotNil(t, tool.Handler, "Tool handler should not be nil")

			// Description should be reasonable length. Generous upper
			// bound — multi-step workflow descriptions (see
			// create_container, expose_port) are valuable for agents
			// and run >500 chars by design.
			assert.Greater(t, len(tool.Description), 10, "Description should be descriptive")
			assert.Less(t, len(tool.Description), 3000, "Description should be concise")
		})
	}
}

// TestJSONRPCCompliance tests JSON-RPC 2.0 compliance
func TestJSONRPCCompliance(t *testing.T) {
	config := &Config{
		ServerURL: "http://localhost:8080",
		JWTToken:  "test-token",
	}

	server, err := NewServer(config)
	require.NoError(t, err)

	tests := []struct {
		name    string
		request *MCPRequest
		checkFn func(*testing.T, *MCPResponse)
	}{
		{
			name: "response has jsonrpc field",
			request: &MCPRequest{
				JSONRPC: "2.0",
				ID:      1,
				Method:  "initialize",
			},
			checkFn: func(t *testing.T, resp *MCPResponse) {
				assert.Equal(t, "2.0", resp.JSONRPC)
			},
		},
		{
			name: "response has matching id",
			request: &MCPRequest{
				JSONRPC: "2.0",
				ID:      42,
				Method:  "tools/list",
			},
			checkFn: func(t *testing.T, resp *MCPResponse) {
				assert.Equal(t, 42, resp.ID)
			},
		},
		{
			name: "success response has result field",
			request: &MCPRequest{
				JSONRPC: "2.0",
				ID:      1,
				Method:  "initialize",
			},
			checkFn: func(t *testing.T, resp *MCPResponse) {
				assert.NotNil(t, resp.Result)
				assert.Nil(t, resp.Error)
			},
		},
		{
			name: "error response has error field",
			request: &MCPRequest{
				JSONRPC: "2.0",
				ID:      1,
				Method:  "invalid/method",
			},
			checkFn: func(t *testing.T, resp *MCPResponse) {
				assert.Nil(t, resp.Result)
				assert.NotNil(t, resp.Error)
				assert.NotEmpty(t, resp.Error.Message)
				assert.NotZero(t, resp.Error.Code)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := server.handleRequest(tt.request)
			tt.checkFn(t, resp)
		})
	}
}

// TestConfigValidation tests configuration validation
func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name      string
		config    *Config
		shouldErr bool
	}{
		{
			name: "valid config",
			config: &Config{
				ServerURL: "http://localhost:8080",
				JWTToken:  "token",
			},
			shouldErr: false,
		},
		{
			name: "empty server URL is accepted by NewServer (validation at runtime)",
			config: &Config{
				ServerURL: "",
				JWTToken:  "token",
			},
			shouldErr: false, // NewServer doesn't validate yet
		},
		{
			name: "empty JWT token is accepted by NewServer (validation at runtime)",
			config: &Config{
				ServerURL: "http://localhost:8080",
				JWTToken:  "",
			},
			shouldErr: false, // NewServer doesn't validate yet
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, err := NewServer(tt.config)
			if tt.shouldErr {
				assert.Error(t, err)
				assert.Nil(t, server)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, server)
			}
		})
	}
}
