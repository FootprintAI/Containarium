package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// wireAnnotations is what an MCP client reads. Pointers, so a hint that is
// absent from the wire is distinguishable from one that is false: an absent
// destructiveHint means TRUE to a client.
type wireAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint"`
	DestructiveHint *bool `json:"destructiveHint"`
	IdempotentHint  *bool `json:"idempotentHint"`
	OpenWorldHint   *bool `json:"openWorldHint"`
}

func listedAnnotations(t *testing.T) map[string]*wireAnnotations {
	t.Helper()
	s := &Server{}
	s.registerTools()
	resp := s.handleToolsList(&MCPRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	raw, err := json.Marshal(resp.Result)
	require.NoError(t, err)
	var res struct {
		Tools []struct {
			Name        string           `json:"name"`
			Annotations *wireAnnotations `json:"annotations"`
		} `json:"tools"`
	}
	require.NoError(t, json.Unmarshal(raw, &res))
	require.NotEmpty(t, res.Tools)
	out := make(map[string]*wireAnnotations, len(res.Tools))
	for _, tool := range res.Tools {
		out[tool.Name] = tool.Annotations
	}
	return out
}

func TestToolsListCarriesAnnotations(t *testing.T) {
	listed := listedAnnotations(t)
	for name, a := range listed {
		if !assert.NotNil(t, a, "tool %q has no annotations object", name) {
			continue
		}
		assert.NotNil(t, a.ReadOnlyHint, "%s: readOnlyHint absent", name)
		assert.NotNil(t, a.DestructiveHint, "%s: destructiveHint absent", name)
		assert.NotNil(t, a.IdempotentHint, "%s: idempotentHint absent", name)
		assert.NotNil(t, a.OpenWorldHint, "%s: openWorldHint absent", name)
	}
}

func TestToolsListReadAndDestructiveHints(t *testing.T) {
	listed := listedAnnotations(t)
	check := func(name string, readOnly, destructive bool) {
		t.Helper()
		a := listed[name]
		if !assert.NotNil(t, a, "tool %q: no annotations", name) ||
			!assert.NotNil(t, a.ReadOnlyHint) || !assert.NotNil(t, a.DestructiveHint) {
			return
		}
		assert.Equal(t, readOnly, *a.ReadOnlyHint, "%s: readOnlyHint", name)
		assert.Equal(t, destructive, *a.DestructiveHint, "%s: destructiveHint", name)
	}

	for _, name := range []string{
		"list_containers", "get_container", "get_metrics", "list_backups",
		"list_security_sentry_findings", "list_secrets",
		"box_logs", "code_logs", "code_runs", "code_pending",
	} {
		check(name, true, false)
	}
	// Deletes and overwrites. add_passthrough_route and expose_port are here
	// because the daemon upserts: they can repoint a live port or hostname.
	for _, name := range []string{
		"delete_container", "delete_route", "delete_secret", "delete_passthrough_route",
		"delete_waf_policy", "restore_backup", "restore_box_backup", "set_secret",
		"stop_container", "expose_port", "add_passthrough_route", "connect",
		"code_run", "sync", "put_file",
	} {
		check(name, false, true)
	}
	// Additive writes.
	for _, name := range []string{
		"create_container", "start_container", "add_collaborator",
		"tracker_comment", "tracker_create_issue",
	} {
		check(name, false, false)
	}
}

// Tools that look like reads but must not be offered to a client that
// auto-approves reads: they hand out secret material, or they can change the
// box on the way (code_status / code_attach authorize a managed SSH key when
// the server cannot sign a certificate).
func TestToolsThatMustNotBeReadOnly(t *testing.T) {
	listed := listedAnnotations(t)
	for _, name := range []string{
		"get_secret", "mint_gateway_token", "code_status", "code_attach", "connect",
		"sync_ssh_config", "verify_backup",
	} {
		a := listed[name]
		if assert.NotNil(t, a, "tool %q: no annotations", name) && assert.NotNil(t, a.ReadOnlyHint) {
			assert.False(t, *a.ReadOnlyHint, "%s must not be read-only", name)
		}
	}
}

// TestEveryToolHasAnnotationDecision is the TestEveryToolHasScope of
// annotations: a new tool cannot ship without someone deciding what it does,
// and a removed tool cannot leave its decision behind.
func TestEveryToolHasAnnotationDecision(t *testing.T) {
	decisions := toolAnnotationAssignments()
	s := &Server{}
	s.registerTools()
	require.NotEmpty(t, s.tools)
	registered := map[string]bool{}
	for _, tool := range s.tools {
		registered[tool.Name] = true
		want, ok := decisions[tool.Name]
		if !ok {
			t.Errorf("tool %q has no entry in toolAnnotationAssignments(); read its handler and add one", tool.Name)
			continue
		}
		assert.Equal(t, want, tool.Annotations, "%s: registry differs from the table", tool.Name)
		if tool.Annotations.ReadOnlyHint {
			assert.False(t, tool.Annotations.DestructiveHint, "%s: read-only and destructive", tool.Name)
		}
	}
	for name := range decisions {
		assert.True(t, registered[name], "toolAnnotationAssignments() names unregistered tool %q", name)
	}
}

// A tool the table does not name must be advertised as the worst case. The
// zero value would instead claim "additive write".
func TestUnknownToolAnnotationsFailClosed(t *testing.T) {
	a := annotationsFor(toolAnnotationAssignments(), "no_such_tool")
	assert.False(t, a.ReadOnlyHint)
	assert.True(t, a.DestructiveHint)
	assert.False(t, a.IdempotentHint)
	assert.True(t, a.OpenWorldHint)
}

func TestReadOnlyToolsAreOnReadScopes(t *testing.T) {
	// Tools that only read although the daemon gates them on a write scope.
	// Each is a GET whose handler was read; widening this list lets a client
	// auto-approve a tool held by a write-scoped token.
	allowed := map[string]string{
		"box_logs":     "TailBoxLogs needs ssh:write (#3643); it runs a fixed read script in the box",
		"code_logs":    "TailBoxRunLog needs ssh:write; reads a window of a run's log",
		"code_runs":    "ListBoxRuns needs ssh:write; lists the box's run records",
		"code_pending": "ListRunInputs needs ssh:write; lists open permission requests, answers none",
	}
	s := &Server{}
	s.registerTools()
	used := map[string]bool{}
	for _, tool := range s.tools {
		privileged := strings.HasSuffix(tool.RequiredScope, ":write") || strings.HasSuffix(tool.RequiredScope, ":admin")
		if !tool.Annotations.ReadOnlyHint || !privileged {
			continue
		}
		if _, ok := allowed[tool.Name]; !ok {
			t.Errorf("tool %q is readOnlyHint=true but requires %q", tool.Name, tool.RequiredScope)
		}
		used[tool.Name] = true
	}
	for name := range allowed {
		assert.True(t, used[name], "allow-list entry %q is stale: not a read-only tool on a write/admin scope", name)
	}
}

// The Go struct is what goes on the wire; the proto is the contract. Every key
// the struct emits must be a JSON name of MCPToolAnnotations, and the message
// must have no field the struct cannot emit.
func TestToolAnnotationsMatchProtoContract(t *testing.T) {
	raw, err := json.Marshal(ToolAnnotations{
		Title: "t", ReadOnlyHint: true, DestructiveHint: true, IdempotentHint: true, OpenWorldHint: true,
	})
	require.NoError(t, err)

	var msg pb.MCPToolAnnotations
	require.NoError(t, protojson.Unmarshal(raw, &msg), "unknown key on the wire")

	var keys map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &keys))
	fields := msg.ProtoReflect().Descriptor().Fields()
	assert.Equal(t, fields.Len(), len(keys))
	for i := 0; i < fields.Len(); i++ {
		assert.Contains(t, keys, fields.Get(i).JSONName())
	}
	tool := (&pb.MCPTool{}).ProtoReflect().Descriptor().Fields().ByName("annotations")
	require.NotNil(t, tool, "MCPTool has no annotations field")
	assert.Equal(t, msg.ProtoReflect().Descriptor().FullName(), tool.Message().FullName())
}
