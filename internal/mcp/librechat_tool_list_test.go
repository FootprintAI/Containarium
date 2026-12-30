package mcp

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/recipes"
)

// The LibreChat recipe attaches the in-box tools to its default chat preset
// (#4813). The full catalog's definitions alone exceed the context LibreChat
// allows a model it does not know (30,400 tokens), so the recipe loads a short
// list. A name the catalog does not have stops the server at startup, which
// would leave the chat with no tools.
func TestLibreChatRecipeToolList(t *testing.T) {
	r, err := recipes.GetDefault().Get("librechat")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`CONTAINARIUM_MCP_TOOLS: "([^"]*)"`).FindStringSubmatch(strings.Join(r.PostStart, "\n"))
	if m == nil {
		t.Fatal("the recipe sets no CONTAINARIUM_MCP_TOOLS for the in-box server")
	}
	s, err := NewServer(&Config{ServerURL: "http://localhost:8080", JWTToken: "t", MCPTools: m[1]})
	if err != nil {
		t.Fatalf("the server would not start with the recipe's list: %v", err)
	}

	have := map[string]bool{}
	var defs []map[string]any
	for _, tool := range s.tools {
		have[tool.Name] = true
		defs = append(defs, map[string]any{"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema})
		if strings.HasPrefix(tool.Name, "delete_") || strings.HasPrefix(tool.Name, "remove_") || strings.Contains(tool.Name, "secret") {
			t.Errorf("%s: the chat's default list must not delete things or reach secrets", tool.Name)
		}
	}
	for _, want := range []string{"list_containers", "create_container", "list_recipes", "deploy_recipe", "run_agent_skill"} {
		if !have[want] {
			t.Errorf("list is missing %s", want)
		}
	}

	b, err := json.Marshal(defs)
	if err != nil {
		t.Fatal(err)
	}
	// About four bytes a token; leave most of the 30,400 for the conversation.
	if tokens := len(b) / 4; tokens > 12000 {
		t.Errorf("tool definitions are about %d tokens, want at most 12000", tokens)
	} else {
		t.Logf("%d tools, about %d tokens", len(s.tools), tokens)
	}
}
