package mcp

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

const (
	scopeTableDoc   = "../../docs/MCP-INTEGRATION.md"
	scopeTableBegin = "<!-- scope-table:begin -->\n"
	scopeTableEnd   = "<!-- scope-table:end -->"
)

// renderScopeTable builds the guide's scope-to-tool table from
// toolScopeAssignments(), one row per scope in auth.AllScopes order.
func renderScopeTable() string {
	byScope := map[string][]string{}
	for tool, scope := range toolScopeAssignments() {
		byScope[scope] = append(byScope[scope], "`"+tool+"`")
	}
	var b strings.Builder
	b.WriteString("| Scope | MCP tools |\n|---|---|\n")
	for _, scope := range auth.AllScopes {
		tools := byScope[scope]
		if len(tools) == 0 {
			continue
		}
		slices.Sort(tools)
		b.WriteString("| `" + scope + "` | " + strings.Join(tools, ", ") + " |\n")
	}
	return b.String()
}

func TestMCPGuideScopeTableMatchesAssignments(t *testing.T) {
	doc, err := os.ReadFile(scopeTableDoc)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(doc), scopeTableBegin)
	got, _, closed := strings.Cut(rest, scopeTableEnd)
	if !found || !closed {
		t.Fatalf("%s has no %q ... %q block", scopeTableDoc, strings.TrimSpace(scopeTableBegin), scopeTableEnd)
	}
	if want := renderScopeTable(); got != want {
		t.Errorf("scope table in %s is stale; replace it with:\n%s", scopeTableDoc, want)
	}
}
