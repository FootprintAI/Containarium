package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

func TestCodeHookTool(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/containers/alice/box-hook" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"BOX_HOOK_STATUS_PRESENT","version":"0.152.1","later":true}`))
	}))
	defer srv.Close()

	out, err := handleCodeHook(NewClient(srv.URL, "tok"), map[string]interface{}{"box": "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "version: 0.152.1") {
		t.Fatalf("output %q", out)
	}
	if _, err := handleCodeHook(NewClient(srv.URL, "tok"), map[string]interface{}{}); err == nil {
		t.Fatal("a missing box was accepted")
	}
	if got := toolScopeAssignments()["code_hook"]; got != auth.ScopeContainersRead {
		t.Fatalf("code_hook scope = %q", got)
	}
}
