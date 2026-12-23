package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// The deploy_recipe tool shows the deploy's typed warnings (#4529).
func TestDeployRecipeTool_ShowsWarnings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"message":"deployed","warnings":[{"code":"RECIPE_DEPLOY_WARNING_CODE_MODEL_GATEWAY_UNRESOLVED","message":"gateway not set up"}]}`)
	}))
	defer srv.Close()
	out, err := handleDeployRecipe(NewClient(srv.URL, "tok"), map[string]interface{}{"recipe_id": "mem0", "name": "alice"})
	require.NoError(t, err)
	require.Contains(t, out, "gateway not set up (RECIPE_DEPLOY_WARNING_CODE_MODEL_GATEWAY_UNRESOLVED)")
}
