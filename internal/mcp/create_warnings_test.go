package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An agent creating a box must see a provisioning step that failed without
// failing the create, as a CLI user does (#4171).
func TestCreateContainer_ShowsWarnings(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"container":{"name":"box1","username":"cld-1","state":"running"},"message":"created","warnings":["stack \"x\" pre-install step 1 of 2 failed (wget): exit status 8"]}`))
	}))
	defer server.Close()

	out, err := handleCreateContainer(NewClient(server.URL, "t"), map[string]interface{}{"username": "cld-1"})
	require.NoError(t, err)
	assert.Contains(t, out, "pre-install step 1 of 2 failed")
}
