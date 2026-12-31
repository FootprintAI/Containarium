package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #4803: delete_container passes the backend it is given, and reports that one
// even when the lookup before it answers another box of the user.
func TestDeleteContainer_NamedBackend(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"container":{"name":"box1","username":"cld-1","state":"running","backendId":"a","pool":"pool-a"}}`))
			return
		}
		query = r.URL.Query().Get("backend_id")
		_, _ = w.Write([]byte(`{"message":"container cld-1 deleted","containerName":"cld-1"}`))
	}))
	defer server.Close()

	out, err := handleDeleteContainer(NewClient(server.URL, "t"), map[string]interface{}{"username": "cld-1", "backend_id": "b"})
	require.NoError(t, err)
	assert.Equal(t, "b", query)
	assert.Contains(t, out, "Backend: b")
	assert.NotContains(t, out, "pool-a")
}
