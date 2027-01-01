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

// A value that cannot be a backend must not become a delete that names none.
func TestDeleteContainer_BackendThatIsNotAString(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("sent %s %s", r.Method, r.URL)
	}))
	defer server.Close()
	for _, v := range []interface{}{12.0, nil, []interface{}{"b"}} {
		_, err := handleDeleteContainer(NewClient(server.URL, "t"), map[string]interface{}{"username": "cld-1", "backend_id": v})
		assert.ErrorContains(t, err, "backend_id", "%v", v)
	}
}
