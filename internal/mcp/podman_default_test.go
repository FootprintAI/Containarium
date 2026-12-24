package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func capturePodman(t *testing.T, extra map[string]interface{}) bool {
	t.Helper()
	var raw map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"},"message":"ok"}`))
	}))
	defer srv.Close()
	args := map[string]interface{}{"username": "alice", "ssh_keys": []interface{}{"ssh-ed25519 AAAA"}}
	for k, v := range extra {
		args[k] = v
	}
	if _, err := handleCreateContainer(NewClient(srv.URL, "token"), args); err != nil {
		t.Fatalf("create: %v", err)
	}
	b, _ := raw["enablePodman"].(bool)
	return b
}

func TestCreateContainer_PodmanOffByDefault(t *testing.T) {
	if capturePodman(t, nil) {
		t.Fatal("a box created without enable_podman must not request Podman")
	}
	if !capturePodman(t, map[string]interface{}{"enable_podman": true}) {
		t.Fatal("an explicit enable_podman=true must still be sent")
	}
}
