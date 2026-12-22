package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// disk fallbacks must never serve files outside their own directory.
func setupSecretCwd(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "work", "a", "b", "c", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "TOP-SECRET-MARKER"
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(root, "work", "a", "b", "c", "d"))
	return secret
}

func TestWebUIDiskFallbackDoesNotTraverse(t *testing.T) {
	secret := setupSecretCwd(t)
	h := ServeWebUI()
	for _, p := range []string{
		"/webui/" + strings.Repeat("../", 8) + "secret.txt",
		"/webui/_next/" + strings.Repeat("../", 9) + "secret.txt",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.Path = p // as a decoded %2e%2e%2f request would arrive
		w := httptest.NewRecorder()
		h(w, r)
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("handler served file outside webui dir for %q", p)
		}
	}
}

func TestSwaggerUIDiskFallbackDoesNotTraverse(t *testing.T) {
	secret := setupSecretCwd(t)
	h := ServeSwaggerUI("")
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.URL.Path = "/" + strings.Repeat("../", 8) + "secret.txt"
	w := httptest.NewRecorder()
	h(w, r)
	if strings.Contains(w.Body.String(), secret) {
		t.Fatal("swagger handler served file outside its dir")
	}
}

// Through the real mux wiring, traversal must not reach the handler either.
func TestWebUIViaMuxDoesNotTraverse(t *testing.T) {
	secret := setupSecretCwd(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/webui/", ServeWebUI())
	for _, raw := range []string{"/webui/" + strings.Repeat("..%2f", 8) + "secret.txt", "/webui/" + strings.Repeat("%2e%2e/", 8) + "secret.txt"} {
		r := httptest.NewRequest(http.MethodGet, raw, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("mux-wired handler leaked file for %q", raw)
		}
	}
}
