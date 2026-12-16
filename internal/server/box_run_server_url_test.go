package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBoxRunServerURL(t *testing.T) {
	ok := []string{"", "https://cloud.example.com", "https://cloud.example.com:8443/base", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"}
	bad := []string{
		"http://cloud.example.com", "ftp://cloud.example.com", "cloud.example.com", "https://", "https://u:p@cloud.example.com",
		"https://cloud.example.com?x=1", "https://cloud.example.com#f", "https://cloud.example.com/a b", "https://cloud.example.com/\n",
		"https://cloud.example.com/" + strings.Repeat("a", boxRunServerURLMaxBytes),
	}
	for _, s := range ok {
		if err := validateBoxRunServerURL(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := validateBoxRunServerURL(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// The run's shell exports the server URL the request named, so the hook's
// flush and the run-end flush both see it; a run without one exports nothing.
func TestBoxRunSpawnInner_ExportsTheServerURL(t *testing.T) {
	for _, tc := range []struct{ url, want string }{
		{"https://cloud.example.com", "url=https://cloud.example.com"},
		{"", "url="},
	} {
		root := t.TempDir()
		out := filepath.Join(root, "out")
		dir := filepath.Join(root, "run")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sp := boxRunSpawn{dir: dir, name: "r1", home: root, serverURL: tc.url,
			command: "printf 'url=%s' \"$CONTAINARIUM_SERVER_URL\" > " + shellSingleQuote(out)}
		if b, err := exec.Command("env", "-u", "CONTAINARIUM_SERVER_URL", "sh", "-c", boxRunSpawnInner(sp)).CombinedOutput(); err != nil {
			t.Fatalf("run shell failed: %v\n%s", err, b)
		}
		got, err := os.ReadFile(out) // #nosec G304 -- the test's own temp file
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("server_url %q: run saw %q, want %q", tc.url, got, tc.want)
		}
	}
}
