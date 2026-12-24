package submit

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
)

// The settings must hold the real git binary to the pinned address and keep it
// from following a redirect.
func TestGitEgressSettingsWithRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	var first, second int
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { second++ }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first++
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	remote := "http://pinned.invalid:" + port + "/a/b.git"

	p := &ExecGitPusher{Egress: func(context.Context, string) ([]GitConfig, error) {
		return []GitConfig{{Key: "http.followRedirects", Value: "false"},
			{Key: "http.curloptResolve", Value: "pinned.invalid:" + port + ":127.0.0.1"}}, nil
	}}
	env, err := p.gated(context.Background(), hardenedEnv(t.TempDir(), "x"), remote)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, err := realGitRun(context.Background(), env, []string{"ls-remote", remote})
	if err == nil || first == 0 || second != 0 {
		t.Fatalf("err=%v pinned=%d redirected=%d stderr=%s", err, first, second, stderr)
	}
}
