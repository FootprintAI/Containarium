//go:build !windows

package boxexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/boxaccount"
)

func testEnv(t *testing.T, login string) Env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "box-accounts")
	if err := boxaccount.Write(dir, "alice", "alice-container"); err != nil {
		t.Fatal(err)
	}
	if err := boxaccount.Write(dir, "alice-container-bob", "alice-container"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return Env{
		RecordDir: dir,
		OwnerUID:  uint32(os.Getuid()), // #nosec G115 -- a uid
		SudoUID:   "1001",
		LoginOf:   func(uint32) (string, error) { return login, nil },
		Getenv:    func(string) string { return "" },
		Incus:     "/usr/bin/incus",
	}
}

func TestBuildReachesOnlyTheCallersRecordedBox(t *testing.T) {
	for _, login := range []string{"alice", "alice-container-bob"} {
		c, err := Build(testEnv(t, login), []string{"run", "-x --project other; id"})
		if err != nil {
			t.Fatalf("%s: %v", login, err)
		}
		want := []string{"incus", "exec", "alice-container", "--mode", "non-interactive", "--", "su", "-", login, "-c", "-x --project other; id"}
		if !slices.Equal(c.Argv, want) {
			t.Errorf("%s: argv = %q", login, c.Argv)
		}
	}
}

func TestBuildRefuses(t *testing.T) {
	cases := map[string]struct {
		login string
		args  []string
		edit  func(t *testing.T, e *Env)
	}{
		"no args":           {login: "alice"},
		"box name argument": {login: "alice", args: []string{"shell", "victim-container"}},
		"status with flag":  {login: "alice", args: []string{"status", "--show-log"}},
		"run with two args": {login: "alice", args: []string{"run", "id", "victim-container"}},
		"unknown verb":      {login: "alice", args: []string{"exec"}},
		"no record":         {login: "victim-container-x", args: []string{"shell"}},
		"path as login":     {login: "../x", args: []string{"shell"}},
		"option as login": {login: "-x", args: []string{"shell"}, edit: func(t *testing.T, e *Env) {
			if err := os.WriteFile(filepath.Join(e.RecordDir, "-x"), []byte("alice-container\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"root caller":        {login: "alice", args: []string{"shell"}, edit: func(_ *testing.T, e *Env) { e.SudoUID = "0" }},
		"not through sudo":   {login: "alice", args: []string{"shell"}, edit: func(_ *testing.T, e *Env) { e.SudoUID = "" }},
		"wrong record owner": {login: "alice", args: []string{"shell"}, edit: func(_ *testing.T, e *Env) { e.OwnerUID++ }},
		"writable record": {login: "alice", args: []string{"shell"}, edit: func(t *testing.T, e *Env) {
			if err := os.Chmod(filepath.Join(e.RecordDir, "alice"), 0o666); err != nil {
				t.Fatal(err)
			}
		}},
		"writable directory": {login: "alice", args: []string{"shell"}, edit: func(t *testing.T, e *Env) {
			if err := os.Chmod(e.RecordDir, 0o777); err != nil {
				t.Fatal(err)
			}
		}},
		"symlinked record": {login: "mallory", args: []string{"shell"}, edit: func(t *testing.T, e *Env) {
			if err := os.Symlink(filepath.Join(e.RecordDir, "alice"), filepath.Join(e.RecordDir, "mallory")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := testEnv(t, tc.login)
			if tc.edit != nil {
				tc.edit(t, &e)
			}
			if c, err := Build(e, tc.args); err == nil {
				t.Fatalf("accepted: %q", c.Argv)
			}
		})
	}
}

func TestBuildPassesOnlyListedEnvironment(t *testing.T) {
	e := testEnv(t, "alice")
	e.Getenv = func(k string) string { return "v-" + k }
	c, err := Build(e, []string{"shell"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.Env, " ")
	if got != "HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin TERM=v-TERM LANG=v-LANG LC_ALL=v-LC_ALL" {
		t.Errorf("env = %q", got)
	}
}
