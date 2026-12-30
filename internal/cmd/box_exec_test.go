//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/pkg/core/boxaccount"
)

// Root persistent flags must not be parsed on this path.
func TestBoxExecParsesNoFlags(t *testing.T) {
	t.Chdir(t.TempDir()) // the helper moves to /; restore it for later tests
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"box-exec", "version"})
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetArgs(nil) })
	if err := rootCmd.Execute(); err != nil || out.String() != "1\n" {
		t.Fatalf("version = %q, %v", out.String(), err)
	}
	before := serverAddr
	rootCmd.SetArgs([]string{"box-exec", "--server", "attacker:1", "shell"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("flags before the verb were accepted")
	}
	if serverAddr != before {
		t.Fatalf("--server was parsed: %q", serverAddr)
	}
}

// The root command's set-up reads a credentials file and the environment; it
// must not run for a command an unprivileged login invokes as root.
func TestBoxExecSkipsRootSetup(t *testing.T) {
	var out bytes.Buffer
	before := explicitServerAddr
	explicitServerAddr = "untouched"
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"box-exec", "version"})
	t.Cleanup(func() { explicitServerAddr = before; rootCmd.SetOut(nil); rootCmd.SetArgs(nil) })
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if explicitServerAddr != "untouched" {
		t.Fatal("the root PersistentPreRunE ran")
	}
}

func TestBoxExecTrustsOnlyRootOwnedRecords(t *testing.T) {
	env := boxExecEnv("/usr/bin/incus")
	if env.OwnerUID != 0 || env.RecordDir != boxaccount.Dir {
		t.Fatalf("owner=%d dir=%q", env.OwnerUID, env.RecordDir)
	}
}

func TestRootIncusPathIgnoresPATH(t *testing.T) {
	for _, p := range incusCandidates {
		if !filepath.IsAbs(p) {
			t.Errorf("candidate %q is not absolute", p)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte("#!/bin/sh\n"), 0o700); err != nil { // #nosec G306 -- test stub
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	old := incusCandidates
	t.Cleanup(func() { incusCandidates = old })
	incusCandidates = []string{filepath.Join(dir, "absent")}
	if got, err := rootIncusPath(); err == nil {
		t.Fatalf("found %q through PATH", got)
	}
}

// The helper leaves the caller's directory before it does anything.
func TestBoxExecStartsInRoot(t *testing.T) {
	t.Chdir(t.TempDir())
	old := incusCandidates
	t.Cleanup(func() { incusCandidates = old })
	incusCandidates = nil // stop before anything is executed
	if err := runBoxExec(boxExecCmd, []string{"shell"}); err == nil {
		t.Fatal("expected an error")
	}
	if wd, err := os.Getwd(); err != nil || wd != "/" {
		t.Fatalf("cwd = %q, %v", wd, err)
	}
}
