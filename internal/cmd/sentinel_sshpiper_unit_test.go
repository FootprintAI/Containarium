//go:build !windows && !containarium_client

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepairSshpiperUnit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshpiper.service")
	stale := "[Service]\nExecStart=/usr/local/bin/sshpiperd \\\n  -p 22 \\\n  plugin\n"
	if err := os.WriteFile(path, []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}

	changed, err := repairSshpiperUnit(path)
	if err != nil || !changed {
		t.Fatalf("first repair: changed=%v err=%v", changed, err)
	}
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "--login-grace-time 90s") {
		t.Fatalf("flag not written:\n%s", got)
	}

	changed, err = repairSshpiperUnit(path)
	if err != nil || changed {
		t.Fatalf("second repair must be a no-op: changed=%v err=%v", changed, err)
	}

	if _, err := repairSshpiperUnit(filepath.Join(t.TempDir(), "absent.service")); err == nil {
		t.Fatal("missing unit file must be an error")
	}
}
