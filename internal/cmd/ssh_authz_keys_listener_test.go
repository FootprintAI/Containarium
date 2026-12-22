//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/internal/egressproxy"
)

// fakeProc writes a /proc/net/tcp with one loopback listener on port owned by uid.
func fakeProc(t *testing.T, port, uid int) egressproxy.LoopbackOwner {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	row := fmt.Sprintf("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 4242 1 0000000000000000 100 0 0 10 0\n", port, uid)
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(row), 0o644); err != nil {
		t.Fatal(err)
	}
	return egressproxy.LoopbackOwner{ProcRoot: root}
}

func TestVerifyDaemonListener(t *testing.T) {
	const url = "http://127.0.0.1:8080"
	if err := verifyDaemonListener(fakeProc(t, 8080, 0), url, 0); err != nil {
		t.Errorf("daemon-owned listener refused: %v", err)
	}
	if err := verifyDaemonListener(fakeProc(t, 8080, 1001), url, 0); err == nil {
		t.Error("a listener owned by a tenant account must be refused")
	}
	if err := verifyDaemonListener(fakeProc(t, 9999, 0), url, 0); err == nil {
		t.Error("no listener on the port must be refused")
	}
	if err := verifyDaemonListener(fakeProc(t, 8080, 1001), url, -1); err != nil {
		t.Errorf("check disabled with -1 still refused: %v", err)
	}
	if err := verifyDaemonListener(fakeProc(t, 8080, 1001), "https://daemon.example.com:8080", 0); err != nil {
		t.Errorf("a non-loopback URL is not checked: %v", err)
	}
}
