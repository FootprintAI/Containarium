package server_test

import (
	"os"
	"testing"

	"github.com/footprintai/containarium/internal/cmd"
	"github.com/footprintai/containarium/internal/server"
)

// #4803: prune names the backend a box was listed on, and a Kubernetes daemon
// must take the one it lists. This runs the real command against a real daemon.
func TestPrune_DeletesABoxOnAKubernetesDaemon(t *testing.T) {
	url, boxesLeft := server.KubernetesDaemon(t)
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	os.Args = []string{"containarium", "prune", "--name-contains", "alice", "--yes", "--http", "--server", url, "--token", "tok"}
	if err := cmd.Execute(); err != nil {
		t.Errorf("prune: %v", err)
	}
	if n := boxesLeft(); n != 0 {
		t.Errorf("%d boxes left, want none", n)
	}
}
