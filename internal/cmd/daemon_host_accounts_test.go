//go:build !windows && !containarium_client

package cmd

import (
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/server"
)

// The daemon narrows tenant sudo entries at start (#4544), before the
// account recovery, on the LXC runtime only.
func TestDaemonStartHostAccounts(t *testing.T) {
	for _, tt := range []struct {
		runtime string
		want    bool
	}{
		{server.RuntimeLXC, true},
		{server.RuntimeK8s, false},
	} {
		t.Run(tt.runtime, func(t *testing.T) {
			narrowed, recovered := false, make(chan struct{}, 1)
			prevN, prevR := narrowTenantSudoersFn, recoverJumpServerAccountsFn
			narrowTenantSudoersFn = func() { narrowed = true }
			recoverJumpServerAccountsFn = func() {
				if !narrowed {
					t.Error("account recovery started before the sudoers pass")
				}
				recovered <- struct{}{}
			}
			t.Cleanup(func() { narrowTenantSudoersFn, recoverJumpServerAccountsFn = prevN, prevR })

			startHostAccounts(tt.runtime)
			if narrowed != tt.want {
				t.Errorf("sudoers pass ran = %v, want %v", narrowed, tt.want)
			}
			if tt.want {
				select {
				case <-recovered:
				case <-time.After(5 * time.Second):
					t.Error("account recovery not started")
				}
			}
		})
	}
}
