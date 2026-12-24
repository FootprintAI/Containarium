//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/container"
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

// S12: the startup recovery logs why each account could not be created, so a
// legacy owner's pointer to `containariumd audit names` reaches the log. The
// login and the reason are tenant strings, logged with %q.
func TestLogOwnerSyncResult_LogsFailReasons(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	logOwnerSyncResult(container.OwnerSyncResult{
		Failed:      []string{"x-container-y", logQuoteHostile},
		FailReasons: map[string]string{"x-container-y": "see `containariumd audit names`", logQuoteHostile: logQuoteHostile},
	})
	out := buf.String()
	if !strings.Contains(out, `"x-container-y": "see `+"`containariumd audit names`"+`"`) {
		t.Errorf("log does not carry the reason for x-container-y: %q", out)
	}
	if strings.ContainsAny(out, "\x1b\r") || strings.Contains(out, "\n[forged]") {
		t.Errorf("a tenant string was logged unquoted: %q", out)
	}
}
