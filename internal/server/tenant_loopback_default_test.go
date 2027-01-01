//go:build !containarium_client

package server

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/hostharden"
	"github.com/footprintai/containarium/pkg/core/box"
)

type kindOnlyBackend struct {
	box.BoxBackend
	kind box.BackendKind
}

func (b kindOnlyBackend) Kind() box.BackendKind { return b.kind }

// The daemon applies the block when it is root on Linux and manages host
// accounts, and in no other case.
func TestStartTenantLoopbackDefault_Decision(t *testing.T) {
	lxc := &ContainerServer{boxBackend: kindOnlyBackend{kind: box.KindLXC}}
	k8s := &ContainerServer{boxBackend: kindOnlyBackend{kind: box.KindK8s}}
	for name, tc := range map[string]struct {
		cs   *ContainerServer
		goos string
		euid int
		want bool
	}{
		"root on linux, lxc":  {cs: lxc, goos: "linux", want: true},
		"kubernetes":          {cs: k8s, goos: "linux"},
		"not root":            {cs: lxc, goos: "linux", euid: 1000},
		"not linux":           {cs: lxc, goos: "darwin"},
		"no container server": {goos: "linux"},
	} {
		t.Run(name, func(t *testing.T) {
			var bins []string
			<-(&DualServer{containerServer: tc.cs}).startTenantLoopbackDefault(tenantBlockStart{
				goos: tc.goos, euid: tc.euid,
				executable: func() (string, error) { return "/opt/containariumd", nil },
				apply: func(bin string) (hostharden.DefaultBlockResult, error) {
					bins = append(bins, bin)
					return hostharden.DefaultBlockResult{}, nil
				},
			})
			if got := len(bins) == 1 && bins[0] == "/opt/containariumd"; got != tc.want || len(bins) > 1 {
				t.Fatalf("applied with %v, want applied = %v", bins, tc.want)
			}
		})
	}
}

// Start cannot run in a unit test, so the call is checked over the AST (see
// dual_server_wiring_test.go). A reference that is not a call does not count.
func TestStart_AppliesTenantLoopbackDefault(t *testing.T) {
	calls := dualServerFuncCalls(t, "Start")
	for _, want := range []string{"startTenantLoopbackDefault", "hostTenantBlockStart"} {
		if indexOfCall(calls, want) < 0 {
			t.Errorf("Start no longer calls %s: the tenant block would not be on by default", want)
		}
	}
}

// The log never claims more than what was done.
func TestTenantBlockStart_Log(t *testing.T) {
	note := hostharden.Detail{Kind: hostharden.DetailNote, Text: "IPv6 is off on lo"}
	for name, tc := range map[string]struct {
		res     hostharden.DefaultBlockResult
		err     error
		want    []string
		notWant string
	}{
		"applied with a coverage note": {
			res:  hostharden.DefaultBlockResult{BlockResult: hostharden.BlockResult{Details: []hostharden.Detail{note}}},
			want: []string{"note: IPv6 is off on lo", "applied: ", "except where a note above"},
		},
		"failed":              {err: errors.New("lock held"), want: []string{"WARNING", "lock held"}, notWant: "applied: "},
		"opted out":           {res: hostharden.DefaultBlockResult{OptedOut: true}, want: []string{"opted out", "--disable"}, notWant: "WARNING"},
		"opt-out undo failed": {res: hostharden.DefaultBlockResult{OptedOut: true}, err: errors.New("lock held"), want: []string{"WARNING", "lock held"}, notWant: "not applied"},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			old := log.Writer()
			log.SetOutput(&buf)
			defer log.SetOutput(old)
			tenantBlockStart{
				executable: func() (string, error) { return "/x", nil },
				apply:      func(string) (hostharden.DefaultBlockResult, error) { return tc.res, tc.err },
			}.applyAndLog()
			for _, w := range tc.want {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("log lacks %q:\n%s", w, buf.String())
				}
			}
			if tc.notWant != "" && strings.Contains(buf.String(), tc.notWant) {
				t.Errorf("log has %q:\n%s", tc.notWant, buf.String())
			}
		})
	}
}
