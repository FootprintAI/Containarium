package cmd

import (
	"sort"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestRunPrune_UnreportedProtection: a daemon that does not set
// delete_policy_reported may list another backend's protected box as
// unprotected, so prune must leave such boxes alone and say so (#4876). Only
// boxes on the daemon's own backend are still trusted.
func TestRunPrune_UnreportedProtection(t *testing.T) {
	box := func(name, backend string, reported bool) *pb.Container {
		return &pb.Container{Name: name + "-container", Username: name, BackendId: backend,
			State: pb.ContainerState_CONTAINER_STATE_STOPPED, DeletePolicyReported: reported}
	}
	olderDaemon := []*pb.Container{box("lone", "", false), box("own", "hub", false), box("far", "peer-1", false)}

	cases := []struct {
		name        string
		daemon      func() *pruneDaemon
		dryRun      bool
		wantDeleted string
		wantSkipped []string
	}{
		{
			name:        "older daemon: another backend's box is skipped",
			daemon:      func() *pruneDaemon { return &pruneDaemon{boxes: olderDaemon, ownBackend: "hub"} },
			wantDeleted: "lone,own",
			wantSkipped: []string{"far", "peer-1"},
		},
		{
			name: "older daemon that will not name its backend: only boxes without one",
			daemon: func() *pruneDaemon {
				return &pruneDaemon{boxes: olderDaemon, backendsErr: status.Error(codes.PermissionDenied, "admin only")}
			},
			wantDeleted: "lone",
			wantSkipped: []string{"own", "far", "admin only"},
		},
		{
			name:        "older daemon: dry-run lists the skip too",
			daemon:      func() *pruneDaemon { return &pruneDaemon{boxes: olderDaemon, ownBackend: "hub"} },
			dryRun:      true,
			wantSkipped: []string{"far", "peer-1"},
		},
		{
			name: "daemon reports protection: every backend is pruned",
			daemon: func() *pruneDaemon {
				return &pruneDaemon{boxes: []*pb.Container{box("own", "hub", true), box("far", "peer-1", true)}}
			},
			wantDeleted: "far,own",
		},
		{
			name: "daemon cannot vouch for a relayed box",
			daemon: func() *pruneDaemon {
				return &pruneDaemon{ownBackend: "hub", boxes: []*pb.Container{box("own", "hub", true), box("relayed", "peer-1", false)}}
			},
			wantDeleted: "own",
			wantSkipped: []string{"relayed", "peer-1"},
		},
	}

	for transport, serve := range pruneTransports() {
		for _, tc := range cases {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				restorePruneGlobals(t)
				d := tc.daemon()
				serve(t, d)
				pruneState, pruneYes, pruneDryRun = "stopped", true, tc.dryRun

				out := captureStdout(t, func() {
					if err := runPrune(nil, nil); err != nil {
						t.Errorf("runPrune: %v", err)
					}
				})

				d.mu.Lock()
				defer d.mu.Unlock()
				sort.Strings(d.deleted)
				if got := strings.Join(d.deleted, ","); got != tc.wantDeleted {
					t.Errorf("deleted %q, want %q\n%s", got, tc.wantDeleted, out)
				}
				if len(tc.wantSkipped) == 0 {
					if strings.Contains(out, "Skipped") {
						t.Errorf("output reports a skip, want none:\n%s", out)
					}
					return
				}
				_, skipped, found := strings.Cut(out, "Skipped")
				if !found {
					t.Fatalf("output reports no skip:\n%s", out)
				}
				// Upgrading does not make a relayed box prunable from here.
				for _, want := range append(tc.wantSkipped, "delete protection", "relays from another backend is always skipped") {
					if !strings.Contains(skipped, want) {
						t.Errorf("skip report lacks %q:\n%s", want, out)
					}
				}
			})
		}
	}
}
