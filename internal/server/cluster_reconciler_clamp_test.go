//go:build !containarium_client

package server

import (
	"context"
	"fmt"
	"testing"

	clusterstore "github.com/footprintai/containarium/internal/cluster"
	capb "github.com/footprintai/containarium/pkg/pb/thirdparty/externalgrpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDesiredFrom_ClampsStoredNodeCounts(t *testing.T) {
	c := &clusterstore.Cluster{Owner: "o", Name: "c", NodeGroups: []clusterstore.NodeGroup{
		{Name: "a", MinNodes: 2000000000, MaxNodes: 2000000000},
		{Name: "b", MinNodes: 1, MaxNodes: 2000000000},
	}}
	d := desiredFrom(c)
	if got := d.Groups[0]; got.Min != clusterstore.MaxNodesPerGroup || got.Max != clusterstore.MaxNodesPerGroup {
		t.Errorf("group a: min=%d max=%d, want both %d", got.Min, got.Max, clusterstore.MaxNodesPerGroup)
	}
	if got := d.Groups[1]; got.Min != 1 || got.Max != clusterstore.MaxNodesPerGroup {
		t.Errorf("group b: min=%d max=%d, want 1 and %d", got.Min, got.Max, clusterstore.MaxNodesPerGroup)
	}
}

// #4547 review B2: six stored groups of min 1 / max 1000 ask for six workers.
// The clamp must not spend the pool total on max and zero the sixth group.
func TestDesiredFrom_SixGroupsKeepTheirCreationTarget(t *testing.T) {
	c := &clusterstore.Cluster{Owner: "o", Name: "c"}
	for i := 0; i < 6; i++ {
		c.NodeGroups = append(c.NodeGroups, clusterstore.NodeGroup{Name: fmt.Sprintf("g%d", i), MinNodes: 1, MaxNodes: 1000})
	}
	for _, g := range desiredFrom(c).Groups {
		if g.Min != 1 || g.Max != 1000 {
			t.Errorf("group %s: min=%d max=%d, want 1 and 1000", g.Name, g.Min, g.Max)
		}
	}
}

func TestDesiredFrom_LeavesNormalCountsAlone(t *testing.T) {
	c := &clusterstore.Cluster{Owner: "o", Name: "c", NodeGroups: []clusterstore.NodeGroup{{Name: "a", MinNodes: 2, MaxNodes: 5}}}
	g := desiredFrom(c).Groups[0]
	if g.Min != 2 || g.Max != 5 {
		t.Errorf("min=%d max=%d, want 2 and 5", g.Min, g.Max)
	}
}

// The readiness count uses the same clamped groups as the plan, so a clamped
// record can become READY.
func TestExpectedNodes_UsesClampedGroups(t *testing.T) {
	c := &clusterstore.Cluster{Owner: "o", Name: "c", NodeGroups: []clusterstore.NodeGroup{
		{Name: "a", MinNodes: 2000000000, MaxNodes: 2000000000},
		{Name: "b", MinNodes: 2, MaxNodes: 5},
	}}
	if got, want := expectedNodes(c), 1+clusterstore.MaxNodesPerGroup+2; got != want {
		t.Errorf("expectedNodes = %d, want %d", got, want)
	}
}

// A clamped record is logged once, not on every reconcile pass.
func TestClampWarning_OncePerRecord(t *testing.T) {
	c := &clusterstore.Cluster{ID: "id-warn-once", Owner: "o", Name: "warn-once", NodeGroups: []clusterstore.NodeGroup{
		{Name: "a", MinNodes: 1, MaxNodes: 2000000000},
	}}
	if !noteClamped(c) {
		t.Fatal("first clamp of a record must be logged")
	}
	if noteClamped(c) {
		t.Fatal("the same record must not be logged twice")
	}
	c.NodeGroups[0].TargetNodes = 5 // the autoscaler moving the target is the same record
	if noteClamped(c) {
		t.Fatal("a record whose target moved must not be logged again")
	}
	other := &clusterstore.Cluster{ID: "id-warn-other", Owner: "o", Name: "warn-other"}
	if !noteClamped(other) {
		t.Fatal("another record is logged on its own")
	}
}

// The autoscaler provider reports and grants only what the reconciler will
// build for a clamped record.
func TestCAProvider_ReportsAndGrantsTheClampedBounds(t *testing.T) {
	client, srv, _, _ := caRig(t)
	ctx := context.Background()
	mustCreate(t, srv, tenantCtx("alice"), "demo")
	demo, err := srv.Store().Get(ctx, "alice", "demo")
	if err != nil {
		t.Fatal(err)
	}
	size := demo.NodeGroups[0].Size

	// A record stored before the bounds: one oversized group.
	if err := srv.Store().UpdateNodeGroups(ctx, "alice", "demo", []clusterstore.NodeGroup{
		{Name: "huge", Size: size, MinNodes: 2000000000, MaxNodes: 2000000000},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := client.NodeGroups(caCtx(t, srv, "alice", "demo"), &capb.NodeGroupsRequest{})
	if err != nil {
		t.Fatalf("NodeGroups: %v", err)
	}
	if g := resp.NodeGroups[0]; g.MinSize != clusterstore.MaxNodesPerGroup || g.MaxSize != clusterstore.MaxNodesPerGroup {
		t.Fatalf("huge group = min %d max %d, want both %d", g.MinSize, g.MaxSize, clusterstore.MaxNodesPerGroup)
	}
	ts, err := client.NodeGroupTargetSize(caCtx(t, srv, "alice", "demo"), &capb.NodeGroupTargetSizeRequest{Id: "alice/demo/huge"})
	if err != nil || ts.TargetSize != clusterstore.MaxNodesPerGroup {
		t.Fatalf("TargetSize = %v, %v; want %d", ts, err, clusterstore.MaxNodesPerGroup)
	}

	// Pool total: five full groups plus one more. A target the pool clamp
	// would cut back is refused, not granted.
	var groups []clusterstore.NodeGroup
	for i := 0; i < 5; i++ {
		groups = append(groups, clusterstore.NodeGroup{Name: fmt.Sprintf("g%d", i), Size: size, MinNodes: 1000, MaxNodes: 1000})
	}
	groups = append(groups, clusterstore.NodeGroup{Name: "extra", Size: size, MinNodes: 0, MaxNodes: 1000})
	if err := srv.Store().UpdateNodeGroups(ctx, "alice", "demo", groups); err != nil {
		t.Fatal(err)
	}
	_, err = client.NodeGroupIncreaseSize(caCtx(t, srv, "alice", "demo"), &capb.NodeGroupIncreaseSizeRequest{Id: "alice/demo/extra", Delta: 1})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("IncreaseSize past the pool total = %v, want ResourceExhausted", err)
	}
}
