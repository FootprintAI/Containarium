//go:build !containarium_client

package server

import (
	"testing"

	clusterstore "github.com/footprintai/containarium/internal/cluster"
)

func TestDesiredFrom_ClampsStoredNodeCounts(t *testing.T) {
	c := &clusterstore.Cluster{Owner: "o", Name: "c", NodeGroups: []clusterstore.NodeGroup{
		{Name: "a", MinNodes: 2000000000, MaxNodes: 2000000000},
		{Name: "b", MinNodes: 1, MaxNodes: 2000000000},
	}}
	d := desiredFrom(c)
	total := 0
	for _, g := range d.Groups {
		if g.Max > clusterstore.MaxNodesPerGroup || g.Min > g.Max {
			t.Errorf("group %s not clamped: min=%d max=%d", g.Name, g.Min, g.Max)
		}
		total += g.Max
	}
	if total > clusterstore.MaxNodesTotal {
		t.Errorf("pool total %d exceeds %d", total, clusterstore.MaxNodesTotal)
	}
}

func TestDesiredFrom_LeavesNormalCountsAlone(t *testing.T) {
	c := &clusterstore.Cluster{Owner: "o", Name: "c", NodeGroups: []clusterstore.NodeGroup{{Name: "a", MinNodes: 2, MaxNodes: 5}}}
	g := desiredFrom(c).Groups[0]
	if g.Min != 2 || g.Max != 5 {
		t.Errorf("min=%d max=%d, want 2 and 5", g.Min, g.Max)
	}
}
