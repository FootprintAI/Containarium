package cluster

import (
	"errors"
	"fmt"
	"testing"
)

func boundsGroup(name string, min, max int32) NodeGroup {
	return NodeGroup{Name: name, Size: Size{CPU: "2", Memory: "8GB", Disk: "80GB"}, MinNodes: min, MaxNodes: max}
}

// groupsWithMaxes builds groups whose max_nodes are the given values.
func groupsWithMaxes(maxes ...int32) []NodeGroup {
	out := make([]NodeGroup, len(maxes))
	for i, m := range maxes {
		out[i] = boundsGroup(fmt.Sprintf("g%d", i), 0, m)
	}
	return out
}

func TestValidateNodeGroups_UpperBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		groups []NodeGroup
		want   error // nil = valid
	}{
		{"one group at the per-group limit", groupsWithMaxes(MaxNodesPerGroup), nil},
		{"one group over the per-group limit", groupsWithMaxes(MaxNodesPerGroup + 1), ErrNodeGroupTooLarge},
		{"a huge min/max", []NodeGroup{boundsGroup("a", 2000000000, 2000000000)}, ErrNodeGroupTooLarge},
		{"pool of exactly the total", groupsWithMaxes(1000, 1000, 1000, 1000, 1000), nil},
		{"pool one over the total", groupsWithMaxes(1000, 1000, 1000, 1000, 1000, 1), ErrNodePoolTooLarge},
		{"pool well over the total", groupsWithMaxes(1000, 1000, 1000, 1000, 1000, 1000), ErrNodePoolTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateNodeGroups(tc.groups)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func targets(groups []NodeGroup) []int32 {
	out := make([]int32, len(groups))
	for i, g := range groups {
		out[i] = g.EffectiveTarget()
	}
	return out
}

func TestBoundedGroups(t *testing.T) {
	t.Run("groups within the bounds are returned unchanged", func(t *testing.T) {
		in := []NodeGroup{boundsGroup("a", 2, 5), {Name: "b", MinNodes: 1, MaxNodes: 3, TargetNodes: 2}}
		out, clamped := BoundedGroups(in)
		if clamped {
			t.Error("clamped = true for groups within the bounds")
		}
		for i := range in {
			if out[i] != in[i] {
				t.Errorf("group %d = %+v, want %+v", i, out[i], in[i])
			}
		}
	})

	// #4547 review B2: six groups of min 1 / max 1000 ask for six nodes in
	// total. No group may lose its creation target to a budget spent on max.
	t.Run("six groups of min 1 max 1000 keep every target", func(t *testing.T) {
		var in []NodeGroup
		for i := 0; i < 6; i++ {
			in = append(in, boundsGroup(fmt.Sprintf("g%d", i), 1, 1000))
		}
		out, _ := BoundedGroups(in)
		for i, g := range out {
			if g.EffectiveTarget() != 1 || g.MinNodes != 1 || g.MaxNodes != 1000 {
				t.Errorf("group %d = min %d max %d target %d, want 1/1000/1", i, g.MinNodes, g.MaxNodes, g.EffectiveTarget())
			}
		}
	})

	t.Run("a group above the per-group limit is clamped to it", func(t *testing.T) {
		out, clamped := BoundedGroups([]NodeGroup{boundsGroup("a", 2000000000, 2000000000)})
		if !clamped {
			t.Error("clamped = false")
		}
		g := out[0]
		if g.MaxNodes != MaxNodesPerGroup || g.MinNodes != MaxNodesPerGroup || g.EffectiveTarget() != MaxNodesPerGroup {
			t.Errorf("got min %d max %d target %d, want all %d", g.MinNodes, g.MaxNodes, g.EffectiveTarget(), MaxNodesPerGroup)
		}
	})

	t.Run("pool targets over the total are cut without zeroing a group", func(t *testing.T) {
		var in []NodeGroup
		for i := 0; i < 6; i++ {
			in = append(in, boundsGroup(fmt.Sprintf("g%d", i), 1000, 1000))
		}
		out, clamped := BoundedGroups(in)
		if !clamped {
			t.Error("clamped = false")
		}
		var total int32
		for i, g := range out {
			tgt := g.EffectiveTarget()
			if tgt < 1 {
				t.Errorf("group %d zeroed", i)
			}
			if g.MinNodes > tgt || g.MaxNodes < tgt {
				t.Errorf("group %d: target %d outside [%d, %d]", i, tgt, g.MinNodes, g.MaxNodes)
			}
			total += tgt
		}
		if total != MaxNodesTotal {
			t.Errorf("total = %d, want %d (targets %v)", total, MaxNodesTotal, targets(out))
		}
	})

	t.Run("a group with a zero target stays zero and costs nothing", func(t *testing.T) {
		in := []NodeGroup{boundsGroup("idle", 0, 1000)}
		for i := 0; i < 5; i++ {
			in = append(in, boundsGroup(fmt.Sprintf("g%d", i), 1000, 1000))
		}
		out, _ := BoundedGroups(in)
		if got := targets(out); got[0] != 0 || got[1] != 1000 || got[5] != 1000 {
			t.Errorf("targets = %v, want [0 1000 1000 1000 1000 1000]", got)
		}
	})

	t.Run("the input is not modified", func(t *testing.T) {
		in := []NodeGroup{boundsGroup("a", 2000000000, 2000000000)}
		_, _ = BoundedGroups(in)
		if in[0].MaxNodes != 2000000000 {
			t.Error("BoundedGroups modified its input")
		}
	})
}
