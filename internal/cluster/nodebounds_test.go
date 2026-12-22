package cluster

import "testing"

func TestValidateNodeGroups_UpperBounds(t *testing.T) {
	g := func(name string, min, max int32) NodeGroup {
		return NodeGroup{Name: name, Size: Size{CPU: "2", Memory: "8GB", Disk: "80GB"}, MinNodes: min, MaxNodes: max}
	}
	if err := ValidateNodeGroups([]NodeGroup{g("a", 1, MaxNodesPerGroup)}); err != nil {
		t.Fatalf("a group at the per-group limit is valid: %v", err)
	}
	if err := ValidateNodeGroups([]NodeGroup{g("a", 0, MaxNodesPerGroup+1)}); err == nil {
		t.Error("max_nodes above the per-group limit must be rejected")
	}
	if err := ValidateNodeGroups([]NodeGroup{g("a", 2000000000, 2000000000)}); err == nil {
		t.Error("a huge min/max must be rejected")
	}
	var many []NodeGroup
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		many = append(many, g(n, 0, MaxNodesPerGroup))
	}
	if err := ValidateNodeGroups(many); err == nil {
		t.Error("a pool above the total limit must be rejected")
	}
}
