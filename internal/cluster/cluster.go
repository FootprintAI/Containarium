// Package cluster holds the record types, validation, and persistence for
// managed Kubernetes clusters (#1413) — a platform-operated k3s control
// plane plus worker VMs in typed size classes.
//
// Design: docs/architecture/managed-k8s-clusters.md. This package owns the
// store-shaped state; VM provisioning and reconciliation live in
// pkg/core/cluster (#1414) and only communicate with this package through
// the Store interface.
package cluster

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

var (
	// ErrNotFound is returned when a cluster (or node) does not exist.
	ErrNotFound = errors.New("cluster not found")
	// ErrAlreadyExists is returned when creating a cluster whose
	// (owner, name) is already taken.
	ErrAlreadyExists = errors.New("cluster already exists")
)

// State is a cluster's lifecycle state. Mirrors pb.ClusterState; the
// string form is what the store persists.
type State string

const (
	StateProvisioning State = "provisioning"
	StateReady        State = "ready"
	StateDegraded     State = "degraded"
	StateDeleting     State = "deleting"
	StateError        State = "error"
)

// EventKind categorizes scale-history entries. Mirrors pb.ScaleEventKind.
type EventKind string

const (
	EventScaleUp      EventKind = "scale_up"
	EventScaleDown    EventKind = "scale_down"
	EventRefused      EventKind = "refused"
	EventNodeReplaced EventKind = "node_replaced"
)

// Node roles as persisted on node rows.
const (
	RoleControlPlane = "control-plane"
	RoleWorker       = "worker"
)

// Isolation is a cluster's node isolation class — the boundary that
// contains a tenant kernel exploit. Mirrors pb.NodeIsolation; the
// string form is what the store persists.
//
// Design: docs/architecture/cluster-container-node-pools.md.
type Isolation string

const (
	// IsolationVM gives every node its own kernel (Incus VM). The
	// default, and the only class safe on a shared multi-tenant host.
	IsolationVM Isolation = "vm"
	// IsolationContainer runs nodes as Incus system containers sharing
	// the host kernel — operator-gated, single-trust-domain hosts only.
	IsolationContainer Isolation = "container"
)

// OrDefault resolves an unset class to the strong one. The weaker
// class is only ever reached by an explicit request; omitting the
// field can never downgrade a boundary.
func (i Isolation) OrDefault() Isolation {
	if i == "" {
		return IsolationVM
	}
	return i
}

// NodeState is a node's coarse lifecycle state. Mirrors
// pb.ClusterNodeState; typed so the reconciler cannot persist a value
// the API cannot express.
type NodeState string

const (
	NodeStateProvisioning NodeState = "provisioning"
	NodeStateReady        NodeState = "ready"
	NodeStateDraining     NodeState = "draining"
)

// Size is a node VM size in the house resource-limit format
// (cpu "4", memory "8GB", disk "80GB"). GPU fields are deliberately
// absent: GPU node pools are a later phase and requests carrying them
// are rejected at the API boundary.
type Size struct {
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
	Disk   string `json:"disk"`
}

// NodeGroup is a typed worker size class with autoscale bounds.
type NodeGroup struct {
	Name     string `json:"name"`
	Size     Size   `json:"size"`
	MinNodes int32  `json:"min_nodes"`
	MaxNodes int32  `json:"max_nodes"`
	// TargetNodes is the autoscaler-owned desired size (#1415): the
	// CA provider raises/lowers it and the reconciler converges to
	// it. Zero/unset means "no autoscaler decision yet" — the
	// effective target is then MinNodes. Never persisted below
	// MinNodes or above MaxNodes.
	TargetNodes int32 `json:"target_nodes,omitempty"`
}

// EffectiveTarget is the node count the reconciler converges the group
// to: the autoscaler's target clamped into [MinNodes, MaxNodes].
func (g NodeGroup) EffectiveTarget() int32 {
	t := g.TargetNodes
	if t < g.MinNodes {
		t = g.MinNodes
	}
	if t > g.MaxNodes {
		t = g.MaxNodes
	}
	return t
}

// Cluster is the persisted record of a managed cluster.
type Cluster struct {
	ID          string
	Owner       string
	Name        string
	State       State
	StateReason string
	K3sVersion  string
	APIEndpoint string
	NodeGroups  []NodeGroup
	// NodeIsolation is the cluster's isolation class, fixed at create
	// and never rewritten. Stores resolve an unset value to
	// IsolationVM, so a read never has to guess.
	NodeIsolation Isolation
	// CAIDBound is true once the cluster's autoscaler credential carries its
	// immutable id (#3689). Until then the cluster is on the legacy name-only
	// subject, and the re-mint pass moves it over.
	CAIDBound bool
	// CADeployGen is the autoscaler bootstrap generation the cluster was last
	// deployed with. Below CADeployGeneration, the deploy predates the restart
	// on credential change (#3718/#3719), so the running autoscaler may still
	// hold an old credential, and the cluster is re-deployed once (#3720).
	CADeployGen int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Node is one VM belonging to a cluster.
type Node struct {
	Owner     string
	Cluster   string
	VMName    string
	Role      string
	Group     string
	State     NodeState
	CreatedAt time.Time
}

// Event is one entry in a cluster's scale history.
type Event struct {
	At     time.Time
	Kind   EventKind
	Group  string
	Reason string
}

// DefaultNodeGroups are the platform's preset size classes. The
// autoscaler advertises one node group per class and picks the class
// whose template fits pending pods; presets exist so `cluster create`
// works with no size flags at all.
func DefaultNodeGroups() []NodeGroup {
	return []NodeGroup{
		{Name: "small", Size: Size{CPU: "2", Memory: "4GB", Disk: "40GB"}, MinNodes: 1, MaxNodes: 3},
		{Name: "medium", Size: Size{CPU: "4", Memory: "8GB", Disk: "80GB"}, MinNodes: 0, MaxNodes: 2},
		{Name: "large", Size: Size{CPU: "8", Memory: "16GB", Disk: "160GB"}, MinNodes: 0, MaxNodes: 1},
	}
}

// nameRE is DNS-label syntax capped at 20 chars: the VM naming scheme
// `<tenant>-k8s-<cluster>-<group>-<n>` has to stay inside Incus's
// 63-char instance-name limit with room for the tenant's own name.
var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,18}[a-z0-9])?$`)

// sizeRE matches the house memory/disk format ("4GB", "512MB", "1TB").
var sizeRE = regexp.MustCompile(`^[1-9][0-9]*(MB|GB|TB)$`)

// ValidateName checks cluster (and group) name syntax.
func ValidateName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid name %q: must be a lowercase DNS label of at most 20 characters", name)
	}
	return nil
}

// MaxNodesPerGroup and MaxNodesTotal bound a node-group request, so one request
// cannot make the reconciler plan an unbounded number of actions.
// ValidateNodeGroups refuses max_nodes above MaxNodesPerGroup in one group, or
// a sum of max_nodes above MaxNodesTotal; BoundedGroups clamps a record stored
// before the bounds existed.
const (
	MaxNodesPerGroup = 1000
	MaxNodesTotal    = 5000
)

// Errors ValidateNodeGroups wraps when a request is over the node bounds.
var (
	ErrNodeGroupTooLarge = errors.New("node group max_nodes is over the per-group limit")
	ErrNodePoolTooLarge  = errors.New("node pool max_nodes is over the total limit")
)

// BoundedGroups returns the node groups the platform acts on for a stored
// record: a copy of groups clamped to the node bounds, and whether anything
// was clamped. A record written before the bounds existed can hold values far
// above them; the reconciler, the readiness count and the autoscaler provider
// all read through this one function so they agree on what the cluster is.
//
// Per group, max_nodes is cut to MaxNodesPerGroup and min_nodes to the result.
// Then, if the groups' effective targets (the creation targets the reconciler
// acts on) add up to more than MaxNodesTotal, targets are cut, in group order,
// until they fit. A group whose target was at least one keeps at least one: a
// clamp never takes a group's last node away. (Only a record with more than
// MaxNodesTotal non-empty groups can still exceed the total; that is not one
// a request could have produced either before or after the bounds.)
//
// The input is not modified. Groups within the bounds come back unchanged.
func BoundedGroups(groups []NodeGroup) ([]NodeGroup, bool) {
	out := append([]NodeGroup(nil), groups...)
	clamped := false
	var total, nonEmpty int64
	for i := range out {
		g := &out[i]
		if g.MaxNodes > MaxNodesPerGroup {
			g.MaxNodes = MaxNodesPerGroup
			clamped = true
		}
		if g.MaxNodes < 0 {
			g.MaxNodes = 0
			clamped = true
		}
		if g.MinNodes > g.MaxNodes {
			g.MinNodes = g.MaxNodes
			clamped = true
		}
		if g.TargetNodes > g.MaxNodes {
			g.TargetNodes = g.MaxNodes
		}
		t := int64(g.EffectiveTarget())
		total += t
		if t > 0 {
			nonEmpty++
		}
	}
	if total <= MaxNodesTotal {
		return out, clamped
	}
	// Every non-empty group keeps one node; the rest of the total is shared
	// out in group order.
	spare := MaxNodesTotal - nonEmpty
	if spare < 0 {
		spare = 0
	}
	for i := range out {
		g := &out[i]
		t := int64(g.EffectiveTarget())
		if t == 0 {
			continue
		}
		extra := t - 1
		if extra > spare {
			extra = spare
		}
		spare -= extra
		nt := int32(1 + extra) //nolint:gosec // bounded by MaxNodesPerGroup
		if nt != g.EffectiveTarget() {
			g.TargetNodes = nt
			if g.MinNodes > nt {
				g.MinNodes = nt
			}
			clamped = true
		}
	}
	return out, clamped
}

// ValidateNodeGroups checks a replacement set of node groups: at least
// one group, unique label-valid names, positive integer CPU, parseable
// memory/disk, 0 <= min <= max per group, and at least one schedulable
// node across the pool (sum of max >= 1).
func ValidateNodeGroups(groups []NodeGroup) error {
	if len(groups) == 0 {
		return errors.New("at least one node group is required")
	}
	seen := make(map[string]bool, len(groups))
	var totalMax int64
	for _, g := range groups {
		if err := ValidateName(g.Name); err != nil {
			return fmt.Errorf("node group: %w", err)
		}
		if seen[g.Name] {
			return fmt.Errorf("duplicate node group name %q", g.Name)
		}
		seen[g.Name] = true
		if cpu, err := strconv.Atoi(g.Size.CPU); err != nil || cpu <= 0 {
			return fmt.Errorf("node group %q: cpu must be a positive integer, got %q", g.Name, g.Size.CPU)
		}
		if !sizeRE.MatchString(g.Size.Memory) {
			return fmt.Errorf("node group %q: memory must look like \"8GB\", got %q", g.Name, g.Size.Memory)
		}
		if !sizeRE.MatchString(g.Size.Disk) {
			return fmt.Errorf("node group %q: disk must look like \"80GB\", got %q", g.Name, g.Size.Disk)
		}
		if g.MaxNodes > MaxNodesPerGroup {
			return fmt.Errorf("node group %q: %w: max_nodes (%d) must be <= %d", g.Name, ErrNodeGroupTooLarge, g.MaxNodes, MaxNodesPerGroup)
		}
		if g.MinNodes < 0 {
			return fmt.Errorf("node group %q: min_nodes must be >= 0, got %d", g.Name, g.MinNodes)
		}
		if g.MaxNodes < g.MinNodes {
			return fmt.Errorf("node group %q: max_nodes (%d) must be >= min_nodes (%d)", g.Name, g.MaxNodes, g.MinNodes)
		}
		totalMax += int64(g.MaxNodes)
		if totalMax > MaxNodesTotal {
			return fmt.Errorf("%w: the pool allows at most %d nodes in total (sum of max_nodes)", ErrNodePoolTooLarge, MaxNodesTotal)
		}
	}
	if totalMax < 1 {
		return errors.New("node pool must allow at least one node (sum of max_nodes >= 1)")
	}
	return nil
}

// CADeployGeneration is the autoscaler bootstrap generation that restarts the
// unit when its credential changes (#3718, fixed in #3719). Every deploy records
// it; a cluster below it needs one forced re-deploy (#3720).
const CADeployGeneration = 1
