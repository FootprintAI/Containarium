// Package box defines the runtime-neutral seam between the daemon and the
// substrate a box runs on. Today the only implementation is LXC/incus
// (pkg/core/box/lxc), which wraps the existing container.Manager with no
// behavior change. A Kubernetes implementation lands against this same
// contract behind a build tag — see docs/K8S-AGENT-BOX-RUNTIME-DESIGN.md.
//
// The seam sits one altitude *above* incus.Backend on purpose: incus.Backend
// is a leaky, LXC-shaped interface (Exec, WriteFile, ResolveGPUInputToPCI,
// raw config-key writes) that a non-incus runtime cannot implement cleanly.
// BoxBackend is coarse-grained — lifecycle, addressing, SSH identity, and
// metadata — and lets each runtime realize those however it must.
package box

import (
	"context"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// BackendKind identifies the substrate a BoxBackend manages.
type BackendKind string

const (
	// KindLXC is the LXC/incus backend (today's default).
	KindLXC BackendKind = "lxc"
	// KindK8s is the Kubernetes backend (behind the `k8s` build tag).
	KindK8s BackendKind = "k8s"
)

// BoxRef names a box independent of runtime. Tenant is the routing key / SSH
// username the daemon's SSH front routes by; Name is the substrate-level
// object name (LXC: "<tenant>-container"; K8s: the StatefulSet pod "box-0").
// Name may be empty on input — an implementation derives it from Tenant via
// its own naming convention — and is always populated on values returned by
// the backend.
type BoxRef struct {
	Tenant string
	Name   string
}

// ResourceLimits is the runtime-neutral form of a box's CPU/memory/disk
// request. Values are substrate-native strings (e.g. "2", "4GB", "20GB"); an
// empty field means "leave unchanged" on mutation and "unset" on read.
type ResourceLimits struct {
	CPU    string
	Memory string
	Disk   string
	// StorageClass is the K8s StorageClass for the box's data PVC.
	// Empty = use the backend's default (Config.StorageClass).
	// Only meaningful on the K8s backend; ignored by LXC.
	StorageClass string
	// MemoryRequest is the K8s memory *request*, separate from Memory
	// (always applied as the limit). Empty = request equals Memory
	// (today's Guaranteed-QoS behavior). Only meaningful on the K8s
	// backend; ignored by LXC, which has no separate request concept.
	MemoryRequest string
	// CPURequest is the K8s CPU *request*, separate from CPU (always
	// applied as the limit). Same defaulting and K8s-only scope as
	// MemoryRequest.
	CPURequest string
}

// BoxSpec is the declarative input to Create. The backend makes a box matching
// the spec exist and returns a BoxStatus. Create must be idempotent on
// re-create (the agent-skills bring-up taught us this the hard way, #669).
type BoxSpec struct {
	NetworkTenant string // Explicit native NIC security domain; local Linux LXC only.
	Ref           BoxRef
	Image         string
	// Mode selects the box's SSH session behavior on backends that support it
	// (K8s → the agent-box image's AGENTBOX_MODE: "mcp" forced-command MCP, or
	// "shell" interactive login shell). Empty uses the backend's configured
	// default. Ignored by backends without the notion (LXC).
	Mode   string
	OSType pb.OSType
	// Isolation picks LXC container or QEMU/KVM VM (#2196). UNSPECIFIED
	// is the backend default (Windows → VM, else container). LXC only:
	// the K8s backend rejects VM, since a pod has no VM to offer.
	Isolation  pb.IsolationType
	Resources  ResourceLimits
	GPUs       []string // empty on K8s v1 (deferred)
	SSHKeys    []string
	Labels     map[string]string
	StaticIP   string // empty = DHCP
	Monitoring bool

	// AgentBoxSkill and AgentBoxOwner, when AgentBoxOwner is set, are
	// written into the instance's config in the create call itself
	// (incus.AgentBoxSkillKey / AgentBoxOwnerKey), so an agent skill's owner
	// box never exists without them. LXC only: other backends ignore them,
	// so every owner run on such a backend fails at the stamp read-back.
	AgentBoxSkill string
	AgentBoxOwner string

	// StoragePool places the box's root disk on a named backend storage pool,
	// overriding the daemon-wide default for this create only. Empty keeps
	// today's behaviour exactly: the daemon's configured pool (#1213), or the
	// default profile when no disk size is requested either.
	//
	// It exists for per-tenant encryption (#1199): each tenant's containers
	// live on that tenant's own pool, sourced at that tenant's encrypted
	// dataset, because Incus clones the image to build an instance and a ZFS
	// clone inherits encryption from its origin rather than its location
	// (#1335). Placement is therefore per-request, not per-daemon.
	//
	// LXC only. The K8s backend expresses the same idea as
	// ResourceLimits.StorageClass and ignores this.
	StoragePool string

	// EnablePodman / EnablePodmanPrivileged request Docker/Podman support
	// inside the box (the privileged variant is gated by policy at the server
	// layer before it reaches here).
	EnablePodman           bool
	EnablePodmanPrivileged bool

	// Provisioning intent — NOT an exec script. The backend decides how to
	// realize it: LXC runs incus exec; K8s bakes it into the image / an init
	// container. Keeps stack-install runtime-specific, below the seam.
	Stack       string
	StackParams map[string]string

	// Git source provisioning (optional): the backend fetches the repo into
	// WorkspacePath at create time, no caller→box SSH.
	GitSource     string
	GitRef        string
	GitCredential string
	WorkspacePath string

	// Monitoring wiring, only meaningful when Monitoring is true. These are
	// daemon-runtime values the server supplies per-create (collector
	// endpoint, the originating backend's id for OTel resource attributes,
	// and the collector bearer). A K8s backend may ignore them.
	OTelCollectorEndpoint string
	OTelBackendID         string
	OTelBearer            string

	// AutoStart requests the box be started as part of Create.
	AutoStart bool

	// OnProvisioning, if set, is called once the box is running but still
	// installing packages/stack — the daemon uses it to flip async-create
	// state to "provisioning". A K8s backend may never call it.
	OnProvisioning func()

	// TTL, when non-zero, expires the box this long after creation (#3688).
	// Enforced by the backend that owns the box's lifecycle (the K8s controller).
	TTL time.Duration
}

// BoxEndpoint describes how an agent reaches a box over SSH. The server turns
// it into Container.ssh_host and the displayed ssh command.
type BoxEndpoint struct {
	// SSHHost is the gateway/sentinel public host an agent connects to. Empty
	// means "direct IP mode" (no gateway in front) — the server may stamp the
	// daemon's configured gateway host above the seam when this is empty.
	SSHHost string
	// SSHPort is the gateway SSH port (22 via sshpiper); 0 means default.
	SSHPort int
	// SSHUser is the routing key the SSH front (sshpiper) routes by — the
	// tenant.
	SSHUser string
	// DirectIP is the box's own address, used when no gateway is in front.
	DirectIP string
	// AccessType distinguishes SSH from RDP (Windows VMs).
	AccessType pb.AccessType
}

// BoxStatus is the runtime-neutral view of a box, returned by Create / Get /
// List. It carries the box concepts the daemon reasons about (lifecycle,
// addressing, resources, and the metadata that LXC stores in
// user.containarium.* config keys and K8s would store in pod annotations).
// The backend is responsible for translating its substrate's native form into
// this shape — the server depends on BoxStatus, not on any incus type.
type BoxStatus struct {
	// Warnings lists provisioning steps that failed without failing the
	// create. Set only on a Create result.
	Warnings            []string
	NetworkTenant       string
	NetworkTenantSource pb.NetworkTenantSource
	Ref                 BoxRef
	State               pb.ContainerState
	IPAddress           string
	Resources           ResourceLimits
	Labels              map[string]string
	GPU                 string   // first GPU device, for display/back-compat
	GPUs                []string // all attached GPU devices
	BackendID           string   // which backend/peer the box runs on
	CreatedAt           time.Time
	// ProvisioningWarnings is the bounded copy of Warnings the box keeps
	// from its create, reported by every read (#4200). Empty on a backend
	// that keeps none.
	ProvisioningWarnings []string
	// Isolation is how the box is actually isolated, read back from the
	// backend (LXC: the Incus instance type). UNSPECIFIED when unknown.
	Isolation pb.IsolationType
	// IsCore marks an infrastructure box (the platform's own core services)
	// rather than a user/tenant box. The server's user-facing guards (TTL,
	// delete-policy, monitoring, auto-sleep are "for user containers only")
	// key off this. On LXC it's derived from the incus core-role label.
	IsCore bool

	// Lifecycle metadata (LXC: user.containarium.* config keys).
	MonitoringEnabled bool
	AutoSleepEnabled  bool
	// Held is the operator hold (#3721). LXC only (user.containarium.hold).
	Held                      bool
	IdleThresholdMinutes      int32
	TTLExpiresAt              time.Time
	StoppedAt                 time.Time
	StopReason                string // stored StopReason enum name (#3977), "" when none; LXC only
	DeleteAfterStoppedSeconds int64
	DeletePolicy              string // "protected" or "" (unprotected)
	ToolAccess                string // "none", "build_tools", "shell", "full_sudo", or "" (none recorded)

	// Stack is the software stack the box was created with. LXC only
	// (user.containarium.stack); empty on K8s, which does not persist it, and
	// on LXC boxes created before the key existed.
	Stack string

	// PodmanEnabled is whether the box was created with podman support. LXC
	// reads user.containarium.podman_enabled back; boxes created before that
	// key existed report true (the value status always returned). The K8s
	// backend has no podman toggle and reports true.
	PodmanEnabled bool

	// Image is a human-readable label for the image the box was launched
	// from (LXC: Incus's image.description / volatile.base_image config
	// keys). Empty when the backend has no such data.
	Image string
}

// BoxMetrics is the runtime-neutral form of a box's runtime metrics.
type BoxMetrics struct {
	CPUUsageSeconds  int64
	MemoryUsageBytes int64
	MemoryLimitBytes int64
	DiskUsageBytes   int64
	NetworkRxBytes   int64
	NetworkTxBytes   int64
	ProcessCount     int32

	// CFS bandwidth-throttling counters, cumulative like CPUUsageSeconds.
	// They distinguish a throttled box from an idle one (#1573); all zero
	// means "no signal available", not "never throttled". Populated by the
	// LXC backend only — K8s exposes no equivalent read today.
	CPUNrPeriods     int64
	CPUNrThrottled   int64
	CPUThrottledUsec int64
}

// BoxBackend is the runtime-neutral seam. LXC/incus and Kubernetes both
// implement it. It is coarse-grained on purpose — no Exec/WriteFile/config-key
// leakage. ctx is threaded for the K8s client; the LXC implementation ignores
// it (its incus client predates ctx plumbing).
type BoxBackend interface {
	// Kind reports which substrate this backend manages.
	Kind() BackendKind

	// Create makes a box matching spec exist and returns its status.
	// Idempotent on re-create.
	Create(ctx context.Context, spec BoxSpec) (*BoxStatus, error)
	// Start starts a stopped box.
	Start(ctx context.Context, ref BoxRef) error
	// Stop stops a running box; force skips graceful shutdown.
	Stop(ctx context.Context, ref BoxRef, force bool) error
	// Delete removes a box; force stops it first if running.
	Delete(ctx context.Context, ref BoxRef, force bool) error

	// Get returns the current status of a box, or (nil, nil) if it does not
	// exist.
	Get(ctx context.Context, ref BoxRef) (*BoxStatus, error)
	// List returns the status of every box this backend manages.
	List(ctx context.Context) ([]BoxStatus, error)

	// Resolve reports how an agent reaches the box over SSH. This is the
	// method that makes the K8s value real (gateway host + routing user); on
	// LXC it reports the direct IP, with the gateway host stamped above the
	// seam.
	Resolve(ctx context.Context, ref BoxRef) (*BoxEndpoint, error)

	// SetAuthorizedKeys sets the box's authorized SSH keys to exactly the
	// given set. Lives below the seam because the mechanism differs per
	// runtime: LXC writes the box's authorized_keys; K8s reconciles the
	// per-tenant Secret + PiperUpstream.
	SetAuthorizedKeys(ctx context.Context, ref BoxRef, keys []string) error

	// Resize updates the box's resource limits; empty fields are left
	// unchanged.
	Resize(ctx context.Context, ref BoxRef, r ResourceLimits) error

	// SetMeta replaces the box's runtime-neutral metadata.
	SetMeta(ctx context.Context, ref BoxRef, meta map[string]string) error
	// GetMeta reads the box's runtime-neutral metadata.
	GetMeta(ctx context.Context, ref BoxRef) (map[string]string, error)
}

// ExecCapable is an optional capability for in-box exec and file seeding.
// LXC implements it (incus exec / file push). The K8s agent-box is pinned by
// ForceCommand, so a K8s backend may NOT implement it — provisioning is
// image-baked. Discover support with a type assertion.
type ExecCapable interface {
	Exec(ctx context.Context, ref BoxRef, cmd []string) (stdout, stderr string, err error)
	WriteFile(ctx context.Context, ref BoxRef, path string, content []byte, mode string) error
}

// MetricsCapable is an optional capability for per-box runtime metrics.
type MetricsCapable interface {
	Metrics(ctx context.Context, ref BoxRef) (*BoxMetrics, error)
}

// GPUCapable is an optional capability for resolving a user-supplied GPU
// identifier to a stable device ID. LXC implements it; K8s GPU support is
// deferred.
type GPUCapable interface {
	ResolveGPU(ctx context.Context, input string) (deviceID string, err error)
}

// TTLCapable is an optional capability: backends that can persist a box's
// absolute auto-delete time natively in their substrate implement it. The K8s
// backend maps it onto the agent-sandbox Sandbox's spec.shutdownTime (with
// shutdownPolicy Retain — the controller stops the pod at the deadline even
// if the daemon is down; the daemon's sweeper then completes the delete
// through the full DeleteContainer cascade). LXC persists TTL via Incus
// config keys on the server side instead and does not implement this.
//
// expiresAt nil clears the TTL (the box persists indefinitely).
type TTLCapable interface {
	SetTTL(ctx context.Context, ref BoxRef, expiresAt *time.Time) error
}

// DeleteFinisher is an optional capability: a backend whose Delete can fail
// after the box is gone, so that Get no longer finds it, implements it.
// FinishDelete removes what such a delete left and reports whether there was
// one. It touches neither a box that exists nor what belongs to a create in
// progress.
type DeleteFinisher interface {
	FinishDelete(ctx context.Context, ref BoxRef) (bool, error)
}
