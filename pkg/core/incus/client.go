package incus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	gopath "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/limitio"
	"github.com/footprintai/containarium/internal/safecast"
	"github.com/footprintai/containarium/pkg/core/sshdpolicy"
	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
	"golang.org/x/sync/errgroup"
)

// detectZFSContainersDataset checks if the "incus-local/containers" ZFS dataset exists.
func detectZFSContainersDataset() bool {
	cmd := exec.Command("zfs", "list", "-H", "-o", "name", "incus-local/containers") // #nosec G204 -- hardcoded args
	return cmd.Run() == nil
}

// Client wraps the Incus API client
type Client struct {
	server incus.InstanceServer

	// zfsGetPropertyFn and zfsSetPropertyFn replace host ZFS commands in unit
	// tests. Nil uses zfs get and zfs set respectively.
	zfsGetPropertyFn func(dataset, property string) (string, error)
	zfsSetPropertyFn func(dataset, property, value string) error

	// storagePolicy decides what EnsureStorage does when a pool does not
	// isolate tenant volumes (#1206). Zero value warns, which preserves the
	// pre-existing behaviour for dev hosts and single-tenant boxes.
	storagePolicy StoragePolicy

	// storageProbe overrides host detection during driver selection. Nil uses
	// DefaultStorageProbe.
	storageProbe *StorageProbe

	// storagePool is the incus storage pool containers are created on.
	// Empty means DefaultStoragePool (#1213).
	//
	// NOT the daemon's --pool, which names an independent cluster fronted by
	// the sentinel. These are unrelated concepts that share a word; see
	// docs/MULTI-POOL.md.
	storagePool string

	// socketPath is the Incus unix socket this client was connected to. Empty for clients built around a test
	// double. GetSystemResources uses it to share one bounded, cached read per socket (#2325).
	socketPath string
}

// DefaultStoragePool is the incus storage pool used when none is configured.
const DefaultStoragePool = "default"

// configuredStoragePool is the process-wide storage pool, set once from the
// daemon's --storage-pool flag.
//
// Process-wide because incus.New() is called from a dozen places that each
// build their own client — the cloud actuator, several container_server
// helpers — and none of them thread daemon configuration. A per-client
// setting alone would therefore be honoured on the daemon's own client and
// silently ignored by every other one, which is the same shape of bug this
// change exists to remove.
var configuredStoragePool atomic.Value // string

// SetDefaultStoragePool sets the process-wide incus storage pool. Called once
// during daemon startup, before any container is created. Empty is ignored.
//
// NOT the daemon's --pool, which names an independent cluster fronted by the
// sentinel; see docs/MULTI-POOL.md. These are unrelated concepts sharing a
// word, which is why the flag is --storage-pool.
func SetDefaultStoragePool(name string) {
	if name != "" {
		configuredStoragePool.Store(name)
	}
}

// ConfiguredStoragePool reports the process-wide pool: --storage-pool, or
// DefaultStoragePool when it was not set.
func ConfiguredStoragePool() string { return defaultPool() }

// defaultPool reports the process-wide pool.
func defaultPool() string {
	if v, ok := configuredStoragePool.Load().(string); ok && v != "" {
		return v
	}
	return DefaultStoragePool
}

// SetStoragePool selects the incus storage pool containers are created on.
// Empty resets to DefaultStoragePool. See #1213.
func (c *Client) SetStoragePool(name string) {
	c.storagePool = name
}

// StoragePool returns the configured incus storage pool.
//
// Every root-disk device construction goes through this rather than a literal
// "default". A literal is how a backend migrated onto an isolated pool
// silently un-migrated itself: existing tenants stayed put while every NEW
// tenant landed back on the shared-filesystem pool, so the contention probe
// went clean right after the migration and regressed weeks later with nothing
// in the product explaining why (#1206, #1213).
func (c *Client) StoragePool() string {
	if c.storagePool != "" {
		return c.storagePool
	}
	return defaultPool()
}

// SetStoragePolicy sets what EnsureStorage does when a storage pool does not
// isolate tenant volumes: warn (the default) or refuse. See #1206.
func (c *Client) SetStoragePolicy(p StoragePolicy) {
	c.storagePolicy = p
}

// probe returns the host storage probe, defaulting to the real one.
func (c *Client) probe() StorageProbe {
	if c.storageProbe != nil {
		return *c.storageProbe
	}
	return DefaultStorageProbe()
}

// Backend is the interface satisfied by *Client. Consumers depend on it (or a
// narrower subset declared at the call site) so they can be mocked in tests.
type Backend interface {
	// StoragePool is the incus storage pool containers are created on.
	// Read-only here: it is configured on the concrete client at daemon
	// startup, and every root-disk construction reads it rather than
	// hardcoding "default" (#1213).
	StoragePool() string

	// Lifecycle
	CreateContainer(config ContainerConfig) error
	StartContainer(name string) error
	StopContainer(name string, force bool) error
	DeleteContainer(name string) error
	GetContainer(name string) (*ContainerInfo, error)
	ListContainers() ([]ContainerInfo, error)
	WaitForNetwork(containerName string, timeout time.Duration) (string, error)

	// Exec & file I/O
	//
	// Exec returns an *ExitError when the command runs and exits non-zero
	// (#4162). A best-effort caller logs the error; a probe that expects a
	// failure checks err == nil.
	Exec(containerName string, command []string) error
	ExecWithOutput(containerName string, command []string) (string, string, error)
	// ExecWithExitCode is ExecWithOutput's sibling for a caller that needs
	// the command's exit status as data, not folded into err (SandboxService
	// ExecInSandbox, #1488: an agent inner loop branches on exit code as
	// normal control flow). err is non-nil only for a genuine
	// execution/transport failure — a non-zero exit is reported via
	// exitCode with err == nil.
	ExecWithExitCode(containerName string, command []string) (stdout, stderr string, exitCode int, err error)
	WriteFile(containerName, path string, content []byte, mode string) error
	ReadFile(containerName, path string) ([]byte, error)
	// ListDir returns the entry names of a directory inside the container,
	// via the incus file API — no exec, so nothing inside the box (a
	// tenant-controlled shell, say) is on the path. A missing directory is
	// an error; the caller decides whether that is "empty".
	ListDir(containerName, path string) ([]string, error)

	// Config & devices
	SetConfig(containerName, key, value string) error
	SetCPULimit(containerName, cpu string) error
	// SetCPUConfig writes limits.cpu and limits.cpu.allowance exactly as
	// given (empty unsets the key) — the raw setter the process responder
	// (#2636) uses to apply a throttle allowance while keeping the core
	// count, and to restore exactly what it recorded. SetCPULimit is the
	// translating resize path; this does no translation.
	SetCPUConfig(containerName, count, allowance string) error
	// FreezeContainer pauses a running instance (cgroup freezer): memory
	// and disk kept, no process scheduled until UnfreezeContainer.
	FreezeContainer(name string) error
	UnfreezeContainer(name string) error
	UnsetConfig(containerName, key string) error
	SetDeviceSize(containerName, deviceName, size string) error
	EnsureToolchainVolume(containerName, root string) error
	UpdateContainerConfig(name, key, value string) error
	GetRawInstance(name string) (map[string]string, string, error)
	ResolveGPUInputToPCI(input string) (string, error)
	CleanupDisk(containerName string) (string, int64, error)

	// Network ACLs + NIC devices. On the interface so the core-infra network
	// guard's reconciler (docs/architecture/core-infra-network-guard.md) can
	// be unit-tested against a fake. EnsureNICDevice exists because a
	// profile-inherited NIC has no instance-local device to hang
	// security.acls on; SetDeviceConfig merges per-device keys and is a
	// no-op when converged.
	GetNetworkACL(name string) (*api.NetworkACL, error)
	CreateNetworkACL(config ACLConfig) error
	UpdateNetworkACL(name string, config ACLConfig) error
	ListNetworkACLs() ([]api.NetworkACL, error)
	DeleteNetworkACL(name string) error
	AttachACLToContainer(containerName, aclName, deviceName string) error
	SetOwnedACL(containerName, aclName, deviceName, ownedPrefix string) error
	EnsureNICDevice(containerName string, want NICDevice) error
	SetDeviceConfig(containerName, deviceName string, keys map[string]string) error

	// GetConsoleLog returns the instance's boot-time console ring-buffer
	// log — a static read, not a live attach. Empty for an LXC container
	// (no serial console) or a VM that has produced no console output yet.
	GetConsoleLog(name string) (string, error)

	// Labels
	AddLabel(containerName, key, value string) error
	RemoveLabel(containerName, key string) error
	GetLabels(containerName string) (map[string]string, error)
	SetLabels(containerName string, labels map[string]string) error

	// Server info & metrics
	GetServerInfo() (*api.Server, error)
	GetContainerMetrics(name string) (*ContainerMetrics, error)

	// Image inspection (Phase 3.1 Phase-C)
	GetContainerImageFingerprint(containerName string) (string, error)

	// Baked base images (#1037): publish a provisioned container as a local
	// image under a stable alias (re-pointing the alias and reaping the
	// replaced image on re-bake), and read an alias's image properties so
	// the create fast-path can check what a baked image contains.
	PublishImage(containerName, alias string, properties map[string]string) (string, error)
	GetImageAliasProperties(alias string) (map[string]string, bool, error)

	// Whole-box export/import (#2801), streamed both ways. ExportInstance
	// works on a running instance and returns an Incus backup tarball
	// (point-in-time on ZFS); the caller must Close it. ImportInstance
	// creates a new, stopped instance on pool from such a tarball.
	ExportInstance(name string) (io.ReadCloser, error)
	ImportInstance(name, pool string, r io.Reader, opts ImportOptions) error
	// RenameInstance renames a stopped instance; a whole-box restore uses
	// it to move a fully imported box onto its target name (#3357).
	RenameInstance(name, newName string) error
}

// DiskDevice represents a disk device configuration
type DiskDevice struct {
	Path string // Mount path (e.g., "/")
	Pool string // Storage pool name (e.g., "default")
	Size string // Disk size (e.g., "20GB")
}

// ToMap converts DiskDevice to the map format required by Incus API
func (d DiskDevice) ToMap() map[string]string {
	m := map[string]string{
		"type": "disk",
		"path": d.Path,
		"pool": d.Pool,
	}
	if d.Size != "" {
		m["size"] = d.Size
	}
	return m
}

// NICDevice represents a network interface device configuration
type NICDevice struct {
	Name        string // Interface name (e.g., "eth0")
	Network     string // Network name (e.g., "incusbr0")
	IPv4Address string // Static IPv4 address (empty for DHCP)
}

// ToMap converts NICDevice to the map format required by Incus API
func (n NICDevice) ToMap() map[string]string {
	m := map[string]string{
		"type":    "nic",
		"name":    n.Name,
		"network": n.Network,
	}
	if n.IPv4Address != "" {
		m["ipv4.address"] = n.IPv4Address
	}
	return m
}

// GPUDevice represents a GPU device configuration for passthrough
type GPUDevice struct {
	// ID is the GPU device ID (e.g., "0" for first GPU).
	// Leave empty to pass through all GPUs.
	//
	// Deprecated for new container creation: ID maps to Incus' DRM card
	// minor index, which can shift across kernel upgrades (e.g., the
	// 6.8.0-110 → 6.8.0-111 incident on a backend host where the RTX 4090
	// moved from card0 to card1, breaking every container with id="0").
	// Prefer PCI, which is stable across reboots and kernel changes.
	// New code should call ResolveGPUInputToPCI() to convert a
	// user-supplied ID into a PCI address before constructing this.
	ID string
	// PCI is the PCI address (e.g., "0000:0b:00.0") for a specific GPU.
	// Takes precedence over ID if set.
	PCI string
}

// pciMaskRawLXC hides the host's PCI device enumeration from a container's
// /proc and /sys, closing the hardware-fingerprinting leak described where
// it's applied (security#951). Live-validated on a real GPU host (RTX
// 3090): both mounts apply cleanly, the container restarts and remains
// otherwise fully functional, /proc/bus/pci/devices reads back empty, and
// /sys/bus/pci/devices/ lists zero entries — while an unmasked sibling
// container on the same host still shows the real device table.
const pciMaskRawLXC = "lxc.mount.entry = /dev/null proc/bus/pci/devices none bind,optional,create=file 0 0\n" +
	"lxc.mount.entry = tmpfs sys/bus/pci/devices tmpfs rw,size=1k,mode=0755,optional,create=dir 0 0"

// appendRawLXC adds lines to the container's raw.lxc config, appending to
// (rather than clobbering) any value already set by an earlier config
// decision — e.g. Docker-in-Docker's AppArmor override and the PCI-masking
// mount entries can both apply to the same container.
func appendRawLXC(cfg map[string]string, lines string) {
	if existing, ok := cfg["raw.lxc"]; ok && existing != "" {
		cfg["raw.lxc"] = existing + "\n" + lines
	} else {
		cfg["raw.lxc"] = lines
	}
}

// gpuDeviceName returns the Incus device name for the i-th attached GPU.
// The first GPU keeps the legacy "gpu" name so single-GPU containers are
// byte-identical to the pre-multi-GPU config; subsequent GPUs are "gpu1",
// "gpu2", ... Device names must be unique within a container.
func gpuDeviceName(i int) string {
	if i == 0 {
		return "gpu"
	}
	return fmt.Sprintf("gpu%d", i)
}

// gpuDeviceIdentity extracts a human-readable identity for a GPU device
// from its Incus device config map — the PCI address if pinned (preferred,
// stable), else the DRM id, else a generic "GPU" marker.
func gpuDeviceIdentity(device map[string]string) string {
	if pci, ok := device["pci"]; ok && pci != "" {
		return pci
	}
	if id, ok := device["id"]; ok && id != "" {
		return id
	}
	return "GPU" // Generic GPU indicator (pass-through-all, no pin)
}

// finalizeGPUInfo sorts the collected GPU identities for stable output and
// derives the single-value GPU field (first entry) for display/back-compat.
// Incus returns devices as an unordered map, so sorting is what makes the
// read-back deterministic.
func finalizeGPUInfo(info *ContainerInfo) {
	if len(info.GPUs) == 0 {
		return
	}
	sort.Strings(info.GPUs)
	info.GPU = info.GPUs[0]
}

// ToMap converts GPUDevice to the map format required by Incus API
func (g GPUDevice) ToMap() map[string]string {
	m := map[string]string{
		"type": "gpu",
	}
	if g.PCI != "" {
		m["pci"] = g.PCI
	} else if g.ID != "" {
		m["id"] = g.ID
	}
	return m
}

// ResolveGPUInputToPCI converts a user-supplied GPU identifier (typically
// "0", "1", or a PCI address like "0000:0b:00.0") into a PCI address by
// looking up the system's GPU list. Returns the original input unchanged
// when it's already PCI-shaped. Returns an error if the input is a
// numeric index out of range, or if no GPUs are detected.
//
// Why we do this: Incus' "id" field for GPU devices is the DRM card
// minor (the digit at the end of /dev/dri/cardN). That index can shift
// across kernel upgrades when the kernel's DRM enumeration order
// changes — the resulting "Failed to detect requested GPU device"
// error is silent (no preflight) and only surfaces on the next
// container start. PCI addresses are stable, so we resolve before
// writing the device config.
func (c *Client) ResolveGPUInputToPCI(input string) (string, error) {
	// Pure-function part is testable without an Incus daemon.
	// If the input is already PCI-shaped, no daemon call needed.
	if pci, ok, err := classifyGPUInput(input); err != nil {
		return "", err
	} else if ok {
		return pci, nil
	}
	// Numeric index path requires enumerating system GPUs.
	idx, _ := strconv.Atoi(input) // already validated by classifyGPUInput
	res, err := c.GetSystemResources()
	if err != nil {
		return "", fmt.Errorf("GPU input %q: failed to enumerate system GPUs: %w", input, err)
	}
	return resolveGPUByIndex(input, idx, res.GPUs)
}

// classifyGPUInput returns (pci, true, nil) if input is already a PCI
// address; (empty, false, nil) if it's a valid numeric index needing
// resolution; (empty, false, err) for invalid inputs (empty / bad format).
func classifyGPUInput(input string) (string, bool, error) {
	if input == "" {
		return "", false, fmt.Errorf("empty GPU input")
	}
	if strings.Contains(input, ":") {
		// "0000:0b:00.0" — pass through unchanged
		return input, true, nil
	}
	idx, err := strconv.Atoi(input)
	if err != nil || idx < 0 {
		return "", false, fmt.Errorf("GPU input %q: not a PCI address or non-negative integer", input)
	}
	_ = idx
	return "", false, nil
}

// resolveGPUByIndex picks the Nth GPU's PCI address from a list.
func resolveGPUByIndex(input string, idx int, gpus []GPUInfo) (string, error) {
	if idx >= len(gpus) {
		return "", fmt.Errorf("GPU input %q: index %d out of range (system has %d GPU(s))", input, idx, len(gpus))
	}
	pci := gpus[idx].PCIAddress
	if pci == "" {
		return "", fmt.Errorf("GPU input %q: GPU at index %d has no PCI address (vendor=%q, model=%q)", input, idx, gpus[idx].Vendor, gpus[idx].Model)
	}
	return pci, nil
}

// ContainerConfig holds configuration for creating a container
type ContainerConfig struct {
	// ManagedToolchainRoot is the installed host toolchain directory, if any.
	ManagedToolchainRoot string

	Name                   string
	Image                  string
	CPU                    string
	Memory                 string
	Disk                   *DiskDevice      // Root disk configuration
	NIC                    *NICDevice       // Network interface configuration
	GPUs                   []GPUDevice      // GPU devices for passthrough (one per attached GPU; empty = none)
	InstanceType           api.InstanceType // Container (LXC) or VM (QEMU/KVM). Defaults to Container.
	EnableNesting          bool
	EnablePodmanPrivileged bool // Full Docker support (requires privileged container + AppArmor disabled)
	AutoStart              bool

	// ExtraConfig is applied verbatim as Incus instance config keys,
	// after the fields above. Used by the cluster container-node
	// profile (#1429: security.nesting for k3s node containers);
	// callers own the keys they set.
	ExtraConfig map[string]string

	// Env is a map of environment variables to set inside the
	// container, equivalent to `incus config set <name>
	// environment.<KEY> <value>`. Visible to every shell session and
	// to systemd-managed processes. Used today for the OTel
	// app-monitoring opt-in (OTEL_EXPORTER_OTLP_ENDPOINT etc.) and
	// can host other platform-injected env vars going forward.
	Env map[string]string
}

// LabelPrefix is the prefix used for storing labels in Incus container config
// Note: Incus requires user-defined config keys to use the "user." prefix
const LabelPrefix = "user.containarium.label."

// RoleKey is the Incus config key used to tag core containers by role.
const RoleKey = "user.containarium.role"

// TenantLabelKey is the Incus config key that names a container's owning tenant
// explicitly, decoupling tenant identity from the <tenant>-container naming
// convention. The network-policy enforcer (#315) prefers this label and falls
// back to the name. Stamped by the cloud-actuation reconciler from the
// assignment (multi-tenant cloud), or by an operator for a container that
// doesn't follow the naming convention. See NETWORK-ISOLATION-DESIGN.md
// "Cloud extension".
const TenantLabelKey = "user.containarium.tenant"

// CloudOrgIDLabel is the attribution label (under LabelPrefix) the hosted
// control plane stamps on every container it creates via the OSS-primary
// driver — the owning org UUID. ResolveTenant reads it as the second
// source of tenant identity.
const CloudOrgIDLabel = "cloud_org_id"

// ContainerNameSuffix is the <tenant>-container naming convention's suffix.
const ContainerNameSuffix = "-container"

// ResolveTenant determines a container's owning tenant, in the precedence
// every tenant-scoped control shares (the eBPF enforcer, the tenant guard):
// the explicit tenant label (TenantLabelKey) wins; then the cloud_org_id
// attribution label; then the <tenant>-container naming convention. ""
// when none yields a tenant — the container is then left unmanaged and
// reported, never guessed. Account and shared-domain identities stay distinct.
func ResolveTenant(tenantLabel, cloudOrgID, containerName string) string {
	if t := strings.TrimSpace(tenantLabel); t != "" {
		return t
	}
	if t := strings.TrimSpace(cloudOrgID); t != "" {
		return t
	}
	if !strings.HasSuffix(containerName, ContainerNameSuffix) {
		return ""
	}
	return strings.TrimSuffix(containerName, ContainerNameSuffix)
}

// Role is a typed string for core container roles.
type Role string

// Core container roles
const (
	RoleNone            Role = ""
	RolePostgres        Role = "core-postgres"
	RoleCaddy           Role = "core-caddy"
	RoleVictoriaMetrics Role = "core-victoriametrics"
	RoleSecurity        Role = "core-security"
	RoleGuacamole       Role = "core-guacamole"
	RoleOTelCollector   Role = "core-otelcollector"
	// RoleControlPlane marks a control-plane container (e.g. a cloud control
	// plane co-located on a backend host). It is platform infrastructure, not a
	// tenant: tenants legitimately call its auth-gated API, and it must reach
	// every box to actuate them. The network-policy enforcer excludes it from
	// tenant tagging so it's reachable as an external destination and its own
	// egress is unenforced (#780). Distinct from the core services above, which
	// the enforcer tags with a reserved platform tenant id (#2082) so that boxes
	// reach only the ports the core guard table opens to them.
	RoleControlPlane Role = "core-controlplane"
)

// IsCoreRole returns true if the role represents a core container.
func (r Role) IsCoreRole() bool {
	return r != RoleNone
}

// ContainerInfo holds information about a container
type ContainerInfo struct {
	Name string
	// Username is the SSH login the daemon assigned to this container. It
	// may differ from the requested name (e.g. a control plane that mints a
	// generated username at create time), and it's what the daemon's SSH
	// front routes by — so callers doing SSH/install must use this, not the
	// requested name. Empty when the daemon doesn't report it.
	Username  string
	State     string
	IPAddress string
	// SSHHost is the host a client should SSH to, as computed by the
	// daemon from its own routing config (proto Container.ssh_host): the
	// container IP in direct mode, the sentinel's public host when routed
	// through one. Empty when the daemon doesn't report it (local Incus,
	// older daemons) — callers then fall back to IPAddress.
	SSHHost             string
	CPU                 string
	Memory              string
	Disk                string
	GPU                 string   // First GPU device info, for display/back-compat (e.g., PCI address or GPU ID); empty if none
	GPUs                []string // All attached GPU devices (PCI address or ID per entry), sorted for stable output
	InstanceType        string   // "container" or "virtual-machine"
	Labels              map[string]string
	Role                Role                // Core container role (e.g., RolePostgres, RoleCaddy), empty for user containers
	NetworkTenantSource NetworkTenantSource // Populated by remote API clients.
	Tenant              string              // Explicit owning tenant (user.containarium.tenant); empty falls back to the name convention
	// Managed is true when the instance carries any user.containarium.* config
	// key, i.e. Containarium created or adopted it. An instance made directly
	// with `incus launch` has none.
	Managed   bool
	CreatedAt time.Time
	BackendID string // Backend this container runs on (populated by PeerPool fan-out)
	// CreatedEarliest and CreatedLatest bound when a peer's box was created, on
	// this host's clock; both zero when the peer's answer does not say.
	// RelayedFrom is the backend the peer itself got the entry from, "" for its
	// own box. All three are populated by the PeerPool fan-out only (#4825).
	CreatedEarliest time.Time
	CreatedLatest   time.Time
	RelayedFrom     string
	// Pid is the container's init process id in the HOST pid namespace, from
	// the same InstanceState read that supplies IPAddress; 0 when the
	// container is not running or the state read failed. The exec-telemetry
	// watcher (#2637) resolves /proc/<Pid>/cgroup from it.
	Pid int64

	// MonitoringEnabled is true when the container has OTel
	// env vars stamped (OTEL_EXPORTER_OTLP_ENDPOINT non-empty in
	// the Incus environment config). Derived at read-time from
	// the Incus config map rather than tracked as a separate
	// flag — single source of truth.
	MonitoringEnabled bool

	// Stack mirrors user.containarium.stack: the stack requested at create.
	// Empty when none was requested or the box predates the key.
	Stack string

	// Warnings lists provisioning steps that failed without failing the
	// create (a stack step, #4171). Set only on the Create result.
	Warnings []string

	// ProvisioningWarnings mirrors user.containarium.provisioning_warnings:
	// the bounded copy of Warnings the box keeps from its create, so a later
	// get or list can report them (#4200).
	ProvisioningWarnings []string

	// ProvisioningError is why the box's async create failed (#4250), as the
	// daemon reports it with state ERROR. Set only on a client's read of a
	// remote daemon; empty for every other box.
	ProvisioningError string

	// PodmanEnabled mirrors user.containarium.podman_enabled: whether the box
	// was created with podman support. True for boxes that predate the key.
	PodmanEnabled bool

	// Held mirrors user.containarium.hold: an operator hold that keeps the
	// box stopped until an explicit start lifts it (#3721).
	Held bool

	// AgentBoxSkill and AgentBoxOwner mirror AgentBoxSkillKey and
	// AgentBoxOwnerKey: the skill and the owner digest an agent skill's
	// owner box was created for. Empty on every other box.
	AgentBoxSkill string
	AgentBoxOwner string

	// AutoSleepEnabled mirrors user.containarium.auto_sleep_enabled
	// on the Incus config — opt-in flag for the serverless feature.
	AutoSleepEnabled bool

	// IdleThresholdMinutes mirrors user.containarium.idle_threshold_minutes;
	// defaults to 15 when the key is missing or unparseable.
	IdleThresholdMinutes int32

	// GuardrailHook mirrors GuardrailHookKey (#3762).
	GuardrailHook GuardrailHookSwitch

	// TraceMode mirrors TraceModeKey (#4383).
	TraceMode TraceModeSwitch

	// LastStartedAt mirrors user.containarium.last_started_at, stamped by
	// StartContainer. Zero value when the key is missing or unparseable.
	// Consumed by the Phase 2 auto-sleep ticker for its anti-thrash window.
	LastStartedAt time.Time

	// TTLExpiresAt mirrors user.containarium.ttl_expires_at — the wall-clock
	// time at which the daemon's ttlsweeper goroutine should force-delete
	// the container. Zero value when the key is missing or unparseable
	// (treated by the sweeper and proto-conversion as "no TTL set").
	// Persistence model is the Incus container config (survives daemon
	// restart, no extra store needed); see internal/ttlsweeper for the
	// sweep side and server.SetContainerTTL for the writer side.
	TTLExpiresAt time.Time

	// StoppedAt mirrors user.containarium.stopped_at — when the box most
	// recently became STOPPED (cleared on start). Zero when running or
	// unknown. The two-phase reaper measures the stopped→delete window from
	// here (#525).
	StoppedAt time.Time

	// StopReason mirrors user.containarium.stop_reason (#3977): the stored
	// StopReason enum name, empty when none is stored. internal/boxlifecycle
	// maps it to the typed enum.
	StopReason string

	// StopPrevAutostart mirrors user.containarium.stop_prev_autostart
	// (#4311): non-empty while an ordinary stop has boot.autostart turned
	// off for this box.
	StopPrevAutostart string

	// DeleteAfterStoppedSeconds mirrors
	// user.containarium.delete_after_stopped_seconds — the per-box
	// stopped→delete window (#525). 0 = never delete on stop. Independent of
	// auto-sleep so a scale-to-zero box that merely sleeps is never reaped.
	DeleteAfterStoppedSeconds int64

	// DeletePolicy mirrors user.containarium.delete_policy (#284). When set to
	// DeletePolicyProtected, every automated/bulk deletion path (ttlsweeper
	// auto-reap, `containarium prune`) skips the box — only a deliberate
	// single-box delete can remove it. Empty = unprotected (today's default).
	DeletePolicy string
	// DeletePolicyReported says the listing can vouch for DeletePolicy, so an
	// empty one means unprotected. Populated by remote API clients and the
	// PeerPool fan-out only (#4876).
	DeletePolicyReported bool

	// ToolAccess mirrors user.containarium.tool_access (#2944): the level
	// recorded for platform-started agent runs (ToolAccessNone,
	// ToolAccessBuildTools, ToolAccessFullSudo). Empty = none recorded, and
	// those runs keep today's behaviour.
	ToolAccess string

	// PostStartPending mirrors user.containarium.post_start_pending (#3546):
	// true while the recipe post_start of a recipe-deployed box has not
	// completed (it failed, or the daemon stopped while it ran). False when
	// the key is absent, which covers every box made before the key existed.
	PostStartPending bool

	// Image is a human-readable description of the image the container was
	// launched from (Incus's auto-populated image.description config key,
	// falling back to the volatile.base_image fingerprint). Empty if Incus
	// never recorded either — e.g. a container created by a very old client.
	Image string
}

// HoldKey is the Incus config key marking an operator hold (#3721). "true"
// means the box must stay stopped until an explicit StartContainer lifts the
// hold. Stored on the instance, not in daemon memory, so it survives a daemon
// or host restart.
const HoldKey = "user.containarium.hold"

// HoldPrevAutostartKey records the boot.autostart value the box had when the
// hold was placed, so releasing the hold restores it. Absent when the box had
// no boot.autostart key of its own.
const HoldPrevAutostartKey = "user.containarium.hold_prev_autostart"

// BootAutostartKey is the Incus key that makes Incus start an instance when
// the host or Incus itself restarts.
const BootAutostartKey = "boot.autostart"

// StopPrevAutostartKey records the boot.autostart value a box had when an
// ordinary stop (a user's stop, auto-sleep) turned it off, so the next start
// restores it (#4311). StopPrevAutostartUnset stands for "the box had no
// boot.autostart key". Absent on a box whose autostart was not turned off by
// a stop. Separate from HoldPrevAutostartKey: a hold placed on a stopped box
// records the "false" written here, and the two restores run in turn.
const StopPrevAutostartKey = "user.containarium.stop_prev_autostart"

// StopPrevAutostartUnset is the StopPrevAutostartKey value for a box that had
// no boot.autostart key before the stop.
const StopPrevAutostartUnset = "unset"

// LastPowerStateKey is the key Incus itself maintains with the instance's
// last power state ("RUNNING" or "STOPPED"). It still reads RUNNING for an
// instance Incus has yet to bring back after a host restart.
const LastPowerStateKey = "volatile.last_state.power"

// GuardrailHookKey is the Incus config key storing the per-box switch of the
// managed guardrail hook drop-in (#3762; internal/guardraildropin).
const GuardrailHookKey = "user.containarium.guardrail_hook"

// GuardrailHookInstalledKey records what the daemon last installed into the
// box for the guardrail hook ("<binary sha256>:<drop-in sha256>"). It is on
// the host, out of the box user's reach, and lets the coverage check tell
// an earlier version of the daemon's own files from tampering (#3762).
const GuardrailHookInstalledKey = "user.containarium.guardrail_hook_installed"

// GuardrailHookSwitch is the value of GuardrailHookKey.
type GuardrailHookSwitch string

const (
	// GuardrailHookOff is the absent key: the feature was never on, or its
	// removal is complete.
	GuardrailHookOff GuardrailHookSwitch = ""
	// GuardrailHookOn: the daemon keeps the drop-in installed.
	GuardrailHookOn GuardrailHookSwitch = "on"
	// GuardrailHookRemoving: the feature was turned off while the box could
	// not be reached; the drop-in is removed when the box next runs.
	GuardrailHookRemoving GuardrailHookSwitch = "removing"
)

// TraceModeKey is the Incus config key storing a box's agent task trace
// switch (#4383). It only has an effect while the guardrail hook is on.
const TraceModeKey = "user.containarium.trace_mode"

// TraceModeSwitch is the value of TraceModeKey.
type TraceModeSwitch string

const (
	// TraceModeOff is the absent key.
	TraceModeOff TraceModeSwitch = ""
	// TraceModeOneSession: the box runs one coding agent session at a time,
	// and its hooks record trace rows.
	TraceModeOneSession TraceModeSwitch = "one-session"
	// TraceModeRemoving: the trace was switched off while the box could not
	// be reached; the switch file is removed when the box next runs.
	TraceModeRemoving TraceModeSwitch = "removing"
)

// AutoSleepEnabledKey is the Incus config key storing the per-container
// auto-sleep opt-in flag (Phase 1 of the serverless feature).
const AutoSleepEnabledKey = "user.containarium.auto_sleep_enabled"

// IdleThresholdMinutesKey is the Incus config key storing the per-container
// idle threshold in minutes consumed by the Phase 2 auto-sleep ticker.
const IdleThresholdMinutesKey = "user.containarium.idle_threshold_minutes"

// LastStartedAtKey is the Incus config key storing the RFC3339 timestamp of
// the most recent StartContainer success. The Phase 2 auto-sleep ticker
// reads it to enforce its anti-thrash window (don't sleep a container
// within 2× the idle threshold of its last start).
const LastStartedAtKey = "user.containarium.last_started_at"

// TTLExpiresAtKey is the Incus config key storing the RFC3339 timestamp at
// which the container should be auto-deleted. Written by SetContainerTTL
// (PR following #299) and read by the ttlsweeper goroutine on every tick.
// Persisted on the Incus config (not a separate store) so it survives
// daemon restart with no extra plumbing.
const TTLExpiresAtKey = "user.containarium.ttl_expires_at"

// StoppedAtKey is the Incus config key storing the RFC3339 timestamp at
// which the container most recently transitioned to STOPPED. Written by
// StopContainer and cleared by StartContainer, so it measures how long a
// box has been continuously stopped — the clock the two-phase reaper's
// stopped→delete timer runs against (#525). Waking the box (start) clears
// it, which resets that timer.
const StoppedAtKey = "user.containarium.stopped_at"

// StopReasonKey is the Incus config key storing why the box last stopped
// (#3977): the StopReason enum name, written by StopContainer next to
// StoppedAtKey and cleared by StartContainer with it. Absent on a stopped box
// means the daemon did not see the stop (a guest shutdown, `incus stop`, a host
// restart, or a box stopped before the key existed), reported as UNKNOWN.
const StopReasonKey = "user.containarium.stop_reason"

// DeleteAfterStoppedSecondsKey is the Incus config key storing the
// per-container stopped→delete window in seconds (#525). When set (> 0) and
// the box has been STOPPED for longer than this, the ttlsweeper deletes it —
// reclaiming disk after the idle→stop step (#524) already reclaimed CPU/RAM.
// This is a SEPARATE opt-in from auto_sleep_enabled: a scale-to-zero box that
// merely sleeps must never be deleted just for being stopped; only a box that
// explicitly asked for stopped→delete gets reaped. Absent/0 = never delete on
// stop (today's behavior).
const DeleteAfterStoppedSecondsKey = "user.containarium.delete_after_stopped_seconds"

// StackKey is the Incus config key recording the software stack a box was
// created with (--stack), so list/get can report it after creation (#2163).
// Absent = no stack requested, or a box created before this key existed.
const StackKey = "user.containarium.stack"

// PodmanEnabledKey is the Incus config key recording whether a box was created
// with podman support (enable_podman), "true" or "false" (#2858). It is
// written on every create so a box created with podman off is distinguishable
// from one that predates the key. Absent = created before this key existed;
// those boxes keep reporting podman enabled, which is what status reported
// for every box before the key (see podmanEnabledFromConfig).
const PodmanEnabledKey = "user.containarium.podman_enabled"

// podmanEnabledFromConfig reads PodmanEnabledKey. Absent or unparseable means
// a box created before the key existed and reports true, the value status
// always returned for it; only an explicit "false" reports false.
func podmanEnabledFromConfig(cfg map[string]string) bool {
	v, err := strconv.ParseBool(cfg[PodmanEnabledKey])
	if err != nil {
		return true
	}
	return v
}

// DeletePolicyKey is the Incus config key carrying a box's delete policy
// (#284). A box set to DeletePolicyProtected is skipped by every automated /
// bulk deletion path — the ttlsweeper's auto-reap and `containarium prune` —
// so a "clean up leaked boxes" sweep can never take out a persistent runner.
// Absent/empty = unprotected (today's default: eligible for prune + reap).
const DeletePolicyKey = "user.containarium.delete_policy"

// DeletePolicyProtected marks a box that must never be auto-reaped or
// bulk-deleted (e.g. a persistent GitHub Actions runner). Deleting it takes a
// deliberate single-box delete, not a sweep. The value is a stable string
// contract: operators can set it directly (`incus config set <box>
// user.containarium.delete_policy protected`) and every deletion path honors it.
const DeletePolicyProtected = "protected"

// ToolAccessKey is the Incus config key carrying the tool-access level for
// platform-started (unattended) agent runs on a box (#2944). Absent = none
// recorded: those runs keep today's behaviour. Operators can set it directly
// (`incus config set <box> user.containarium.tool_access build_tools`).
const ToolAccessKey = "user.containarium.tool_access"

// PostStartPendingKey is the Incus config key a recipe deploy sets on a box
// before its post_start runs and removes once post_start succeeds (#3546).
// A box that still carries it was never fully prepared: its post_start
// failed, or the daemon stopped while it ran. A skill or crew run that finds
// it on the box it would reuse runs post_start again instead of skipping it.
// The value is PostStartPendingValue; absent means prepared (or a box made
// before the key existed).
const PostStartPendingKey = "user.containarium.post_start_pending"

// AgentBoxSkillKey and AgentBoxOwnerKey are stamped on an agent skill box
// made for one owner (an org) when it is created: the full skill id and the
// SHA-256 hex digest of the owner id. The daemon compares both with the run
// that would reuse the box and fails closed on any mismatch. A shared
// per-skill box carries neither.
const (
	AgentBoxSkillKey = "user.containarium.agent_box_skill"
	AgentBoxOwnerKey = "user.containarium.agent_box_owner"
)

// DockerRuntimeRestartKey is the instance config key the daemon-startup
// Docker upgrade writes after it restarts Docker in a box to load the
// Containarium runtime (#4135); pkg/core/container holds its value type. The
// upgrade runs in every running non-core instance with Docker, including ones
// created directly in Incus, so it is a posture marker, not ownership.
const DockerRuntimeRestartKey = "user.containarium.docker_runtime_restart"

// PostStartPendingValue is the value PostStartPendingKey is set to.
const PostStartPendingValue = "true"

// postStartPendingFromConfig reads PostStartPendingKey. Only the exact value
// PostStartPendingValue counts as pending.
func postStartPendingFromConfig(cfg map[string]string) bool {
	return cfg[PostStartPendingKey] == PostStartPendingValue
}

// The recorded tool-access values. A stable string contract, like
// DeletePolicyProtected; the proto enum BoxToolAccess is the typed API.
const (
	ToolAccessNone       = "none"
	ToolAccessBuildTools = "build_tools"
	ToolAccessShell      = "shell"
	ToolAccessFullSudo   = "full_sudo"
)

// DefaultIdleThresholdMinutes is the fallback used when the threshold
// config key is missing or unparseable.
const DefaultIdleThresholdMinutes = 15

// parseStoppedAt reads the stopped-at timestamp from an Incus config map.
// Missing/unparseable → zero time ("not known to be stopped"), so a corrupt
// key never trips a false-positive delete.
func parseStoppedAt(cfg map[string]string) time.Time {
	raw, ok := cfg[StoppedAtKey]
	if !ok || raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}

// parseDeleteAfterStoppedSeconds reads the stopped→delete window. Missing,
// unparseable, or <= 0 → 0, which the reaper treats as "no stopped→delete"
// (the safe default — never reap a stopped box unless it opted in).
func parseDeleteAfterStoppedSeconds(cfg map[string]string) int64 {
	raw, ok := cfg[DeleteAfterStoppedSecondsKey]
	if !ok || raw == "" {
		return 0
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// parseIdleThresholdMinutes reads the threshold key from an Incus
// config map, falling back to the default for empty/garbage values.
func parseIdleThresholdMinutes(cfg map[string]string) int32 {
	raw, ok := cfg[IdleThresholdMinutesKey]
	if !ok || raw == "" {
		return DefaultIdleThresholdMinutes
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return DefaultIdleThresholdMinutes
	}
	return safecast.I32(n)
}

// parseLastStartedAt reads the last-started timestamp from an Incus config
// map. Missing or unparseable values yield the zero time — callers treat
// that as "unknown" rather than a real moment in epoch history.
func parseLastStartedAt(cfg map[string]string) time.Time {
	raw, ok := cfg[LastStartedAtKey]
	if !ok || raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}

// parseTTLExpiresAt reads the TTL-expiry timestamp from an Incus config
// map. Missing or unparseable values yield the zero time — the read-path
// (toProtoContainer) and the sweeper both treat the zero value as "no
// TTL set" so a corrupt key never 5xx's the list endpoint or trips
// false-positive deletions.
func parseTTLExpiresAt(cfg map[string]string) time.Time {
	raw, ok := cfg[TTLExpiresAtKey]
	if !ok || raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}

// ContainerMetrics holds runtime metrics for a container
type ContainerMetrics struct {
	Name             string
	CPUUsageSeconds  int64 // CPU usage in seconds
	MemoryUsageBytes int64 // Current memory usage in bytes
	MemoryLimitBytes int64 // Memory limit in bytes
	DiskUsageBytes   int64 // Root disk usage in bytes
	NetworkRxBytes   int64 // Network bytes received
	NetworkTxBytes   int64 // Network bytes transmitted
	ProcessCount     int32 // Number of running processes

	// CFS bandwidth-throttling counters from the container's cgroup cpu.stat,
	// cumulative like CPUUsageSeconds. All zero means "no signal available"
	// (see cpuThrottle in cpu_stat.go), not "never throttled".
	CPUNrPeriods     int64 // CFS periods elapsed
	CPUNrThrottled   int64 // CFS periods in which the container was throttled
	CPUThrottledUsec int64 // Total time spent throttled, in microseconds
}

// ServerInfo holds information about the Incus server
type ServerInfo struct {
	Version       string
	KernelVersion string
	// Memory totals reported by the daemon. A zero total means unreported
	// (local mode or an older daemon), so the CLI omits the memory block.
	TotalMemoryBytes     int64
	AvailableMemoryBytes int64
	// CPUBudget is the daemon's tenant / core / physical CPU breakdown and
	// admission-gate posture (#2284). Nil when the source did not report
	// one — local Incus mode, or a daemon that predates the field.
	CPUBudget *CPUBudget
	// StoragePools is each storage pool's fill as the daemon's capacity
	// monitor last read it (#2823). Nil in local mode or from an older daemon.
	StoragePools []StoragePoolCapacity
}

// DefaultSocketPath is the Incus unix socket path used by New() and by any
// caller that wants the same default New() uses while still picking its
// own constructor variant (e.g. NewWithSocketAndTimeout).
const DefaultSocketPath = "/var/lib/incus/unix.socket"

// New creates a new Incus client
// Connects to the local Incus daemon via Unix socket
func New() (*Client, error) {
	return NewWithSocket(DefaultSocketPath)
}

// NewWithSocket creates a new Incus client with a specific socket path.
//
// This client has no per-call HTTP timeout (nil ConnectionArgs leaves
// http.Client.Timeout at its zero value, i.e. unbounded) — every other
// daemon code path uses this deliberately, since legitimate long-running
// operations (image pulls, container creation, migrations, ...) go through
// it. Do not add a timeout here; use NewWithSocketAndTimeout for a call
// site that specifically needs one (#1483).
func NewWithSocket(socketPath string) (*Client, error) {
	server, err := incus.ConnectIncusUnix(socketPath, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Incus: %w", err)
	}

	return &Client{server: server, socketPath: socketPath}, nil
}

// NewWithSocketAndTimeout creates a new Incus client whose every HTTP call
// over the unix socket is bounded by timeout (via http.Client.Timeout).
//
// Why this exists (#1483): the incus SDK's InstanceServer interface has no
// per-call context.Context parameter, so a per-call deadline can only be
// set once, at construction, via ConnectionArgs.HTTPClient. On a byoc node
// where incusd is still busy initializing storage right after boot, a
// single GetInstance/GetInstanceNames round-trip made through the
// unbounded client NewWithSocket returns can block for as long as the
// SDK's own transport-level ResponseHeaderTimeout (3600s) — far past any
// reasonable "is it ready yet" polling loop's outer bound, and long enough
// that the loop never gets to retry because the goroutine is parked
// inside that one call rather than spinning through the loop.
//
// This is intentionally scoped to callers that can tolerate a bounded call
// failing and simply retrying (e.g. the daemon's core-container boot-readiness
// wait) — not a replacement for the shared, long-lived client used
// elsewhere, which legitimately needs to support slow, long-running
// operations without an artificial deadline cutting them off.
func NewWithSocketAndTimeout(socketPath string, timeout time.Duration) (*Client, error) {
	server, err := incus.ConnectIncusUnix(socketPath, &incus.ConnectionArgs{
		HTTPClient: &http.Client{Timeout: timeout},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Incus: %w", err)
	}

	return &Client{server: server, socketPath: socketPath}, nil
}

// parseImageSource parses an image string and returns the appropriate InstanceSource
// Handles formats like:
//   - "images:ubuntu/24.04" -> remote from images.linuxcontainers.org
//   - "ubuntu/24.04" -> defaults to images.linuxcontainers.org (most common)
//   - "ubuntu:24.04" -> remote from cloud-images.ubuntu.com
//   - "ubuntu" -> local alias
func parseImageSource(image string) api.InstanceSource {
	source := api.InstanceSource{
		Type: "image",
	}

	// Check if it's a remote image (contains ":")
	if strings.Contains(image, ":") {
		parts := strings.SplitN(image, ":", 2)
		remote := parts[0]
		alias := parts[1]

		// Map common remote names to their URLs
		switch remote {
		case "images":
			source.Server = "https://images.linuxcontainers.org"
			source.Protocol = "simplestreams"
			source.Alias = alias
		case "ubuntu":
			source.Server = "https://cloud-images.ubuntu.com/releases"
			source.Protocol = "simplestreams"
			source.Alias = alias
		case "ubuntu-daily":
			source.Server = "https://cloud-images.ubuntu.com/daily"
			source.Protocol = "simplestreams"
			source.Alias = alias
		default:
			// Unknown remote, try as local alias
			source.Alias = image
		}
	} else if strings.Contains(image, "/") {
		// Format like "ubuntu/24.04" without remote prefix
		// Default to images.linuxcontainers.org which is most commonly used
		source.Server = "https://images.linuxcontainers.org"
		source.Protocol = "simplestreams"
		source.Alias = image
	} else {
		// Simple name like "ubuntu" - treat as local alias
		source.Alias = image
	}

	return source
}

// CreateContainer creates a new container with the specified configuration
func (c *Client) CreateContainer(config ContainerConfig) error {
	// Debug: Log the image being used
	fmt.Printf("[DEBUG] CreateContainer - Image: '%s'\n", config.Image)

	// Prepare instance creation request
	instanceType := config.InstanceType
	if instanceType == "" {
		instanceType = api.InstanceTypeContainer
	}
	req := api.InstancesPost{
		Name: config.Name,
		Type: instanceType,
	}

	// Parse image source - handle remote images like "images:ubuntu/24.04"
	req.Source = parseImageSource(config.Image)

	// Debug: Log the parsed source
	fmt.Printf("[DEBUG] CreateContainer - Source: Type=%s, Server=%s, Protocol=%s, Alias=%s\n",
		req.Source.Type, req.Source.Server, req.Source.Protocol, req.Source.Alias)

	// Set container configuration
	req.Config = make(map[string]string)

	// Resource limits. CPU may be a whole-core count, a CPU set, or a
	// fractional request (millicpu / decimal) — translate to the correct
	// Incus key(s): limits.cpu always, plus limits.cpu.allowance for the
	// CFS-bandwidth throttle on numeric (non-CPU-set) requests. See
	// issues #401 and #1029.
	if config.CPU != "" {
		cl, err := parseCPULimit(config.CPU)
		if err != nil {
			return err
		}
		if cl.Count != "" {
			req.Config["limits.cpu"] = cl.Count
		}
		if cl.Allowance != "" {
			req.Config["limits.cpu.allowance"] = cl.Allowance
		}
	}
	if config.Memory != "" {
		req.Config["limits.memory"] = config.Memory
	}

	// Docker support (nesting)
	if config.EnableNesting {
		req.Config["security.nesting"] = "true"
		req.Config["security.syscalls.intercept.mknod"] = "true"
		req.Config["security.syscalls.intercept.setxattr"] = "true"
	}

	// Full Docker-in-Docker support (privileged mode with AppArmor disabled)
	// This is required for Docker to run properly inside the container
	if config.EnablePodmanPrivileged {
		req.Config["security.privileged"] = "true"
		appendRawLXC(req.Config, "lxc.apparmor.profile=unconfined")
	}

	// PCI device enumeration isn't namespaced by the Linux kernel (unlike
	// network/mount/PID), so even an unprivileged container with no GPU
	// device attached can read /proc/bus/pci/devices and
	// /sys/bus/pci/devices to fingerprint the host's hardware — including
	// whether it has a GPU and its exact model (security#951). Mask both
	// for containers that weren't granted a GPU device; a GPU-passthrough
	// container legitimately needs to see its own device, so this only
	// applies when no GPU was requested.
	if len(config.GPUs) == 0 {
		appendRawLXC(req.Config, pciMaskRawLXC)
	}

	// Auto-start on boot
	if config.AutoStart {
		req.Config["boot.autostart"] = "true"
	}

	// Caller-owned instance config (see ExtraConfig).
	for k, v := range config.ExtraConfig {
		req.Config[k] = v
	}

	// Environment variables — Incus stores these as `environment.<KEY>`
	// entries in the config map. Visible to login shells and to
	// systemd-managed processes inside the container.
	for k, v := range config.Env {
		req.Config["environment."+k] = v
	}

	// Device configuration
	req.Devices = make(map[string]map[string]string)

	// Root disk device
	if config.Disk != nil {
		req.Devices["root"] = config.Disk.ToMap()
		fmt.Printf("[DEBUG] CreateContainer - Disk: path=%s, pool=%s, size=%s\n",
			config.Disk.Path, config.Disk.Pool, config.Disk.Size)
	}

	// Network interface device
	if config.NIC != nil {
		req.Devices[config.NIC.Name] = config.NIC.ToMap()
		if config.NIC.IPv4Address != "" {
			fmt.Printf("[DEBUG] CreateContainer - NIC: name=%s, network=%s, static_ip=%s\n",
				config.NIC.Name, config.NIC.Network, config.NIC.IPv4Address)
		}
	}

	// GPU device passthrough. Each attached GPU is a distinct Incus device:
	// the first keeps the legacy name "gpu" (byte-identical to the old
	// single-GPU config), the rest are "gpu1", "gpu2", ... — Incus device
	// names must be unique within a container.
	for i, g := range config.GPUs {
		name := gpuDeviceName(i)
		req.Devices[name] = g.ToMap()
		fmt.Printf("[DEBUG] CreateContainer - GPU[%s]: id=%s, pci=%s\n", name, g.ID, g.PCI)
	}

	// Create the container
	if config.ManagedToolchainRoot != "" {
		req.Devices["toolchains"] = toolchainDevice(config.ManagedToolchainRoot)
	}
	op, err := c.server.CreateInstance(req)
	if err != nil {
		return fmt.Errorf("failed to create container: %w", err)
	}

	// Long class: creating may pull and unpack an image (#3470).
	if err := waitOp(context.Background(), "create "+config.Name, op, longOpTimeout); err != nil {
		return fmt.Errorf("failed to create container (operation failed): %w", err)
	}

	return nil
}

// StartContainer starts a container
func (c *Client) StartContainer(name string) error {
	reqState := api.InstanceStatePut{
		Action:  "start",
		Timeout: 30,
	}

	op, err := c.server.UpdateInstanceState(name, reqState, "")
	if err != nil {
		return fmt.Errorf("failed to start container: %w", err)
	}

	if err := waitOp(context.Background(), "start "+name, op, opTimeout); err != nil {
		return fmt.Errorf("failed to start container (operation failed): %w", err)
	}

	return nil
}

// StopContainer stops a container
func (c *Client) StopContainer(name string, force bool) error {
	reqState := api.InstanceStatePut{
		Action:  "stop",
		Timeout: 30,
		Force:   force,
	}

	op, err := c.server.UpdateInstanceState(name, reqState, "")
	if err != nil {
		return fmt.Errorf("failed to stop container: %w", err)
	}

	if err := waitOp(context.Background(), "stop "+name, op, opTimeout); err != nil {
		return fmt.Errorf("failed to stop container (operation failed): %w", err)
	}

	return nil
}

// FreezeContainer pauses a running instance through the cgroup freezer.
// Memory and disk are kept; the instance reports status "Frozen" until
// UnfreezeContainer. This is the process responder's FREEZE action (#2636).
func (c *Client) FreezeContainer(name string) error {
	return c.updateState(name, "freeze")
}

// UnfreezeContainer resumes a frozen instance.
func (c *Client) UnfreezeContainer(name string) error {
	return c.updateState(name, "unfreeze")
}

func (c *Client) updateState(name, action string) error {
	op, err := c.server.UpdateInstanceState(name, api.InstanceStatePut{Action: action, Timeout: 30}, "")
	if err != nil {
		return fmt.Errorf("failed to %s container: %w", action, err)
	}
	if err := waitOp(context.Background(), action+" "+name, op, opTimeout); err != nil {
		return fmt.Errorf("failed to %s container (operation failed): %w", action, err)
	}
	return nil
}

// DeleteContainer deletes a container
func (c *Client) DeleteContainer(name string) error {
	// The instance id goes to the delete observers (#2835), so they can tell
	// this instance from a later one created under the same name.
	var instanceID string
	if inst, _, err := c.server.GetInstance(name); err == nil {
		instanceID = inst.Config[InstanceIDKey]
	} else {
		log.Printf("[incus] delete %s: read its instance id first: %v (delete observers get none)", name, err)
	}
	op, err := c.server.DeleteInstance(name)
	if err != nil {
		return fmt.Errorf("failed to delete container: %w", err)
	}

	if err := waitOp(context.Background(), "delete "+name, op, deleteOpTimeout); err != nil {
		return fmt.Errorf("failed to delete container (operation failed): %w", err)
	}

	notifyContainerDeleted(name, instanceID)
	return nil
}

// ListContainers lists all containers
// listContainersConcurrency bounds how many containers' details
// (GetInstance + GetInstanceState) ListContainers fetches from Incus at
// once. Found live (#1532): fetching sequentially — one GetInstance plus
// one GetInstanceState round-trip per container, one after another — made
// `containarium list` itself exceed a 10s client deadline past ~180
// containers on one host (roughly 2 round-trips x 180 = 360 sequential
// Incus API calls). 32 is generous headroom over Incus's own local
// unix-socket API, which is designed for concurrent HTTP-style access;
// pick a number that keeps `list` well under a second at a few hundred
// containers without hammering the Incus daemon.
const listContainersConcurrency = 32

func (c *Client) ListContainers() ([]ContainerInfo, error) {
	// Get list of instance names (both containers and VMs)
	names, err := c.server.GetInstanceNames(api.InstanceTypeAny)
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	return fetchAllConcurrently(names, listContainersConcurrency, c.fetchContainerInfo), nil
}

// GetInstanceNames returns every instance name on this backend — the cheap
// (1 round-trip) first half of ListContainers, exposed separately so a
// caller that mostly cares "did the set of names change" doesn't have to
// pay for every container's full details just to find out (#1541).
func (c *Client) GetInstanceNames() ([]string, error) {
	names, err := c.server.GetInstanceNames(api.InstanceTypeAny)
	if err != nil {
		return nil, fmt.Errorf("failed to list instance names: %w", err)
	}
	return names, nil
}

// GetContainerWithNetwork fetches one container's full info including
// network/IP state — the same per-container work ListContainers does for
// every container, for exactly one. Unlike GetContainer (1 round-trip, no
// network lookup), this costs 2 (GetInstance + GetInstanceState), the same
// as one iteration of ListContainers' fan-out. For a caller that needs the
// IP of one specific, already-known container name.
func (c *Client) GetContainerWithNetwork(name string) (*ContainerInfo, error) {
	info, ok := c.fetchContainerInfo(name)
	if !ok {
		return nil, fmt.Errorf("container not found: %s", name)
	}
	return &info, nil
}

// fetchAllConcurrently runs fetch(name) for every name with at most
// concurrency in flight at once, returning only the results fetch reported
// ok for (in no particular order — callers that need a stable order sort
// afterward). Split out from ListContainers, real Incus calls injected only
// via fetch, so the fan-out/skip logic is testable without a live Incus
// server — same "generic loop, production function injected by the caller"
// shape as waitForIP in wait_network.go.
func fetchAllConcurrently[T any](names []string, concurrency int, fetch func(name string) (T, bool)) []T {
	results := make([]T, len(names))
	found := make([]bool, len(names))

	var g errgroup.Group
	g.SetLimit(concurrency)
	for i, name := range names {
		i, name := i, name
		g.Go(func() error {
			v, ok := fetch(name)
			results[i] = v
			found[i] = ok
			return nil
		})
	}
	_ = g.Wait() // fetch never returns an error of its own; per-item failures are dropped via found[i]

	out := make([]T, 0, len(names))
	for i, ok := range found {
		if ok {
			out = append(out, results[i])
		}
	}
	return out
}

// fetchContainerInfo fetches one container's full ListContainers entry.
// The second return is false when the container's details couldn't be
// fetched (e.g. deleted between GetInstanceNames and GetInstance) — the
// same "skip it" behavior ListContainers had inline before this was
// split out for concurrent use.
func (c *Client) fetchContainerInfo(name string) (ContainerInfo, bool) {
	// Get full instance details for each container
	inst, _, err := c.server.GetInstance(name)
	if err != nil {
		return ContainerInfo{}, false // Skip containers we can't get details for
	}
	info := containerInfoFromInstance(inst)

	// Get IP address - need to get state separately
	state, _, err := c.getInstanceStateWithRetry("list "+inst.Name, inst.Name)
	if err == nil {
		applyInstanceState(&info, state)
	}
	return info, true
}

// ListContainersFull returns what ListContainers returns, in one Incus request
// (GET /1.0/instances?recursion=2, which carries every instance's state)
// instead of one GetInstance plus one GetInstanceState per instance (#3050).
// For a caller that lists every instance on a short cadence, such as the
// network-policy reconcile loop. Unlike ListContainers, a failure fails the
// whole list rather than skipping the instances it could not read.
func (c *Client) ListContainersFull() ([]ContainerInfo, error) {
	insts, err := c.server.GetInstancesFull(api.InstanceTypeAny)
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}
	out := make([]ContainerInfo, 0, len(insts))
	for i := range insts {
		info := containerInfoFromInstance(&insts[i].Instance)
		if insts[i].State != nil {
			applyInstanceState(&info, insts[i].State)
		}
		out = append(out, info)
	}
	return out, nil
}

// applyInstanceState fills the fields ListContainers takes from an instance's
// state: its init pid and primary address.
func applyInstanceState(info *ContainerInfo, state *api.InstanceState) {
	info.Pid = state.Pid
	if state.Network != nil {
		info.IPAddress = primaryNetworkInterface(state.Network)
	}
}

// containerInfoFromInstance maps an instance's config and devices to its
// ListContainers entry (everything but the state fields).
func containerInfoFromInstance(inst *api.Instance) ContainerInfo {
	{
		info := ContainerInfo{
			Name:                      inst.Name,
			State:                     inst.Status,
			InstanceType:              inst.Type,
			CreatedAt:                 inst.CreatedAt,
			Labels:                    extractLabelsFromConfig(inst.Config),
			Role:                      Role(inst.Config[RoleKey]),
			Tenant:                    inst.Config[TenantLabelKey],
			Managed:                   hasContainariumConfig(inst.Config),
			MonitoringEnabled:         inst.Config["environment.OTEL_EXPORTER_OTLP_ENDPOINT"] != "",
			AutoSleepEnabled:          inst.Config[AutoSleepEnabledKey] == "true",
			Held:                      inst.Config[HoldKey] == "true",
			GuardrailHook:             GuardrailHookSwitch(inst.Config[GuardrailHookKey]),
			TraceMode:                 TraceModeSwitch(inst.Config[TraceModeKey]),
			IdleThresholdMinutes:      parseIdleThresholdMinutes(inst.Config),
			LastStartedAt:             parseLastStartedAt(inst.Config),
			TTLExpiresAt:              parseTTLExpiresAt(inst.Config),
			StoppedAt:                 parseStoppedAt(inst.Config),
			StopReason:                inst.Config[StopReasonKey],
			StopPrevAutostart:         inst.Config[StopPrevAutostartKey],
			DeleteAfterStoppedSeconds: parseDeleteAfterStoppedSeconds(inst.Config),
			DeletePolicy:              inst.Config[DeletePolicyKey],
			ToolAccess:                inst.Config[ToolAccessKey],
			PostStartPending:          postStartPendingFromConfig(inst.Config),
			AgentBoxSkill:             inst.Config[AgentBoxSkillKey],
			AgentBoxOwner:             inst.Config[AgentBoxOwnerKey],
			ProvisioningWarnings:      provisioningWarningsFromConfig(inst.Config),
			Stack:                     inst.Config[StackKey],
			PodmanEnabled:             podmanEnabledFromConfig(inst.Config),
			Image:                     imageDescriptionFromConfig(inst.Config),
		}

		// Get CPU and memory limits from config
		if cpu := formatCPULimitFromConfig(inst.Config); cpu != "" {
			info.CPU = cpu
		}
		if mem, ok := inst.Config["limits.memory"]; ok {
			info.Memory = mem
		}

		// Parse devices for disk and GPU information
		for deviceName, device := range inst.Devices {
			deviceType, ok := device["type"]
			if !ok {
				continue
			}

			// Check for disk devices (root disk)
			if deviceType == "disk" && deviceName == "root" {
				if size, ok := device["size"]; ok {
					info.Disk = size
				}
			}

			// Check for GPU devices — a container may have several
			// (gpu, gpu1, gpu2, ...); collect every one.
			if deviceType == "gpu" {
				info.GPUs = append(info.GPUs, gpuDeviceIdentity(device))
			}
		}
		finalizeGPUInfo(&info)

		// If no disk size found, check expanded devices (includes profile devices)
		if info.Disk == "" {
			for deviceName, device := range inst.ExpandedDevices {
				deviceType, ok := device["type"]
				if !ok {
					continue
				}
				if deviceType == "disk" && deviceName == "root" {
					if size, ok := device["size"]; ok {
						info.Disk = size
					}
				}
			}
		}

		return info
	}
}

// GetContainer gets information about a specific container
func (c *Client) GetContainer(name string) (*ContainerInfo, error) {
	inst, _, err := c.server.GetInstance(name)
	if err != nil {
		return nil, fmt.Errorf("failed to get container: %w", err)
	}

	info := &ContainerInfo{
		Name:                 inst.Name,
		InstanceType:         inst.Type,
		State:                inst.Status,
		CreatedAt:            inst.CreatedAt,
		Labels:               extractLabelsFromConfig(inst.Config),
		Role:                 Role(inst.Config[RoleKey]),
		Tenant:               inst.Config[TenantLabelKey],
		Managed:              hasContainariumConfig(inst.Config),
		MonitoringEnabled:    inst.Config["environment.OTEL_EXPORTER_OTLP_ENDPOINT"] != "",
		AutoSleepEnabled:     inst.Config[AutoSleepEnabledKey] == "true",
		Held:                 inst.Config[HoldKey] == "true",
		GuardrailHook:        GuardrailHookSwitch(inst.Config[GuardrailHookKey]),
		TraceMode:            TraceModeSwitch(inst.Config[TraceModeKey]),
		IdleThresholdMinutes: parseIdleThresholdMinutes(inst.Config),
		LastStartedAt:        parseLastStartedAt(inst.Config),
		TTLExpiresAt:         parseTTLExpiresAt(inst.Config),
		StoppedAt:            parseStoppedAt(inst.Config),
		StopReason:           inst.Config[StopReasonKey],
		StopPrevAutostart:    inst.Config[StopPrevAutostartKey],
		DeletePolicy:         inst.Config[DeletePolicyKey],
		ToolAccess:           inst.Config[ToolAccessKey],
		PostStartPending:     postStartPendingFromConfig(inst.Config),
		AgentBoxSkill:        inst.Config[AgentBoxSkillKey],
		AgentBoxOwner:        inst.Config[AgentBoxOwnerKey],
		ProvisioningWarnings: provisioningWarningsFromConfig(inst.Config),
		Stack:                inst.Config[StackKey],
		PodmanEnabled:        podmanEnabledFromConfig(inst.Config),
		Image:                imageDescriptionFromConfig(inst.Config),
	}

	// Get resource limits
	if cpu := formatCPULimitFromConfig(inst.Config); cpu != "" {
		info.CPU = cpu
	}
	if mem, ok := inst.Config["limits.memory"]; ok {
		info.Memory = mem
	}

	// Parse devices for disk and GPU information
	// First check instance-specific devices
	for deviceName, device := range inst.Devices {
		deviceType, ok := device["type"]
		if !ok {
			continue
		}

		// Check for disk devices (root disk)
		if deviceType == "disk" && deviceName == "root" {
			if size, ok := device["size"]; ok {
				info.Disk = size
			}
		}

		// Check for GPU devices — a container may have several
		// (gpu, gpu1, gpu2, ...); collect every one.
		if deviceType == "gpu" {
			info.GPUs = append(info.GPUs, gpuDeviceIdentity(device))
		}
	}
	finalizeGPUInfo(info)

	// If no disk size found, check expanded devices (includes profile devices)
	if info.Disk == "" {
		for deviceName, device := range inst.ExpandedDevices {
			deviceType, ok := device["type"]
			if !ok {
				continue
			}
			if deviceType == "disk" && deviceName == "root" {
				if size, ok := device["size"]; ok {
					info.Disk = size
				}
			}
		}
	}

	// Get IP address - need to get state separately
	state, _, err := c.getInstanceStateWithRetry("get "+name, name)
	if err == nil && state.Network != nil {
		info.IPAddress = primaryNetworkInterface(state.Network)
	}

	return info, nil
}

// execMaxAttempts bounds retries of an incus exec on the transient
// PID-tracking failure (see isTransientExecErr). 4 attempts with the
// linear backoff below is ~1s total — enough to ride out the race
// without masking a genuinely wedged container.
const execMaxAttempts = 4

// execBackoffBase is the linear backoff unit between exec retries. A var
// (not const) so tests can zero it; production keeps the default.
var execBackoffBase = 150 * time.Millisecond

// isTransientExecErr reports whether an incus exec error is the transient
// "Failed to retrieve PID of executing child process". incus intermittently
// fails to track the forked process — notably right after a container
// launches (init/cgroup not fully settled) or under concurrent exec load —
// so the command never actually ran. Retrying the exec absorbs it. The
// daemon's provisioning commands (systemctl enable, apt/pip install, etc.)
// are idempotent, so a retry is safe. A real non-zero command exit is a
// DIFFERENT error and is deliberately NOT matched here, so we never silently
// re-run a command that genuinely failed.
func isTransientExecErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Failed to retrieve PID of executing child process")
}

// execWithRetry runs attempt up to execMaxAttempts times, retrying ONLY the
// transient PID-tracking error with a linear backoff. attempt returns nil on
// success; any other (non-transient) error returns immediately.
func execWithRetry(what string, attempt func() error) error {
	var err error
	for i := 1; i <= execMaxAttempts; i++ {
		if err = attempt(); err == nil || !isTransientExecErr(err) || i == execMaxAttempts {
			return err
		}
		log.Printf("[incus] %s: transient exec error (attempt %d/%d), retrying: %v", what, i, execMaxAttempts, err)
		time.Sleep(time.Duration(i) * execBackoffBase)
	}
	return err
}

// stateMaxAttempts bounds retries of an incus GetInstanceState call on the
// transient "Instance not found" failure (see isTransientStateErr). Same
// 4-attempts/linear-backoff shape as execWithRetry — this is the
// GetInstanceState sibling of that fix, for the same class of liblxc-socket
// flakiness (OSS #931).
const stateMaxAttempts = 4

// stateBackoffBase is the linear backoff unit between GetInstanceState
// retries. A var (not const) so tests can zero it; production keeps the
// default.
var stateBackoffBase = 150 * time.Millisecond

// isTransientStateErr reports whether a GetInstanceState error is the
// transient "Instance not found" failure a running instance can
// spuriously report on some hosts (OSS #931): the daemon's single
// long-lived Incus connection gets wedged for one specific instance —
// `incus list` / `incus info` against the SAME host, at the SAME moment,
// correctly report it RUNNING — while GetInstanceState keeps returning
// "Instance not found" until a retry unwedges it. Retrying absorbs it; an
// instance that's ACTUALLY gone keeps returning this on every attempt and
// surfaces the same error once retries are exhausted, so this never masks
// a real deletion.
func isTransientStateErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Instance not found")
}

// getInstanceStateWithRetry runs c.server.GetInstanceState up to
// stateMaxAttempts times, retrying ONLY the transient "Instance not found"
// error (isTransientStateErr) with a linear backoff — the GetInstanceState
// sibling of execWithRetry.
func (c *Client) getInstanceStateWithRetry(what, name string) (*api.InstanceState, string, error) {
	return stateWithRetry(what, func() (*api.InstanceState, string, error) {
		return c.server.GetInstanceState(name)
	})
}

// InitPID returns the host pid of the instance's init process (0 when it is
// not running). The process responder's kill path (#2638) uses it to
// re-check that a pid still belongs to the container before signalling it.
func (c *Client) InitPID(name string) (int64, error) {
	state, _, err := c.getInstanceStateWithRetry("init pid "+name, name)
	if err != nil {
		return 0, fmt.Errorf("get instance state %s: %w", name, err)
	}
	return state.Pid, nil
}

// stateWithRetry is the generic retry loop behind getInstanceStateWithRetry,
// split out (mirroring execWithRetry) so tests can exercise the retry/backoff
// behavior against a fake attempt func without a real Incus server.
func stateWithRetry(what string, attempt func() (*api.InstanceState, string, error)) (*api.InstanceState, string, error) {
	var state *api.InstanceState
	var etag string
	var err error
	for i := 1; i <= stateMaxAttempts; i++ {
		state, etag, err = attempt()
		if err == nil || !isTransientStateErr(err) || i == stateMaxAttempts {
			return state, etag, err
		}
		log.Printf("[incus] %s: transient state error (attempt %d/%d), retrying: %v", what, i, stateMaxAttempts, err)
		time.Sleep(time.Duration(i) * stateBackoffBase)
	}
	return state, etag, err
}

// ExitError is the error Exec and ExecWithTimeout return when the command ran
// and exited non-zero (#4162). A caller that expects a failure (a `test -x`
// probe, say) checks err == nil; one that needs the status uses errors.As.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("command exited with code %d", e.Code)
}

// exitStatus reads the command's return code from a finished exec operation
// and returns an *ExitError when it is non-zero. Not retried by
// execWithRetry: only the transient PID error is.
func exitStatus(op incus.Operation) error {
	if meta := op.Get().Metadata; meta != nil {
		if code, ok := meta["return"].(float64); ok && code != 0 {
			return &ExitError{Code: int(code)}
		}
	}
	return nil
}

// Exec executes a command inside a container and returns an *ExitError when
// it exits non-zero (#4162). The wait is bounded only by
// ExecOperationTimeout (#3470) — see ExecWithTimeout for a caller that needs
// a tighter deadline.
func (c *Client) Exec(containerName string, command []string) error {
	return c.ExecContext(context.Background(), containerName, command)
}

// ExecContext is Exec bounded by ctx. When ctx ends first, only the wait stops:
// the command is not killed and may still finish inside the container.
func (c *Client) ExecContext(ctx context.Context, containerName string, command []string) error {
	req := api.InstanceExecPost{
		Command:     command,
		WaitForWS:   true,
		Interactive: false,
	}
	return execWithRetry("exec "+containerName, func() error {
		op, err := c.server.ExecInstance(containerName, req, nil)
		if err != nil {
			return fmt.Errorf("failed to execute command: %w", err)
		}
		if err := waitOp(ctx, "exec "+containerName, op, execOpTimeout); err != nil {
			return fmt.Errorf("command execution failed: %w", err)
		}
		return exitStatus(op)
	})
}

// ExecWithTimeout is Exec bounded by an explicit deadline (cloud#1128):
// op.Wait() has no deadline of its own, so a wedged Incus operation — same
// class of liblxc-socket flakiness this file already retries around for
// GetInstanceState (isTransientStateErr, citing OSS #931) — blocks the
// caller forever instead of surfacing an error. Deliberately a separate
// method rather than a change to Exec's own behavior: Exec backs steps
// (package installs, stack setup) that can legitimately run for minutes,
// and a blanket default here would risk turning a slow-but-real operation
// into a false "wedged" failure.
func (c *Client) ExecWithTimeout(containerName string, command []string, timeout time.Duration) error {
	req := api.InstanceExecPost{
		Command:     command,
		WaitForWS:   true,
		Interactive: false,
	}
	return execWithRetry("exec "+containerName, func() error {
		op, err := c.server.ExecInstance(containerName, req, nil)
		if err != nil {
			return fmt.Errorf("failed to execute command: %w", err)
		}
		if err := waitWithTimeout(timeout, op.WaitContext); err != nil {
			return err
		}
		return exitStatus(op)
	})
}

// waitWithTimeout bounds wait (an Operation.WaitContext-shaped call) by
// timeout. Split out from ExecWithTimeout (mirroring waitForIP /
// stateWithRetry elsewhere in this file) so the bounding behavior is unit-
// tested without a real Incus server. A context.DeadlineExceeded is
// reported as "wedged" rather than merely "cancelled" — this caller never
// cancelled anything, so the distinction matters to whoever reads the log.
func waitWithTimeout(timeout time.Duration, wait func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := wait(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("command execution timed out after %s (operation never completed — likely wedged, not merely slow)", timeout)
	}
	if err != nil {
		return fmt.Errorf("command execution failed: %w", err)
	}
	return nil
}

// waitNetPollMin and waitNetPollMax bound the WaitForNetwork poll interval.
//
// This loop used to sleep a flat 1s between checks, which put a ~1s quantum
// on every container create: a DHCP lease landing at 300ms was not observed
// until 1s, and every caller of Manager.Create paid the difference. Opening
// at 25ms and backing off to 500ms sees a fast lease almost immediately,
// while a slow one — a Windows VM is given 120s — settles into a half-second
// cadence instead of thousands of round-trips on the Incus socket.
//
// vars, not consts, so tests can zero them; production keeps the defaults.
var (
	waitNetPollMin = 25 * time.Millisecond
	waitNetPollMax = 500 * time.Millisecond
)

// WaitForNetwork waits for the container to have a network IP.
func (c *Client) WaitForNetwork(containerName string, timeout time.Duration) (string, error) {
	return waitForIP(timeout, func() (string, error) {
		info, err := c.GetContainer(containerName)
		if err != nil {
			return "", err
		}
		return info.IPAddress, nil
	})
}

// waitForIP polls get until it returns a non-empty address or timeout
// elapses, backing off from waitNetPollMin to waitNetPollMax between
// attempts. An error from get is returned immediately — a lookup that fails
// is not a container that hasn't leased yet.
//
// Split out (mirroring stateWithRetry) so tests can exercise the polling
// against a fake get func without a real Incus server.
func waitForIP(timeout time.Duration, get func() (string, error)) (string, error) {
	deadline := time.Now().Add(timeout)
	poll := waitNetPollMin

	for {
		ip, err := get()
		if err != nil {
			return "", err
		}
		if ip != "" {
			return ip, nil
		}

		// Never sleep past the deadline: clamping here makes the last
		// attempt land on it rather than overshooting by a full interval,
		// which is what turned a 30s budget into a 31s one.
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return "", fmt.Errorf("timeout waiting for container network")
		}
		time.Sleep(min(poll, remaining))
		poll = min(poll*2, waitNetPollMax)
	}
}

// WaitForAgent waits for a VM's QEMU guest agent to be reachable, by
// retrying a no-op exec until it succeeds or timeout elapses.
//
// The guest agent connects over a vsock channel that is independent of
// the network interface WaitForNetwork observes: Incus reports the
// DHCP-leased IP as soon as the interface comes up, which is typically
// (and on a loaded host, can be significantly) BEFORE the agent's own
// handshake completes. Exec and file-push both require the agent, so a
// caller that treats network-ready as exec-ready races it and can
// observe Incus's own "VM agent isn't currently running" on an
// otherwise healthy, still-booting VM (containarium#1862).
func (c *Client) WaitForAgent(containerName string, timeout time.Duration) error {
	return waitForAgent(timeout, func() error {
		_, _, err := c.ExecWithOutput(containerName, []string{"true"})
		return err
	})
}

// waitForAgent polls attempt until it succeeds or timeout elapses,
// backing off from waitNetPollMin to waitNetPollMax between tries —
// the same shape as waitForIP, but inverted: here the error itself IS
// the "not ready yet" signal (the agent isn't reachable), so every
// error is retried instead of returned immediately.
//
// The deadline is checked before every attempt, not only after a
// failed one: attempt (an Incus exec) has no bound of its own, so a
// zero-or-negative budget — which IncusHost.WaitReady can hand in when
// the network wait alone consumed the caller's whole timeout — must
// never start one. It is checked again right after a successful
// attempt too, since an exec that was already in flight when the
// deadline passed would otherwise report success having silently
// overrun the caller's budget.
func waitForAgent(timeout time.Duration, attempt func() error) error {
	deadline := time.Now().Add(timeout)
	poll := waitNetPollMin
	var lastErr error

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if lastErr != nil {
				return fmt.Errorf("timeout waiting for VM guest agent: %w", lastErr)
			}
			return errors.New("timeout waiting for VM guest agent")
		}

		lastErr = attempt()
		if lastErr == nil {
			if time.Until(deadline) <= 0 {
				return errors.New("timeout waiting for VM guest agent: agent became reachable after the deadline")
			}
			return nil
		}

		time.Sleep(min(poll, time.Until(deadline)))
		poll = min(poll*2, waitNetPollMax)
	}
}

// GetContainerIP returns the IP address of a container, or empty string if not found
func (c *Client) GetContainerIP(containerName string) (string, error) {
	info, err := c.GetContainer(containerName)
	if err != nil {
		return "", err
	}
	return info.IPAddress, nil
}

// FindCaddyContainerIP returns the IP address of the running core Caddy
// container. The core Caddy is identified by its role label, or for a
// pre-label core container by its exact core name (see FindContainerByRole),
// never by a "caddy" substring: a tenant can name their own container
// anything, and a substring match would let it stand in for the core Caddy
// (#3371).
func (c *Client) FindCaddyContainerIP() (string, error) {
	info, err := c.FindContainerByRole(RoleCaddy)
	if err != nil || info.IPAddress == "" {
		return "", fmt.Errorf("no running Caddy container found")
	}
	return info.IPAddress, nil
}

// FindContainerByRole finds a running container with the given role label.
// Returns the first match. Falls back to name-based matching for containers
// created before role labels were introduced.
func (c *Client) FindContainerByRole(role Role) (*ContainerInfo, error) {
	containers, err := c.ListContainers()
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	// First pass: match by role label
	for i, ct := range containers {
		if ct.State != "Running" {
			continue
		}
		inst, _, err := c.server.GetInstance(ct.Name)
		if err != nil {
			continue
		}
		if Role(inst.Config[RoleKey]) == role {
			return &containers[i], nil
		}
	}

	// Fallback: name-based matching for pre-label containers
	for i, ct := range containers {
		if ct.State != "Running" {
			continue
		}
		switch role {
		case RolePostgres:
			if ct.Name == "containarium-core-postgres" {
				return &containers[i], nil
			}
		case RoleCaddy:
			// Exact name only: a substring match would accept a tenant
			// container whose name merely contains "caddy" (#3371).
			if ct.Name == "containarium-core-caddy" {
				return &containers[i], nil
			}
		case RoleVictoriaMetrics:
			if ct.Name == "containarium-core-victoriametrics" {
				return &containers[i], nil
			}
		case RoleSecurity:
			if ct.Name == "containarium-core-security" {
				return &containers[i], nil
			}
		}
	}

	return nil, fmt.Errorf("no running container found with role %s", role)
}

// UpdateContainerConfig sets a single config key on a container.
func (c *Client) UpdateContainerConfig(name, key, value string) error {
	inst, etag, err := c.server.GetInstance(name)
	if err != nil {
		return fmt.Errorf("failed to get container %s: %w", name, err)
	}
	inst.Config[key] = value
	op, err := c.server.UpdateInstance(name, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container config: %w", err)
	}
	return waitOp(context.Background(), "update config "+name, op, opTimeout)
}

// GetRawInstance returns the raw config map for a container.
func (c *Client) GetRawInstance(name string) (map[string]string, string, error) {
	inst, etag, err := c.server.GetInstance(name)
	if err != nil {
		return nil, "", fmt.Errorf("failed to get instance %s: %w", name, err)
	}
	return inst.Config, etag, nil
}

// DataDir is the Incus data directory this client talks to: the directory
// holding its unix socket (DefaultSocketPath's for a client without one). The
// network-policy enforcer reads the bridges' dnsmasq lease files under it.
func (c *Client) DataDir() string {
	if c.socketPath != "" {
		return filepath.Dir(c.socketPath)
	}
	return filepath.Dir(DefaultSocketPath)
}

// GetRawInstanceDevices returns an instance's expanded (profile-merged) device
// map: device name -> its config keys. The network-policy enforcer reads the
// primary NIC's `network`/`parent` and `ipv4.address` from it (#2618) — host-side
// configuration that root inside the instance cannot change, unlike the
// addresses the instance state reports from inside its own netns.
func (c *Client) GetRawInstanceDevices(name string) (map[string]map[string]string, error) {
	inst, _, err := c.server.GetInstance(name)
	if err != nil {
		return nil, fmt.Errorf("failed to get instance %s: %w", name, err)
	}
	return inst.ExpandedDevices, nil
}

// GetConsoleLog returns the instance's boot-time console ring-buffer log.
// The error is passed through as-is (wrapped with context) rather than
// swallowed here — an LXC container without a console device and a genuine
// backend failure both surface as an Incus API error, and only the caller
// has enough context (does it already know this is a container vs a VM?)
// to decide which one it's looking at.
func (c *Client) GetConsoleLog(name string) (string, error) {
	r, err := c.server.GetInstanceConsoleLog(name, nil)
	if err != nil {
		return "", fmt.Errorf("failed to get console log for %s: %w", name, err)
	}
	defer func() { _ = r.Close() }()

	// Capped at limitio.MaxConsoleLogBytes (#3684): the box writes this log.
	data, err := limitio.ReadAll(r, limitio.MaxConsoleLogBytes)
	if err != nil {
		return "", fmt.Errorf("failed to read console log for %s: %w", name, err)
	}
	return string(data), nil
}

// GetServerInfo gets information about the Incus server
func (c *Client) GetServerInfo() (*api.Server, error) {
	server, _, err := c.server.GetServer()
	if err != nil {
		return nil, fmt.Errorf("failed to get server info: %w", err)
	}
	return server, nil
}

// GPUInfo holds information about a GPU device
type GPUInfo struct {
	Vendor        string // e.g., "NVIDIA Corporation", "AMD", "Intel"
	Model         string // e.g., "GeForce RTX 4090", "NVIDIA A100"
	PCIAddress    string // e.g., "0000:0b:00.0"
	DriverVersion string // e.g., "570.86.15"
	CUDAVersion   string // NVIDIA only
	VRAMBytes     int64  // VRAM in bytes (when available)
}

// SystemResources holds system resource information
type SystemResources struct {
	TotalCPUs        int32
	CPUModel         string // e.g. "AMD EPYC 7B13" (first socket's name), empty when unavailable
	TotalMemoryBytes int64
	UsedMemoryBytes  int64
	TotalDiskBytes   int64
	UsedDiskBytes    int64
	UptimeSeconds    int64
	// CPU load averages (from /proc/loadavg)
	CPULoad1Min  float64
	CPULoad5Min  float64
	CPULoad15Min float64
	// GPU devices
	GPUs []GPUInfo
}

// StoragePoolSource is the slice of the Incus API the pool sum needs;
// incus.InstanceServer satisfies it and tests fake it.
type StoragePoolSource interface {
	GetStoragePools() ([]api.StoragePool, error)
	GetStoragePoolResources(name string) (*api.ResourcesStoragePool, error)
}

// PoolTotals is the summed capacity of the Incus storage pools that hold
// container workloads. Pools is how many pools contributed to the sums.
type PoolTotals struct {
	TotalBytes int64
	UsedBytes  int64
	Pools      int
}

// SumStoragePools sums Space.Total and Space.Used over every storage pool.
// A pool whose resources cannot be read is skipped; an error is returned
// only when the pool list itself cannot be read. It is the single source for
// both the capability profile (`backends profile`) and the cloud host status
// probe, so the two cannot disagree (#3449).
func SumStoragePools(src StoragePoolSource) (PoolTotals, error) {
	var t PoolTotals
	pools, err := src.GetStoragePools()
	if err != nil {
		return t, fmt.Errorf("failed to list storage pools: %w", err)
	}
	for _, pool := range pools {
		pr, err := src.GetStoragePoolResources(pool.Name)
		if err != nil {
			continue
		}
		t.TotalBytes += safecast.I64FromU64(pr.Space.Total)
		t.UsedBytes += safecast.I64FromU64(pr.Space.Used)
		t.Pools++
	}
	return t, nil
}

// StoragePoolTotals sums this daemon's storage pools (see SumStoragePools).
func (c *Client) StoragePoolTotals() (PoolTotals, error) {
	return SumStoragePools(c.server)
}

// applyPoolTotals records the pool sum on res; on a list error the disk
// figures stay zero, as before.
func applyPoolTotals(res *SystemResources, src StoragePoolSource) {
	if t, err := SumStoragePools(src); err == nil {
		res.TotalDiskBytes = t.TotalBytes
		res.UsedDiskBytes = t.UsedBytes
	}
}

// GetSystemResources gets system resource information from Incus
func (c *Client) GetSystemResources() (*SystemResources, error) {
	if c.socketPath == "" {
		return c.fetchSystemResources() // test doubles: no socket, no shared cache
	}
	return resourcesCacheFor(c.socketPath).get()
}

// fetchSystemResources performs the actual Incus reads (hardware discovery, pool list, each pool's usage). It has no
// deadline of its own: GetSystemResources runs it on a short-timeout client behind the cache, because
// GetServerResources can hang on a saturated host (#2325).
func (c *Client) fetchSystemResources() (*SystemResources, error) {
	resources, err := c.server.GetServerResources()
	if err != nil {
		return nil, fmt.Errorf("failed to get server resources: %w", err)
	}

	res := &SystemResources{
		TotalMemoryBytes: safecast.I64FromU64(resources.Memory.Total),
		UsedMemoryBytes:  safecast.I64FromU64(resources.Memory.Used),
	}

	// Count total CPU cores and capture the CPU model from the first socket.
	for _, socket := range resources.CPU.Sockets {
		if res.CPUModel == "" && socket.Name != "" {
			res.CPUModel = socket.Name
		}
		for _, core := range socket.Cores {
			res.TotalCPUs += safecast.I32(len(core.Threads))
		}
	}

	// Storage pool capacity (the same sum the host status probe reports).
	applyPoolTotals(res, c.server)

	// Get CPU load averages from /proc/loadavg
	load1, load5, load15, err := getCPULoadAvg()
	if err == nil {
		res.CPULoad1Min = load1
		res.CPULoad5Min = load5
		res.CPULoad15Min = load15
	}

	// Detect GPU devices
	for _, card := range resources.GPU.Cards {
		gpu := GPUInfo{
			PCIAddress:    card.PCIAddress,
			DriverVersion: card.DriverVersion,
		}
		if card.Vendor != "" {
			gpu.Vendor = card.Vendor
		} else if card.VendorID != "" {
			gpu.Vendor = card.VendorID
		}
		if card.Product != "" {
			gpu.Model = card.Product
		} else if card.ProductID != "" {
			gpu.Model = card.ProductID
		}
		// Enrich with NVIDIA-specific info
		if card.Nvidia != nil {
			if card.Nvidia.Model != "" {
				gpu.Model = card.Nvidia.Model
			}
			gpu.CUDAVersion = card.Nvidia.CUDAVersion
			gpu.DriverVersion = card.Nvidia.NVRMVersion
			gpu.Vendor = "NVIDIA"
		}
		res.GPUs = append(res.GPUs, gpu)
	}

	return res, nil
}

// getCPULoadAvg reads CPU load averages from /proc/loadavg
func getCPULoadAvg() (load1, load5, load15 float64, err error) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0, err
	}

	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("unexpected /proc/loadavg format")
	}

	load1, err = strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, 0, 0, err
	}
	load5, err = strconv.ParseFloat(fields[1], 64)
	if err != nil {
		return 0, 0, 0, err
	}
	load15, err = strconv.ParseFloat(fields[2], 64)
	if err != nil {
		return 0, 0, 0, err
	}

	return load1, load5, load15, nil
}

// SetConfig sets a configuration key for a container (e.g., limits.cpu, limits.memory)
// SetEnv sets an environment variable on an existing container. Thin
// wrapper over SetConfig with the `environment.` key prefix; used by
// migration adoption to re-stamp OTel env vars at the destination's
// collector IP. Idempotent on retry.
func (c *Client) SetEnv(containerName, key, value string) error {
	return c.SetConfig(containerName, "environment."+key, value)
}

// UnsetEnv removes an environment variable from a container's Incus
// config (i.e. deletes the `environment.<KEY>` config key entirely
// rather than setting it to empty). Idempotent — missing keys are
// not an error. Used by ToggleMonitoring's disable path so the SDK
// inside the container sees an absent OTEL_EXPORTER_OTLP_ENDPOINT
// (which makes it fall back to no-endpoint defaults) rather than
// the literal empty string (which some SDKs treat as a misconfig).
func (c *Client) UnsetEnv(containerName, key string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}
	configKey := "environment." + key
	if _, present := inst.Config[configKey]; !present {
		return nil
	}
	delete(inst.Config, configKey)
	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container config: %w", err)
	}
	return waitOp(context.Background(), "unset env "+containerName, op, opTimeout)
}

// GetContainerImageFingerprint returns the Incus-computed
// fingerprint of the image the container was created from.
// Incus stores this in `volatile.base_image` at create
// time; the fingerprint is the SHA-256 of the unified
// image archive.
//
// Phase 3.1 Phase-C uses this to assert that the image
// landed on disk matches the digest the operator declared
// at CreateContainer time — a defense-in-depth check
// against local-cache tampering. Returns empty + nil when
// the instance has no `volatile.base_image` (e.g., it was
// created via an alternative path that doesn't go through
// simplestreams pull). Returns an error only on Incus
// communication failure.
func (c *Client) GetContainerImageFingerprint(containerName string) (string, error) {
	inst, _, err := c.server.GetInstance(containerName)
	if err != nil {
		return "", fmt.Errorf("get instance for fingerprint: %w", err)
	}
	return inst.Config["volatile.base_image"], nil
}

// PublishImage publishes a (stopped) container as a local image and points
// alias at it (#1037). Re-baking is the expected lifecycle: an existing alias
// is re-pointed to the fresh image and the replaced image is reaped
// (best-effort), so the alias is always the newest bake and old bakes don't
// accumulate. Returns the new image fingerprint.
func (c *Client) PublishImage(containerName, alias string, properties map[string]string) (string, error) {
	// Remember the image currently behind the alias so it can be reaped
	// after the alias moves.
	var oldFingerprint string
	if a, _, err := c.server.GetImageAlias(alias); err == nil && a != nil {
		oldFingerprint = a.Target
	}

	op, err := c.server.CreateImage(api.ImagesPost{
		Source: &api.ImagesPostSource{
			Type: "instance",
			Name: containerName,
		},
		ImagePut: api.ImagePut{Properties: properties},
	}, nil)
	if err != nil {
		return "", fmt.Errorf("publish image from %s: %w", containerName, err)
	}
	if err := waitOp(context.Background(), "publish "+containerName, op, longOpTimeout); err != nil {
		return "", fmt.Errorf("publish image from %s: %w", containerName, err)
	}
	fingerprint, _ := op.Get().Metadata["fingerprint"].(string)
	if fingerprint == "" {
		return "", fmt.Errorf("publish image from %s: operation returned no fingerprint", containerName)
	}

	// Re-point the alias. DeleteImageAlias errors when the alias doesn't
	// exist — fine either way, CreateImageAlias below is authoritative.
	_ = c.server.DeleteImageAlias(alias)
	if err := c.server.CreateImageAlias(api.ImageAliasesPost{
		ImageAliasesEntry: api.ImageAliasesEntry{
			Name:                 alias,
			ImageAliasesEntryPut: api.ImageAliasesEntryPut{Target: fingerprint},
		},
	}); err != nil {
		return "", fmt.Errorf("alias %s -> %s: %w", alias, fingerprint, err)
	}

	// Reap the replaced image. Best-effort: a failure leaves an unaliased
	// image behind (disk cost), never a broken alias.
	if oldFingerprint != "" && oldFingerprint != fingerprint {
		if delOp, derr := c.server.DeleteImage(oldFingerprint); derr == nil {
			_ = waitOp(context.Background(), "delete image "+oldFingerprint, delOp, opTimeout)
		}
	}
	return fingerprint, nil
}

// GetImageAliasProperties resolves a local image alias and returns the
// image's properties. ok=false (no error) when the alias doesn't exist —
// callers treat that as "no baked image; use the slow path", not a failure.
func (c *Client) GetImageAliasProperties(alias string) (map[string]string, bool, error) {
	a, _, err := c.server.GetImageAlias(alias)
	if err != nil || a == nil {
		return nil, false, nil
	}
	img, _, err := c.server.GetImage(a.Target)
	if err != nil {
		return nil, false, fmt.Errorf("get image %s for alias %s: %w", a.Target, alias, err)
	}
	return img.Properties, true, nil
}

// imageDescriptionFromConfig returns a human-readable label for the image a
// container was launched from. Prefers Incus's auto-populated
// image.description (e.g. "Ubuntu 24.04 LTS server"), falling back to the
// volatile.base_image fingerprint when the description is missing — both
// are set by Incus itself at launch, so this needs no extra plumbing on
// either cloud-created or pre-existing BYOC containers. Empty when neither
// key is present (e.g. a container from a very old client).
func imageDescriptionFromConfig(config map[string]string) string {
	if desc := config["image.description"]; desc != "" {
		return desc
	}
	return config["volatile.base_image"]
}

// SetCPULimit updates a container's CPU limit, translating the request into
// the correct Incus key(s) — limits.cpu for the visible core count/set, plus
// limits.cpu.allowance for the CFS-bandwidth throttle on numeric requests
// (whole-core or fractional; CPU-set/pinning notation sets limits.cpu only).
// It clears both keys first so a resize between request shapes never leaves
// a stale, conflicting limit behind. See issues #401 and #1029.
func (c *Client) SetCPULimit(containerName, cpu string) error {
	cl, err := parseCPULimit(cpu)
	if err != nil {
		return err
	}

	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}

	delete(inst.Config, "limits.cpu")
	delete(inst.Config, "limits.cpu.allowance")
	if cl.Count != "" {
		inst.Config["limits.cpu"] = cl.Count
	}
	if cl.Allowance != "" {
		inst.Config["limits.cpu.allowance"] = cl.Allowance
	}

	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container config: %w", err)
	}
	if err := waitOp(context.Background(), "set cpu limit "+containerName, op, opTimeout); err != nil {
		return fmt.Errorf("failed to wait for config update: %w", err)
	}
	return nil
}

// SetCPUConfig writes limits.cpu and limits.cpu.allowance verbatim; an
// empty value unsets that key. See Backend.SetCPUConfig.
func (c *Client) SetCPUConfig(containerName, count, allowance string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}
	for key, value := range map[string]string{"limits.cpu": count, "limits.cpu.allowance": allowance} {
		if value == "" {
			delete(inst.Config, key)
		} else {
			inst.Config[key] = value
		}
	}
	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container config: %w", err)
	}
	if err := waitOp(context.Background(), "set cpu config "+containerName, op, opTimeout); err != nil {
		return fmt.Errorf("failed to wait for config update: %w", err)
	}
	return nil
}

func (c *Client) SetConfig(containerName, key, value string) error {
	// Get current container configuration
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}

	// Update the configuration
	inst.Config[key] = value

	// Apply the changes
	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container config: %w", err)
	}

	// Wait for the operation to complete
	err = waitOp(context.Background(), "set config "+containerName, op, opTimeout)
	if err != nil {
		return fmt.Errorf("failed to wait for config update: %w", err)
	}

	return nil
}

// UnsetConfig removes an arbitrary config key from a container's Incus
// config (deletes the key rather than setting it to empty). Mirrors
// UnsetEnv but for non-environment keys — used by SetContainerTTL's
// clear path so "no TTL" is represented by key absence rather than a
// stored empty string, which keeps parseTTLExpiresAt and the sweeper
// from having to special-case empty values. Idempotent — a missing
// key is not an error.
func (c *Client) UnsetConfig(containerName, key string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}
	if _, present := inst.Config[key]; !present {
		return nil
	}
	delete(inst.Config, key)
	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container config: %w", err)
	}
	if err := waitOp(context.Background(), "unset config "+containerName, op, opTimeout); err != nil {
		return fmt.Errorf("failed to wait for config update: %w", err)
	}
	return nil
}

// SetDeviceSize sets the size of a device (e.g., root disk)
func (c *Client) SetDeviceSize(containerName, deviceName, size string) error {
	// Get current container configuration
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}

	// Check if device exists
	device, exists := inst.Devices[deviceName]
	if !exists {
		return fmt.Errorf("device %s not found in container", deviceName)
	}

	// If the disk is full, Incus cannot write backup.yaml during UpdateInstance.
	// Detect this case and expand the ZFS quota to the requested size to unblock
	// the operation.
	if deviceName == "root" {
		if err := c.ensureZFSQuotaHeadroom(containerName, device["pool"], size); err != nil {
			fmt.Printf("Warning: ZFS quota pre-expand failed (non-fatal): %v\n", err)
		}
	}

	// Update the device size
	device["size"] = size
	inst.Devices[deviceName] = device

	// Apply the changes
	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update device size: %w", err)
	}

	// Wait for the operation to complete
	err = waitOp(context.Background(), "set device size "+containerName, op, opTimeout)
	if err != nil {
		return fmt.Errorf("failed to wait for device update: %w", err)
	}

	return nil
}

// ContainerDataset resolves the ZFS dataset backing a container's rootfs.
//
// Extracted from the quota-headroom path, which has computed this on real
// hosts since long before it was needed elsewhere — so this is the daemon's
// existing, exercised understanding of the layout rather than a fresh guess
// at it. Anything that needs to name a container's dataset (per-tenant
// encryption's dataset resolver, snapshot/rollback RPCs) should use this
// rather than rebuild the string.
//
// Empty pool uses the configured storage pool.
func (c *Client) ContainerDataset(containerName, pool string) (string, error) {
	if containerName == "" {
		return "", fmt.Errorf("container name is required")
	}
	if pool == "" {
		pool = c.StoragePool()
	}

	poolConfig, _, err := c.server.GetStoragePool(pool)
	if err != nil {
		return "", fmt.Errorf("failed to get storage pool %s: %w", pool, err)
	}
	return buildContainerDataset(poolConfig.Config["source"], poolConfig.Name, containerName), nil
}

// buildContainerDataset is the pure half, so the layout can be tested without
// an Incus server.
//
// Incus's rule is one segment: an instance's dataset is a `containers` child
// of the pool's ROOT dataset, and the pool's `source` is that root dataset.
//
// This used to append `/containers/containers/`, and the doubling was
// defended in a test as "incus's actual layout, not a typo". It was a typo of
// a kind — read off a real host's dataset name without noticing that the
// source already ended in `/containers`. On a daemon-provisioned pool
// (EnsureStorage sets source to incus-local/containers) the correct answer
// still READS as `incus-local/containers/containers/<name>`, which is how the
// extra segment survived review and got pinned by unit tests. A real pool
// settled it: #1336, and pkg/core/box/lxc's incus-tagged integration test is
// the assertion that can actually tell the two apart.
func buildContainerDataset(poolSource, poolName, containerName string) string {
	zfsPool := poolSource
	if zfsPool == "" {
		// A pool created without an explicit source uses its own name.
		zfsPool = poolName
	}
	return fmt.Sprintf("%s/containers/%s", zfsPool, containerName)
}

// ensureZFSQuotaHeadroom sets the property Incus uses for this instance volume
// to targetSize. SetDeviceSize uses this before changing a root disk size, so
// it is a persistent resize rather than the temporary device-update path.
func (c *Client) ensureZFSQuotaHeadroom(containerName, pool, targetSize string) error {
	if pool == "" {
		pool = c.StoragePool()
	}
	storagePool, _, err := c.server.GetStoragePool(pool)
	if err != nil {
		return fmt.Errorf("get storage pool %s: %w", pool, err)
	}
	if storagePool == nil || storagePool.Driver != "zfs" {
		return nil
	}
	quotaProperty, _, err := c.zfsQuotaProperties(containerName, pool, storagePool)
	if err != nil {
		return err
	}

	dataset, err := c.ContainerDataset(containerName, pool)
	if err != nil {
		return err
	}

	return c.setZFSProperty(dataset, quotaProperty, targetSize)
}

func (c *Client) getZFSProperty(dataset, property string) (string, error) {
	if c.zfsGetPropertyFn != nil {
		return c.zfsGetPropertyFn(dataset, property)
	}
	cmd := exec.Command("zfs", "get", "-Hp", "-o", "value", property, dataset) // #nosec G204 -- dataset is resolved by Incus
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("zfs get %s failed on %s: %w (output: %s)", property, dataset, err, string(output))
	}
	return strings.TrimSpace(string(output)), nil
}

func (c *Client) setZFSProperty(dataset, property, value string) error {
	if c.zfsSetPropertyFn != nil {
		return c.zfsSetPropertyFn(dataset, property, value)
	}
	cmd := exec.Command("zfs", "set", fmt.Sprintf("%s=%s", property, value), dataset) // #nosec G204 -- dataset is resolved by Incus
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("zfs set %s failed on %s: %w (output: %s)", property, dataset, err, string(output))
	}
	return nil
}

// GetContainerMetrics gets runtime metrics for a container
func (c *Client) GetContainerMetrics(name string) (*ContainerMetrics, error) {
	state, _, err := c.getInstanceStateWithRetry("metrics "+name, name)
	if err != nil {
		return nil, fmt.Errorf("failed to get container state: %w", err)
	}

	metrics := &ContainerMetrics{
		Name:         name,
		ProcessCount: safecast.I32(state.Processes),
	}

	// CPU usage (in nanoseconds, convert to seconds)
	if state.CPU.Usage > 0 {
		metrics.CPUUsageSeconds = state.CPU.Usage / 1000000000
	}

	// Memory usage
	if state.Memory.Usage > 0 {
		metrics.MemoryUsageBytes = state.Memory.Usage
	}
	if state.Memory.UsagePeak > 0 {
		metrics.MemoryLimitBytes = state.Memory.UsagePeak
	}

	// Disk usage (root filesystem). The ZFS / btrfs backends report
	// usage via state.Disk["root"].Usage natively. The "dir" backend
	// — used on lab boxes that don't have a zpool — leaves that
	// field at zero because the host filesystem has no per-container
	// quota accounting. Without a fallback, every dir-backed deploy
	// would show 0 B for disk usage in `list`, MCP `get_metrics`,
	// and the OTel collector, which is misleading enough that
	// operators stop trusting the field entirely. Walking the
	// container's rootfs gives us the same number `du -bs` would
	// (it IS what du does), at a cost that's acceptable for the
	// list-containers cardinality we expect.
	if rootDisk, ok := state.Disk["root"]; ok && rootDisk.Usage > 0 {
		metrics.DiskUsageBytes = rootDisk.Usage
	} else if rootfs := c.containerRootfsPath(name); rootfs != "" {
		if bytes, err := dirSize(rootfs); err == nil {
			metrics.DiskUsageBytes = bytes
		}
	}

	// Network usage (sum all interfaces except lo)
	for netName, network := range state.Network {
		if netName != "lo" {
			metrics.NetworkRxBytes += network.Counters.BytesReceived
			metrics.NetworkTxBytes += network.Counters.BytesSent
		}
	}

	// CFS throttling counters (#1573). Incus's own InstanceState reports CPU
	// *usage* but no throttling, so this reads the container's cgroup directly
	// on the host, resolved through the container's init PID. A container that
	// isn't running, a host that mounts cgroups differently, or a cgroup with
	// no bandwidth limit all leave the fields at zero rather than failing the
	// whole metrics read — throttling is a diagnostic signal, not a reason to
	// lose usage/memory/disk numbers.
	if t, ok := containerCPUThrottle(state.Pid); ok {
		metrics.CPUNrPeriods = t.NrPeriods
		metrics.CPUNrThrottled = t.NrThrottled
		metrics.CPUThrottledUsec = t.ThrottledUsec
	}

	return metrics, nil
}

// CheckVersion checks if the Incus version meets minimum requirements
// Returns a warning message if version is below 6.19 (Docker build support)
func (c *Client) CheckVersion() (string, error) {
	server, err := c.GetServerInfo()
	if err != nil {
		return "", fmt.Errorf("failed to get Incus version: %w", err)
	}

	version := server.Environment.ServerVersion

	// Parse version (format: "6.20" or "6.0.0")
	var major, minor int
	_, err = fmt.Sscanf(version, "%d.%d", &major, &minor)
	if err != nil {
		// Could not parse version, return warning but don't fail
		return fmt.Sprintf("WARNING: Could not parse Incus version '%s', Docker builds may fail if running Incus < 6.19", version), nil
	}

	// Check minimum version (6.19+)
	if major < 6 || (major == 6 && minor < 19) {
		return fmt.Sprintf("WARNING: Incus %s detected. Docker builds require Incus 6.19+ due to AppArmor bug (CVE-2025-52881).\nInstall from Zabbly repository: https://pkgs.zabbly.com/", version), nil
	}

	return "", nil // Version is OK
}

// NetworkConfig holds configuration for creating a network
type NetworkConfig struct {
	Name        string // Network name (default: "incusbr0")
	IPv4Address string // IPv4 address with CIDR (default: "10.100.0.1/24")
	IPv4NAT     bool   // Enable NAT (default: true)
}

// DefaultNetworkConfig returns a safe default network configuration
// Uses 10.100.0.0/24 to avoid conflicts with common subnets like 10.0.0.0/8
func DefaultNetworkConfig() NetworkConfig {
	return NetworkConfig{
		Name:        "incusbr0",
		IPv4Address: "10.100.0.1/24",
		IPv4NAT:     true,
	}
}

// EnsureNetwork creates a network if it doesn't exist
// Returns the network name
func (c *Client) EnsureNetwork(config NetworkConfig) (string, error) {
	if config.Name == "" {
		config.Name = "incusbr0"
	}
	if config.IPv4Address == "" {
		config.IPv4Address = "10.100.0.1/24"
	}

	// Check if network already exists
	networks, err := c.server.GetNetworkNames()
	if err != nil {
		return "", fmt.Errorf("failed to list networks: %w", err)
	}

	for _, n := range networks {
		if n == config.Name {
			// Network exists, return it
			return config.Name, nil
		}
	}

	// Create network
	networkReq := api.NetworksPost{
		Name: config.Name,
		Type: "bridge",
		NetworkPut: api.NetworkPut{
			Config: map[string]string{
				"ipv4.address": config.IPv4Address,
				"ipv4.nat":     fmt.Sprintf("%t", config.IPv4NAT),
			},
		},
	}

	if err := c.server.CreateNetwork(networkReq); err != nil {
		return "", fmt.Errorf("failed to create network %s: %w", config.Name, err)
	}

	return config.Name, nil
}

// EnsureStorage creates a storage pool if it doesn't exist, preferring a
// driver that gives every container its own volume.
//
// Selection order is zfs, then btrfs, then dir — see SelectStorageDriver. The
// `dir` driver is a last resort because it puts every tenant rootfs on one
// filesystem, so they share one journal and one tenant's writeback stalls
// another tenant's fsync (#1206). Landing on it produces a loud warning, or a
// hard failure under StoragePolicyRequireIsolation.
//
// An already-existing pool is re-checked rather than accepted silently: a
// backend provisioned on `dir` before this change never re-runs selection, so
// without the re-check it would stay quiet forever.
//
// Returns the storage pool name.
func (c *Client) EnsureStorage(name string) (string, error) {
	if name == "" {
		name = c.StoragePool()
	}

	// Check if storage pool already exists
	pools, err := c.server.GetStoragePoolNames()
	if err != nil {
		return "", fmt.Errorf("failed to list storage pools: %w", err)
	}

	for _, p := range pools {
		if p == name {
			return name, c.reviewExistingStorage(name)
		}
	}

	choice := SelectStorageDriver(c.probe())
	warning, err := reviewStoragePool(c.storagePolicy, name, choice.Driver)
	if err != nil {
		return "", err
	}
	log.Printf("  Storage: creating pool %q on the %s driver — %s", name, choice.Driver, choice.Reason)
	if warning != "" {
		log.Print(warning)
	}

	poolReq := api.StoragePoolsPost{
		Name:   name,
		Driver: string(choice.Driver),
		StoragePoolPut: api.StoragePoolPut{
			Config: choice.Config,
		},
	}

	if err := c.server.CreateStoragePool(poolReq); err != nil {
		return "", fmt.Errorf("failed to create storage pool %s: %w", name, err)
	}

	return name, nil
}

// reviewExistingStorage applies the isolation policy to a pool that already
// exists. A pool we cannot read is reported as unchecked rather than warned
// about under a guessed driver — saying "we could not check" is honest;
// warning about a driver we did not actually observe is not.
func (c *Client) reviewExistingStorage(name string) error {
	pool, _, err := c.server.GetStoragePool(name)
	if err != nil {
		log.Printf("  Note: storage pool %q exists but could not be read, so its tenant-isolation "+
			"property was not checked: %v", name, err)
		return nil
	}

	warning, err := reviewStoragePool(c.storagePolicy, name, StorageDriver(pool.Driver))
	if err != nil {
		return err
	}
	if warning != "" {
		log.Print(warning)
	}
	return nil
}

// PoolDriver returns the typed driver for the named pool, and an error when
// the pool could not be read.
//
// Distinct from GetStorageDriver, which collapses a read failure into the
// "unknown" string. Callers that put the driver on the wire need to tell "we
// could not read the pool" apart from "we read it and it is a driver we don't
// classify" — reporting the first as the second would let an unreadable pool
// look like an observed one. See #1209.
func (c *Client) PoolDriver(name string) (StorageDriver, error) {
	pool, _, err := c.server.GetStoragePool(name)
	if err != nil {
		return "", fmt.Errorf("read storage pool %s: %w", name, err)
	}
	return StorageDriver(pool.Driver), nil
}

// GetStorageDriver returns the driver type ("zfs", "dir", etc.) for the named pool.
// Returns "unknown" if the pool cannot be found.
func (c *Client) GetStorageDriver(name string) string {
	pool, _, err := c.server.GetStoragePool(name)
	if err != nil {
		return "unknown"
	}
	return pool.Driver
}

// EnsureDefaultProfile configures the default profile with network and storage
// rootDiskForPool returns the default profile's root-disk device for the given
// storage pool, the pool it is moving away from (empty when there was no
// device), and whether anything changed.
//
// Pure so the repoint decision is testable without an Incus server — the
// decision is the part that was wrong (#1213), not the API call.
func rootDiskForPool(existing map[string]string, storageName string) (device map[string]string, movedFrom string, changed bool) {
	if existing == nil {
		return map[string]string{"type": "disk", "path": "/", "pool": storageName}, "", true
	}
	if existing["pool"] == storageName {
		return existing, "", false
	}
	// Repoint in place, preserving anything else the operator set on the
	// device (size, io limits) — only the pool is ours to change.
	from := existing["pool"]
	updated := make(map[string]string, len(existing))
	for k, v := range existing {
		updated[k] = v
	}
	updated["pool"] = storageName
	return updated, from, true
}

func (c *Client) EnsureDefaultProfile(networkName, storageName string) error {
	// Get current default profile
	profile, _, err := c.server.GetProfile("default")
	if err != nil {
		return fmt.Errorf("failed to get default profile: %w", err)
	}

	// Ensure devices map exists
	if profile.Devices == nil {
		profile.Devices = make(map[string]map[string]string)
	}

	needsUpdate := false

	// Add the root disk device, or REPOINT it when the configured storage
	// pool has changed (#1213).
	//
	// Setting it only when absent is what made a storage migration undo
	// itself: an operator repointing the backend at an isolated pool kept a
	// default profile whose root disk still named the old one, so every
	// container inheriting the profile — which is every container created
	// without an explicit disk size — landed back on the pool they were
	// migrating away from. The contention probe went clean right after the
	// migration and regressed as new tenants arrived.
	if device, from, changed := rootDiskForPool(profile.Devices["root"], storageName); changed {
		if from != "" {
			log.Printf("[incus] default profile root disk moves from storage pool %q to %q; "+
				"containers created from now on land on %q (#1213)", from, storageName, storageName)
		}
		profile.Devices["root"] = device
		needsUpdate = true
	}

	// Add eth0 network device if not present
	if _, ok := profile.Devices["eth0"]; !ok {
		profile.Devices["eth0"] = map[string]string{
			"type":    "nic",
			"name":    "eth0",
			"network": networkName,
		}
		needsUpdate = true
	}

	if needsUpdate {
		if err := c.server.UpdateProfile("default", profile.ProfilePut, ""); err != nil {
			return fmt.Errorf("failed to update default profile: %w", err)
		}
	}

	return nil
}

// InitializeInfrastructure ensures network, storage, and default profile are configured
// This should be called once during daemon startup
func (c *Client) InitializeInfrastructure(networkConfig NetworkConfig) error {
	// 1. Ensure storage pool exists
	storageName, err := c.EnsureStorage(c.StoragePool())
	if err != nil {
		return fmt.Errorf("failed to ensure storage: %w", err)
	}

	// 2. Ensure network exists
	networkName, err := c.EnsureNetwork(networkConfig)
	if err != nil {
		return fmt.Errorf("failed to ensure network: %w", err)
	}

	// 3. Configure default profile
	if err := c.EnsureDefaultProfile(networkName, storageName); err != nil {
		return fmt.Errorf("failed to configure default profile: %w", err)
	}

	return nil
}

// GetNetworkSubnet returns the IPv4 subnet of a network
func (c *Client) GetNetworkSubnet(networkName string) (string, error) {
	network, _, err := c.server.GetNetwork(networkName)
	if err != nil {
		return "", fmt.Errorf("failed to get network %s: %w", networkName, err)
	}

	if addr, ok := network.Config["ipv4.address"]; ok {
		return addr, nil
	}

	return "", fmt.Errorf("network %s has no IPv4 address configured", networkName)
}

// WriteFile writes content to a file inside a container
func (c *Client) WriteFile(containerName, path string, content []byte, mode string) error {
	return c.PushFile(containerName, path, bytes.NewReader(content), mode)
}

// PushFile streams content to a file inside a container, so a caller with a
// large file never has to hold it in memory.
func (c *Client) PushFile(containerName, path string, content io.ReadSeeker, mode string) error {
	return c.WriteFileStream(containerName, path, content, mode)
}

// WriteFileStream pushes content without accumulating it in memory.
func (c *Client) WriteFileStream(containerName, path string, content io.Reader, mode string) error {
	// Incus only seeks when replaying a request after a redirect. A decrypt
	// stream cannot be replayed; fail that replay instead of buffering it or
	// sending an incomplete file. Existing seekable PushFile callers retain
	// their normal redirect support.
	seeker, ok := content.(io.ReadSeeker)
	if !ok {
		seeker = forwardOnlyFile{Reader: content}
	}
	// Use incus file push functionality via the API
	args := incus.InstanceFileArgs{
		Content:   seeker,
		WriteMode: "overwrite",
	}

	// Set file mode if provided
	if mode != "" {
		// Parse mode string to int
		var modeInt int64
		if _, err := fmt.Sscanf(mode, "%o", &modeInt); err == nil {
			modeVal := int(modeInt)
			args.Mode = modeVal
		}
	}

	err := c.server.CreateInstanceFile(containerName, path, args)
	if err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}

	return nil
}

type forwardOnlyFile struct{ io.Reader }

func (forwardOnlyFile) Seek(int64, int) (int64, error) {
	return 0, fmt.Errorf("cannot replay a streaming container file upload")
}

// ListDir returns the entry names of a directory inside the container. See
// Backend.ListDir.
func (c *Client) ListDir(containerName, path string) ([]string, error) {
	reader, resp, err := c.server.GetInstanceFile(containerName, path)
	if err != nil {
		return nil, fmt.Errorf("failed to list %s: %w", path, err)
	}
	if reader != nil {
		_ = reader.Close()
	}
	if resp == nil || resp.Type != "directory" {
		return nil, fmt.Errorf("failed to list %s: not a directory", path)
	}
	return resp.Entries, nil
}

// maxSymlinkHops bounds how many links ReadFile follows before
// declaring a loop. Deep legitimate chains are 1-2 hops; anything
// near this bound is a cycle.
const maxSymlinkHops = 10

// ReadFile reads content from a file inside a container, following
// symlinks to the real file.
//
// Incus's file API answers a read of a symlink with the link *target
// path* as the response body (response Type "symlink"), not the
// file's content — so ignoring the type metadata silently returns a
// path string where the caller expects file bytes. k3s's join token
// at server/node-token is exactly such a symlink, which is how
// workers were pushed a "token" with no CA hash (#1446).
//
// The read is capped at limitio.MaxFileReadBytes (#3469): a larger file
// returns an error matching limitio.ErrTooLarge instead of being buffered
// whole. Use ReadFileStream for transfers that may be larger.
func (c *Client) ReadFile(containerName, filePath string) ([]byte, error) {
	r, err := c.ReadFileStream(containerName, filePath)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := limitio.ReadAll(r, limitio.MaxFileReadBytes)
	if errors.Is(err, limitio.ErrTooLarge) {
		return data, fmt.Errorf("failed to read file %s: %w", filePath, err)
	}
	return data, err
}

// ReadFileStream follows bounded symlink targets and transfers ownership
// of the regular file response to the caller, who must close it.
func (c *Client) ReadFileStream(containerName, filePath string) (io.ReadCloser, error) {
	current := filePath
	for hop := 0; ; hop++ {
		reader, resp, err := c.server.GetInstanceFile(containerName, current)
		if err != nil {
			return nil, fmt.Errorf("failed to read file %s: %w", current, err)
		}
		if resp != nil && resp.Type == "directory" {
			// Incus normally returns a nil reader for directories.
			if reader != nil {
				_ = reader.Close()
			}
			return nil, fmt.Errorf("failed to read file %s: it is a directory", current)
		}
		if reader == nil {
			return nil, fmt.Errorf("failed to read file %s: missing response body", current)
		}
		if resp == nil || resp.Type != "symlink" {
			return reader, nil
		}
		content, err := io.ReadAll(io.LimitReader(reader, 4097))
		_ = reader.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to read symlink %s: %w", current, err)
		}
		if len(content) > 4096 {
			return nil, fmt.Errorf("failed to read symlink %s: target exceeds 4096 bytes", current)
		}
		if hop >= maxSymlinkHops {
			return nil, fmt.Errorf("failed to read file %s: too many symlink hops (loop?)", filePath)
		}
		target := strings.TrimSpace(string(content))
		if target == "" {
			return nil, fmt.Errorf("failed to read file %s: symlink %s has an empty target", filePath, current)
		}
		// Instance paths are POSIX regardless of the host platform.
		if !gopath.IsAbs(target) {
			target = gopath.Join(gopath.Dir(current), target)
		}
		current = target
	}
}

// ExecWithOutput executes a command inside a container and returns stdout/stderr.
//
// Each stream is capped at limitio.MaxExecOutputBytes (#3469). Output past the
// cap is drained and dropped, so the command still runs to completion, and
// the call then returns the kept prefix with an error matching
// limitio.ErrTooLarge (joined with the command's own error, if any).
func (c *Client) ExecWithOutput(containerName string, command []string) (string, string, error) {
	return c.ExecWithOutputContext(context.Background(), containerName, command)
}

// ExecWithOutputContext is ExecWithOutput bounded by ctx, as ExecContext is; it
// returns no output when ctx ended first.
func (c *Client) ExecWithOutputContext(ctx context.Context, containerName string, command []string) (string, string, error) {
	return c.execWithOutput(ctx, containerName, command, execOpTimeout)
}

// ExecWithOutputTimeout is ExecWithOutput with a caller-chosen deadline in
// place of the day-long default, for callers that run on a shared loop and
// must not be held by one wedged or runaway command.
func (c *Client) ExecWithOutputTimeout(containerName string, command []string, timeout time.Duration) (string, string, error) {
	return c.execWithOutput(context.Background(), containerName, command, timeout)
}

// execWithOutput runs command, waiting until ctx's deadline or, without one,
// for fallback. On a timeout the command may still be running and the Incus
// client may still be copying its output: the capture is frozen before it is
// read, and later output is dropped.
func (c *Client) execWithOutput(ctx context.Context, containerName string, command []string, fallback time.Duration) (string, string, error) {
	stdout := newExecCapture(limitio.MaxExecOutputBytes)
	stderr := newExecCapture(limitio.MaxExecOutputBytes)

	req := api.InstanceExecPost{
		Command:     command,
		WaitForWS:   true,
		Interactive: false,
		// Note: RecordOutput cannot be used with WaitForWS
		// We capture output via the args.Stdout/Stderr instead
	}

	err := execWithRetry("exec "+containerName, func() error {
		// Reset the capture buffers each attempt so a retried command's
		// output replaces (not appends to) a failed attempt's partial output.
		stdout.Reset()
		stderr.Reset()
		args := &incus.InstanceExecArgs{Stdout: stdout, Stderr: stderr}

		op, err := c.server.ExecInstance(containerName, req, args)
		if err != nil {
			return fmt.Errorf("failed to execute command: %w", err)
		}
		if err := waitOp(ctx, "exec "+containerName, op, fallback); err != nil {
			return fmt.Errorf("command execution failed: %w", err)
		}
		// A non-zero exit is a genuine command failure, not the transient
		// PID race — return it so execWithRetry does NOT retry it.
		return exitStatus(op)
	})
	outBuf, errBuf := stdout.freeze(), stderr.freeze()
	if ctx.Err() != nil && err != nil {
		return "", "", err
	}
	if capErr := execOutputErr(outBuf, errBuf); capErr != nil {
		err = errors.Join(err, capErr)
	}
	return outBuf.String(), errBuf.String(), err
}

// execCapture is a capped exec output buffer that is safe to write from the
// Incus client's stream goroutines while the caller resets or freezes it. A
// timed-out wait leaves those goroutines running, so the caller freezes the
// capture before reading it: writes after that are dropped.
type execCapture struct {
	mu     sync.Mutex
	buf    *limitio.Buffer
	frozen bool
}

func newExecCapture(limit int64) *execCapture {
	return &execCapture{buf: limitio.NewBuffer(limit)}
}

// Write implements io.Writer. It never fails, like limitio.Buffer.
func (c *execCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.frozen {
		return len(p), nil
	}
	return c.buf.Write(p)
}

// Reset empties the capture for another attempt.
func (c *execCapture) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Reset()
}

// freeze stops further writes and returns the buffer, which no writer
// touches from then on.
func (c *execCapture) freeze() *limitio.Buffer {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.frozen = true
	return c.buf
}

// execOutputErr reports which captured exec stream, if any, hit its cap. Nil
// when neither did, so callers join it only on truncation and an under-cap
// error is returned unwrapped, exactly as before.
func execOutputErr(stdout, stderr *limitio.Buffer) error {
	var errs []error
	if err := stdout.Err(); err != nil {
		errs = append(errs, fmt.Errorf("exec stdout: %w", err))
	}
	if err := stderr.Err(); err != nil {
		errs = append(errs, fmt.Errorf("exec stderr: %w", err))
	}
	return errors.Join(errs...)
}

// ExecWithExitCode is ExecWithOutput's sibling that reports a non-zero exit
// as data (exitCode) rather than folding it into err. See the Backend
// interface doc for why this exists.
//
// err == nil and a nonzero exitCode both mean "the command ran and exited
// nonzero" — the same event ExecWithOutput reports as
// fmt.Errorf("command exited with code %d", ...). Returning nil here (not
// that error) is deliberate: execWithRetry's isTransientExecErr only
// matches liblxc-socket-wedge error strings, so returning nil is what
// stops the retry loop after one attempt, exactly as the folded-error
// version did — just without inventing an error value only to immediately
// discard its meaning into an int.
//
// Output is capped per stream exactly as in ExecWithOutput (#3469); over the
// cap, err matches limitio.ErrTooLarge and exitCode is still reported.
func (c *Client) ExecWithExitCode(containerName string, command []string) (stdout, stderr string, exitCode int, err error) {
	return c.ExecWithExitCodeContext(context.Background(), containerName, command)
}

// ExecWithExitCodeContext is ExecWithExitCode bounded by ctx, as ExecContext is;
// it returns no output when ctx ended first.
func (c *Client) ExecWithExitCodeContext(ctx context.Context, containerName string, command []string) (stdout, stderr string, exitCode int, err error) {
	stdoutBuf := limitio.NewBuffer(limitio.MaxExecOutputBytes)
	stderrBuf := limitio.NewBuffer(limitio.MaxExecOutputBytes)

	req := api.InstanceExecPost{
		Command:     command,
		WaitForWS:   true,
		Interactive: false,
	}

	err = execWithRetry("exec "+containerName, func() error {
		stdoutBuf.Reset()
		stderrBuf.Reset()
		exitCode = 0
		args := &incus.InstanceExecArgs{Stdout: stdoutBuf, Stderr: stderrBuf}

		op, opErr := c.server.ExecInstance(containerName, req, args)
		if opErr != nil {
			return fmt.Errorf("failed to execute command: %w", opErr)
		}
		if opErr := waitOp(ctx, "exec "+containerName, op, execOpTimeout); opErr != nil {
			return fmt.Errorf("command execution failed: %w", opErr)
		}
		if opMeta := op.Get(); opMeta.Metadata != nil {
			if returnVal, ok := opMeta.Metadata["return"].(float64); ok {
				exitCode = int(returnVal)
			}
		}
		return nil
	})
	if ctx.Err() != nil && err != nil {
		// The command may still be writing to the buffers: leave them alone.
		return "", "", 0, err
	}
	if capErr := execOutputErr(stdoutBuf, stderrBuf); capErr != nil {
		err = errors.Join(err, capErr)
	}
	return stdoutBuf.String(), stderrBuf.String(), exitCode, err
}

// execDataWait bounds the wait for an exec's streams to drain after the
// command has exited.
const execDataWait = 10 * time.Second

// ExecWithStdin is ExecWithExitCode for a command that reads stdin: the
// bytes are sent to the command's standard input, which is then closed. Use
// it for data that must not appear in a process listing (#3969). Nothing
// here logs stdin. A retried attempt is sent all of stdin again.
//
// It returns only after stdout and stderr are fully received; if they are
// not within execDataWait of the command's exit, that is an error, so a
// caller never acts on part of an answer.
func (c *Client) ExecWithStdin(containerName string, command []string, stdin []byte) (stdout, stderr string, exitCode int, err error) {
	stdoutBuf := limitio.NewBuffer(limitio.MaxExecOutputBytes)
	stderrBuf := limitio.NewBuffer(limitio.MaxExecOutputBytes)

	req := api.InstanceExecPost{
		Command:     command,
		WaitForWS:   true,
		Interactive: false,
	}

	err = execWithRetry("exec "+containerName, func() error {
		stdoutBuf.Reset()
		stderrBuf.Reset()
		exitCode = 0
		dataDone := make(chan bool)
		args := &incus.InstanceExecArgs{Stdin: io.NopCloser(bytes.NewReader(stdin)), Stdout: stdoutBuf, Stderr: stderrBuf, DataDone: dataDone}

		op, opErr := c.server.ExecInstance(containerName, req, args)
		if opErr != nil {
			return fmt.Errorf("failed to execute command: %w", opErr)
		}
		if opErr := waitOp(context.Background(), "exec "+containerName, op, execOpTimeout); opErr != nil {
			return fmt.Errorf("command execution failed: %w", opErr)
		}
		select {
		case <-dataDone:
		case <-time.After(execDataWait):
			return errors.New("command output was not fully received")
		}
		if args.DataErr != nil {
			return fmt.Errorf("command output was not fully received: %w", args.DataErr)
		}
		if opMeta := op.Get(); opMeta.Metadata != nil {
			if returnVal, ok := opMeta.Metadata["return"].(float64); ok {
				exitCode = int(returnVal)
			}
		}
		return nil
	})
	if capErr := execOutputErr(stdoutBuf, stderrBuf); capErr != nil {
		err = errors.Join(err, capErr)
	}
	if err != nil {
		// No partial answer: a caller must not act on it.
		return "", "", exitCode, err
	}
	return stdoutBuf.String(), stderrBuf.String(), exitCode, nil
}

// CleanupDisk frees disk space inside a container by removing temp files,
// package manager caches, and trimming journal logs.
// Returns a human-readable summary and the number of bytes freed.
func (c *Client) CleanupDisk(containerName string) (string, int64, error) {
	// Get disk usage before cleanup
	dfBefore, _, _ := c.ExecWithOutput(containerName, []string{"df", "-B1", "/"})
	usedBefore := parseDfUsedBytes(dfBefore)

	// Run cleanup commands (ignore individual errors — some may not apply)
	cleanupScript := `
rm -rf /tmp/* /tmp/.* 2>/dev/null
apt-get clean 2>/dev/null
dnf clean all 2>/dev/null
journalctl --vacuum-size=50M 2>/dev/null
`
	if _, _, err := c.ExecWithOutput(containerName, []string{"/bin/bash", "-c", cleanupScript}); err != nil {
		log.Printf("[incus] CleanupDisk %q: best-effort cleanup script error (ignored): %v", containerName, err)
	}

	// Get disk usage after cleanup
	dfAfter, _, _ := c.ExecWithOutput(containerName, []string{"df", "-B1", "/"})
	usedAfter := parseDfUsedBytes(dfAfter)

	var freedBytes int64
	if usedBefore > 0 && usedAfter > 0 && usedBefore > usedAfter {
		freedBytes = usedBefore - usedAfter
	}

	summary := fmt.Sprintf("Cleaned temp files, package cache, and trimmed journal logs. Freed %s.", formatBytesHuman(freedBytes))
	return summary, freedBytes, nil
}

// parseDfUsedBytes parses "df -B1 /" output and returns the "Used" column in bytes.
func parseDfUsedBytes(dfOutput string) int64 {
	lines := strings.Split(strings.TrimSpace(dfOutput), "\n")
	if len(lines) < 2 {
		return 0
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 4 {
		return 0
	}
	used, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return 0
	}
	return used
}

// formatBytesHuman formats bytes into a human-readable string.
func formatBytesHuman(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KB", "MB", "GB", "TB"}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), units[exp])
}

// postureMarkerKeys are host-side posture markers the daemon stamps on any
// instance it brings under a policy, INCLUDING instances it does not own (a
// VM or container made directly in Incus). They record "this check ran", not
// "a tenant owns this", so they must not make an instance count as managed
// (#2619). Add any new such marker here; an unknown user.containarium.* key is
// deliberately treated as ownership, because mistaking an owned tenant box for
// an unmanaged one would hide an unguarded tenant.
var postureMarkerKeys = map[string]bool{
	sshdpolicy.MarkerKey:    true,
	DockerRuntimeRestartKey: true,
}

// hasContainariumConfig reports whether config carries an ownership-bearing
// user.containarium.* key: the signal that separates an instance Containarium
// manages from one created directly in Incus. Posture markers do not count.
func hasContainariumConfig(config map[string]string) bool {
	for k := range config {
		if strings.HasPrefix(k, "user.containarium.") && !postureMarkerKeys[k] {
			return true
		}
	}
	return false
}

// extractLabelsFromConfig extracts labels from container config
// Labels are stored with prefix "containarium.label.<key>=<value>"
func extractLabelsFromConfig(config map[string]string) map[string]string {
	labels := make(map[string]string)
	for key, value := range config {
		if strings.HasPrefix(key, LabelPrefix) {
			labelKey := key[len(LabelPrefix):]
			labels[labelKey] = value
		}
	}
	return labels
}

// GetLabels retrieves labels from a container
func (c *Client) GetLabels(containerName string) (map[string]string, error) {
	inst, _, err := c.server.GetInstance(containerName)
	if err != nil {
		return nil, fmt.Errorf("failed to get container: %w", err)
	}
	return extractLabelsFromConfig(inst.Config), nil
}

// SetLabels sets labels on a container, replacing all existing labels
func (c *Client) SetLabels(containerName string, labels map[string]string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}

	// Clear existing labels
	for key := range inst.Config {
		if strings.HasPrefix(key, LabelPrefix) {
			delete(inst.Config, key)
		}
	}

	// Set new labels
	for key, value := range labels {
		inst.Config[LabelPrefix+key] = value
	}

	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to update container labels: %w", err)
	}

	return waitOp(context.Background(), "set labels "+containerName, op, opTimeout)
}

// AddLabel adds or updates a single label on a container
func (c *Client) AddLabel(containerName, key, value string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}

	inst.Config[LabelPrefix+key] = value

	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to add label: %w", err)
	}

	return waitOp(context.Background(), "add label "+containerName, op, opTimeout)
}

// RemoveLabel removes a single label from a container
func (c *Client) RemoveLabel(containerName, key string) error {
	inst, etag, err := c.server.GetInstance(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container: %w", err)
	}

	delete(inst.Config, LabelPrefix+key)

	op, err := c.server.UpdateInstance(containerName, inst.Writable(), etag)
	if err != nil {
		return fmt.Errorf("failed to remove label: %w", err)
	}

	return waitOp(context.Background(), "remove label "+containerName, op, opTimeout)
}

// MatchLabels checks if a container's labels match the given filter
// All filter labels must be present and have matching values
func MatchLabels(containerLabels, filter map[string]string) bool {
	for key, value := range filter {
		if containerLabels[key] != value {
			return false
		}
	}
	return true
}

// containerRootfsPath resolves the on-disk rootfs directory for the
// named container so dirSize can walk it. Returns "" when the path
// can't be resolved or doesn't exist — callers treat empty as "skip
// the fallback."
//
// Conventional layout (matches incus's "dir" + "zfs" mount layout):
//
//	<pool_source>/containers/<name>/rootfs
//
// When the pool has no explicit source config (the typical dir-
// backend case) we fall back to incus's hard-coded default of
// /var/lib/incus/storage-pools/<pool>.
func (c *Client) containerRootfsPath(containerName string) string {
	inst, _, err := c.server.GetInstance(containerName)
	if err != nil {
		return ""
	}
	pool := ""
	if rootDev, ok := inst.ExpandedDevices["root"]; ok {
		pool = rootDev["pool"]
	}
	if pool == "" {
		pool = c.StoragePool()
	}
	poolCfg, _, err := c.server.GetStoragePool(pool)
	if err != nil {
		return ""
	}
	path := buildContainerRootfsPath(pool, poolCfg.Config["source"], containerName)
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// buildContainerRootfsPath is the pure path-construction half of
// containerRootfsPath — separated so it's easy to test without an
// Incus server. The poolSource argument matches the value Incus
// stores under `Config["source"]` on a storage pool; an absolute
// path is used as-is, anything else falls through to the conventional
// /var/lib/incus/storage-pools/<pool> default.
func buildContainerRootfsPath(pool, poolSource, containerName string) string {
	base := poolSource
	if !filepath.IsAbs(base) {
		base = filepath.Join("/var/lib/incus/storage-pools", pool)
	}
	return filepath.Join(base, "containers", containerName, "rootfs")
}

// dirSize returns the cumulative size of regular files under root.
// Skips directories, symlinks, sockets, and unreadable entries —
// matches `du -bs` semantics for the metric we surface. Used as a
// fallback when Incus's per-container disk-usage field is zero
// (dir backend has no quota accounting; see GetContainerMetrics).
func dirSize(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			// Unreadable entry — skip rather than abort. A best-
			// effort metric is more useful than no metric.
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total, err
}
