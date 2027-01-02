package container

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/naming"
	"github.com/footprintai/containarium/pkg/core/ospkg"
	"github.com/footprintai/containarium/pkg/core/ostype"
	"github.com/footprintai/containarium/pkg/core/sshdpolicy"
	"github.com/footprintai/containarium/pkg/core/stacks"
	"github.com/footprintai/containarium/pkg/core/toolchain"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	incusapi "github.com/lxc/incus/v7/shared/api"
)

// Manager handles container lifecycle operations
type Manager struct {
	incus         incus.Backend
	toolchainRoot string // test override; production uses toolchain.HostRoot
	// mirrors are the operator-configured registry pull-through mirrors (#908)
	// injected into each podman-enabled box's registries.conf.d. Empty = boxes
	// pull from upstream registries as before. See registry_mirror.go.
	mirrors []RegistryMirror
	// observeStage, when non-nil, receives per-stage create latency.
	// See create_stages.go.
	observeStage StageObserver
	// cloudInitWait bounds installPackages' post-boot wait for cloud-init to
	// settle, when the image actually has cloud-init (#1530). Zero (the
	// default, production) uses defaultCloudInitWait; a test seam so a test
	// exercising the wait itself doesn't cost the real 5s.
	cloudInitWait time.Duration
	// nicGuard, when non-nil, guards a new container's NIC between create
	// and start (see NICGuard). Nil = no hook.
	nicGuard NICGuard
	// nameCache backs ExistingContainerNames — see its doc comment.
	nameCache containerNameCache
	// nameCacheTTL overrides existingContainerNamesCacheTTL. Zero (the
	// default, production) uses the real constant; a test seam so a test
	// exercising staleness doesn't need to sleep the real TTL.
	nameCacheTTL time.Duration
	// autostartLocks serializes, per box, everything that writes
	// boot.autostart or its records: the ordinary-stop step, a start, the
	// hold, and the reconcile passes. See lockBox in stop_autostart.go.
	autostartLocks sync.Map // container name -> *sync.Mutex
}

// defaultCloudInitWait is installPackages' production wait when cloud-init
// is present (Manager.cloudInitWait unset).
const defaultCloudInitWait = 5 * time.Second

// CreateOptions holds options for creating a container
type CreateOptions struct {
	// NetworkTenant is an explicit, administrator-authorized NIC security domain.
	// It is independent of the encryption tenant_id and of cloud labels.
	NetworkTenant string
	Username      string
	Image         string
	CPU           string
	Memory        string
	Disk          string   // Disk size (e.g., "20GB")
	GPUs          []string // GPU device IDs for passthrough — one per attached GPU ("0"/"1" or PCI address); empty = none
	StaticIP      string   // Static IP address (e.g., "10.100.0.100") - empty for DHCP

	// StoragePool overrides the daemon-wide storage pool for this create.
	// Empty uses the configured pool (#1213). See box.BoxSpec.StoragePool for
	// why placement is per-request: per-tenant encryption puts each tenant's
	// containers on that tenant's own pool (#1199).
	StoragePool string

	// AgentBoxSkill and AgentBoxOwner, when AgentBoxOwner is set, are
	// written into the instance config at create (incus.AgentBoxSkillKey /
	// AgentBoxOwnerKey): an agent skill's owner box carries its stamp from
	// the moment it exists.
	AgentBoxSkill string
	AgentBoxOwner string

	SSHKeys                []string
	Labels                 map[string]string // Kubernetes-style labels
	EnablePodman           bool
	EnablePodmanPrivileged bool // Full Docker support (privileged + AppArmor disabled)
	AutoStart              bool
	Verbose                bool
	Stack                  string            // Software stack to install (e.g., "nodejs", "python")
	StackParameters        map[string]string // Stack parameters — passed to install scripts as CONTAINARIUM_STACK_<name> env vars
	OSType                 pb.OSType         // Operating system type for the container
	Isolation              pb.IsolationType  // Container (LXC) or VM; UNSPECIFIED = Windows→VM, else container (#2196)
	OnProvisioning         func()            // Called when container is running but still provisioning (installing packages/stack)
	RDPPassword            string            // Generated RDP password for Windows VMs (output, set by Create)

	// Monitoring toggles application-emitted OpenTelemetry. When
	// true, the container is created with OTEL_EXPORTER_OTLP_ENDPOINT
	// and related env vars pointing at the core OTel collector LXC,
	// so any OTel SDK inside ships telemetry without app-side config.
	// Default false; see docs/OTEL-COLLECTOR-DESIGN.md.
	Monitoring bool

	// OTelCollectorEndpoint is the collector's OTLP/HTTP endpoint
	// (e.g. "http://10.0.3.142:4318"). Only used when Monitoring=true.
	// Empty + Monitoring=true is logged as a warning and treated as
	// "don't inject env vars" — the collector isn't running on this
	// daemon, so injecting a dead endpoint helps no one.
	OTelCollectorEndpoint string

	// BackendID is this daemon's backend ID, stamped into
	// OTEL_RESOURCE_ATTRIBUTES so cross-VM dashboards can filter by
	// the VM that emitted the metric. Only used when Monitoring=true.
	BackendID string

	// OTelBearer is the per-deployment shared secret stamped onto
	// monitoring=true containers as OTEL_EXPORTER_OTLP_HEADERS=
	// Authorization=Bearer <secret>. Empty omits the header
	// (pre-Phase-2.5 behavior; the collector stays open). Read
	// from the daemon's `/etc/containarium/otel.bearer` via
	// LoadOrCreateOTelBearer in internal/server. Phase 2.5
	// follow-up (audit C-HIGH-5).
	OTelBearer string

	// Git source provisioning. When GitSource is set, Create fetches
	// the repo into WorkspacePath inside the box (via incus exec, no
	// caller→box SSH) right after the container is up + packaged.
	// See prd/oss/create-git-source.md (Containarium-cloud).
	GitSource     string // clone URL, e.g. "https://github.com/org/repo"
	GitRef        string // SHA / branch / tag / "refs/pull/N/merge"; empty = default branch
	GitCredential string // bearer token for private repos; daemon-side only, never persisted in the box
	WorkspacePath string // where to place source; empty defaults to "/workspace"
}

// New creates a new container manager backed by a real Incus client.
func New() (*Manager, error) {
	client, err := incus.New()
	if err != nil {
		return nil, fmt.Errorf("failed to create Incus client: %w", err)
	}

	return &Manager{incus: client, mirrors: defaultRegistryMirrors()}, nil
}

// NewWithBackend creates a new container manager backed by the given Incus
// implementation. Used by tests to inject a mock; production code uses New.
func NewWithBackend(backend incus.Backend) *Manager {
	return &Manager{incus: backend}
}

// resolveGPUDevices turns user-supplied GPU inputs ("0"/"1" or PCI address)
// into Incus GPU device configs pinned by stable PCI address. Each input is
// resolved via the backend; a GPU requested more than once (same resolved
// PCI) is rejected — attaching one physical GPU twice is always a mistake.
// See the create-time comment in Create for why we pin by PCI not DRM id.
func resolveGPUDevices(b incus.Backend, inputs []string) ([]incus.GPUDevice, error) {
	devices := make([]incus.GPUDevice, 0, len(inputs))
	seen := make(map[string]bool, len(inputs))
	for _, in := range inputs {
		pci, err := b.ResolveGPUInputToPCI(in)
		if err != nil {
			return nil, err
		}
		if seen[pci] {
			return nil, fmt.Errorf("GPU %q (PCI %s) requested more than once", in, pci)
		}
		seen[pci] = true
		devices = append(devices, incus.GPUDevice{PCI: pci})
	}
	return devices, nil
}

// createJumpServerAccountFn and addAuthorizedKeyFn are the host-side
// account operations Create runs in its jump-account goroutine.
//
// vars, not direct calls, so tests can stub the host side (useradd et
// al.) and exercise the concurrency contract; production keeps the
// real functions. Same idiom as waitNetPollMin in pkg/core/incus.
var (
	createJumpServerAccountFn = CreateJumpServerAccount
	addAuthorizedKeyFn        = AddAuthorizedKey
	// ensureJumpServerAccountFn creates the account with no key material, for
	// boxes created without SSH keys (#2489).
	ensureJumpServerAccountFn = EnsureJumpServerAccount
	// userExistsFn and deleteJumpServerAccountFn let a failed create remove the
	// host account it made, and let tests keep `id` and `userdel` off the host
	// (#2850).
	userExistsFn              = userExists
	deleteJumpServerAccountFn = DeleteJumpServerAccount
)

// Create creates a new container with full setup
func (m *Manager) Create(opts CreateOptions) (*incus.ContainerInfo, error) {
	if opts.NetworkTenant != "" {
		if err := incus.ValidateNetworkTenant(opts.NetworkTenant); err != nil {
			return nil, err
		}
		if cloud := opts.Labels[incus.CloudOrgIDLabel]; cloud != "" && cloud != opts.NetworkTenant {
			return nil, fmt.Errorf("network Tenant conflicts with cloud attribution")
		}
	}
	createStart := time.Now()
	containerName := opts.Username + "-container"

	// New owner names must not collide with derived collaborator account
	// names (#3630). A box that already exists keeps working: existing names
	// are audited, never rejected.
	if err := naming.ValidateTenantName(opts.Username); err != nil && !m.ContainerExists(containerName) {
		return nil, err
	}

	// An unknown stack is refused before anything is created (#2860):
	// installPackages silently skips an ID it cannot resolve, which would
	// leave a box with nothing installed. The RPC rejects it first; this
	// guards callers that reach the Manager directly.
	if err := stacks.GetDefault().CheckStackID(opts.Stack); err != nil {
		return nil, err
	}

	if opts.Verbose {
		fmt.Printf("Creating container: %s\n", containerName)
	}

	// Step 1: Create container
	if opts.Verbose {
		fmt.Println("  [1/6] Creating container...")
	}

	// Resolve image: OSType takes precedence over raw image string
	image := opts.Image
	if opts.OSType != pb.OSType_OS_TYPE_UNSPECIFIED {
		image = ostype.ImageForOSType(opts.OSType)
	}

	isWindows := ostype.IsWindows(opts.OSType)

	// Container or VM (#2196). Decided before anything is created so an
	// invalid pair (Windows as a container) never reaches Incus.
	instanceType, err := resolveInstanceType(opts.OSType, opts.Isolation)
	if err != nil {
		return nil, err
	}
	isVM := instanceType == incusapi.InstanceTypeVM
	if isVM && !isWindows {
		image = vmImageFor(image)
	}

	// Baked-image fast path (#1037): when an operator has baked a base image
	// for this exact (source image, podman) combination (`containarium
	// image-bake`), clone the baked image and skip the multi-minute
	// in-container package install below — the bake ran the identical
	// installPackages. Stacks are not baked, so a stack request keeps the
	// full path. No baked alias (or a lookup error) → today's path,
	// byte-identical. Baked images are container images, so a VM never
	// takes it.
	usingBakedImage := false
	if opts.Stack == "" && !isVM {
		alias := BakedImageAliasFor(image)
		if props, ok, err := m.incus.GetImageAliasProperties(alias); err == nil && ok &&
			bakedImageMatches(props, image, opts.EnablePodman) {
			if opts.Verbose {
				fmt.Printf("  Using baked base image %s (baked %s)\n", alias, props[bakedPropAt])
			}
			image = alias
			usingBakedImage = true
		}
	}

	// Labels (including OS type) ride in the create request itself via
	// ExtraConfig, rather than a separate post-create SetLabels call.
	// SetLabels is GetInstance + UpdateInstance — two more API round-trips
	// on every create for a fresh instance that has no prior labels to
	// merge against. Folding them in removes that pair entirely.
	if opts.Labels == nil {
		opts.Labels = make(map[string]string)
	}
	opts.Labels[ostype.OSTypeLabelKey] = ostype.LabelValue(opts.OSType)
	if opts.Verbose {
		fmt.Printf("  Setting %d label(s)...\n", len(opts.Labels))
	}
	labelConfig := make(map[string]string, len(opts.Labels)+1)
	if opts.NetworkTenant != "" {
		if isVM {
			return nil, fmt.Errorf("explicit network Tenant requires LXC")
		}
		// Persist the native membership with the initial instance config.
		// Generic labels are not authoritative network membership.
		labelConfig[incus.TenantLabelKey] = opts.NetworkTenant
	}
	for k, v := range opts.Labels {
		labelConfig[incus.LabelPrefix+k] = v
	}
	// Record the requested stack so list/get can report it later (#2163).
	// Create refuses an unknown stack above, so this is always a resolvable
	// ID; the check stays as defence in depth so a stack that was never
	// installed can never be recorded.
	if opts.Stack != "" && stacks.GetDefault().ValidateStackID(opts.Stack) {
		labelConfig[incus.StackKey] = opts.Stack
	}
	if opts.AgentBoxOwner != "" {
		labelConfig[incus.AgentBoxSkillKey] = opts.AgentBoxSkill
		labelConfig[incus.AgentBoxOwnerKey] = opts.AgentBoxOwner
	}

	config := incus.ContainerConfig{
		Name:                   containerName,
		Image:                  image,
		CPU:                    opts.CPU,
		Memory:                 opts.Memory,
		EnableNesting:          opts.EnablePodman,
		EnablePodmanPrivileged: opts.EnablePodmanPrivileged,
		// Explicit membership requires a guarded, non-started instance.
		AutoStart:   opts.AutoStart && opts.NetworkTenant == "",
		Env:         otelEnvVars(opts, containerName),
		ExtraConfig: labelConfig,
	}
	// Record whether podman was requested, always, so a box created with it
	// off is distinguishable from a legacy box with no key (#2858).
	config.ExtraConfig[incus.PodmanEnabledKey] = strconv.FormatBool(opts.EnablePodman)

	// VMs: nesting and privileged podman are LXC concepts (the guest has its
	// own kernel; Docker inside it needs nothing from the host). Windows
	// additionally gets its minimum resources; Linux VMs keep the caller's
	// limits (or Incus's own 1 vCPU / 1 GiB defaults).
	if isVM {
		config.InstanceType = incusapi.InstanceTypeVM
		config.EnableNesting = false
		config.EnablePodmanPrivileged = false
	}
	if isWindows {
		if config.CPU == "" {
			config.CPU = "4"
		}
		if config.Memory == "" {
			config.Memory = "8GB"
		}
	}

	// Configure the root disk device when a size OR an explicit pool is
	// requested.
	//
	// The pool half is not symmetry for its own sake. A root disk device used
	// to be emitted only for an explicit size, so a create that named a pool
	// but no size inherited the DEFAULT PROFILE's root disk instead — the
	// daemon-wide pool. For an encrypted create that means landing outside the
	// tenant's encryptionroot, unencrypted, while reporting success, and
	// nothing about the request would look wrong (#1339).
	//
	// A create that names no pool is unaffected in either direction: same
	// condition, same pool, same device.
	diskSize := opts.Disk
	if diskSize == "" && isWindows {
		diskSize = "50GB"
	}
	if diskSize != "" || opts.StoragePool != "" {
		pool := opts.StoragePool
		if pool == "" {
			pool = m.incus.StoragePool()
		}
		config.Disk = &incus.DiskDevice{
			Path: "/",
			Pool: pool,
			// Empty stays empty — DiskDevice.ToMap omits the size key, so the
			// box gets the pool's own default rather than a size we invented.
			Size: diskSize,
		}
	}

	// Configure network interface with optional static IP
	if opts.StaticIP != "" {
		config.NIC = &incus.NICDevice{
			Name:        "eth0",
			Network:     "incusbr0",
			IPv4Address: opts.StaticIP,
		}
	}

	// Configure GPU passthrough.
	//
	// Resolve each user-supplied input ("0", "1", or a PCI address) to a
	// stable PCI address. Passing the input through as Incus' "id" field is
	// brittle: that field maps to the DRM card minor index, which can shift
	// across kernel upgrades. We hit this in production when the 6.8.0-110 →
	// 6.8.0-111 upgrade renumbered a backend host's RTX 4090 from card0 to
	// card1, breaking every container with id="0". PCI addresses are stable,
	// so we always pin by PCI. Duplicate GPUs (same resolved PCI) are
	// rejected — attaching one physical GPU twice is always a mistake.
	if len(opts.GPUs) > 0 {
		gpus, err := resolveGPUDevices(m.incus, opts.GPUs)
		if err != nil {
			return nil, fmt.Errorf("GPU passthrough setup failed: %w", err)
		}
		config.GPUs = gpus
	}

	if !isWindows && config.InstanceType != incusapi.InstanceTypeVM && toolchain.Available(m.managedToolchainRoot()) {
		config.ManagedToolchainRoot = m.managedToolchainRoot()
	}
	if err := m.timed(StageCreateInstance, func() error {
		return m.incus.CreateContainer(config)
	}); err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}

	// Guard the NIC before the first start (tenant network guard): a box
	// that cannot be guarded is deleted rather than started reachable.
	if err := m.guardNIC(containerName, opts); err != nil {
		return nil, m.cleanupGuardedCreate(containerName, err)
	}
	if opts.NetworkTenant != "" && opts.AutoStart {
		if err := m.incus.SetConfig(containerName, "boot.autostart", "true"); err != nil {
			return nil, m.cleanupGuardedCreate(containerName, fmt.Errorf("%w: guarded autostart: %v", ErrNICGuard, err))
		}
	}

	// Step 2: Start container
	if opts.Verbose {
		fmt.Println("  [2/6] Starting container...")
	}

	if err := m.timed(StageStartInstance, func() error {
		return m.incus.StartContainer(containerName)
	}); err != nil {
		// Clean up on failure
		_ = m.incus.DeleteContainer(containerName)
		return nil, fmt.Errorf("failed to start container: %w", err)
	}

	// Windows VM: separate provisioning flow
	if isWindows {
		return m.provisionWindowsVM(containerName, &opts)
	}

	// --- Linux container provisioning (steps 3-7) ---

	// Step 3: Create jump server account (proxy-only, no shell access).
	//
	// Runs CONCURRENTLY with the guest-side stages below (network wait,
	// package install, user seeding): it is purely host-side — useradd +
	// authorized_keys on the daemon host — and nothing in the create path
	// reads its result before the join at the end. Overlapping it with the
	// multi-second guest stages takes its ~100-300ms off the critical path.
	// The join happens before GetContainer, so the error semantics are
	// unchanged: a failed jump account still fails the create and cleans up
	// the container.
	if opts.Verbose {
		fmt.Println("  [3/7] Creating jump server account (proxy-only)...")
	}

	// Whether the account was already there decides, on a failed create,
	// whether it is ours to remove (#2850). Read before the goroutine starts so
	// the answer cannot be "yes" only because the goroutine got there first.
	accountPreexisted := userExistsFn(opts.Username)

	var jumpAccountDone chan error
	if len(opts.SSHKeys) > 0 {
		jumpAccountDone = make(chan error, 1)
		go func() {
			jumpAccountDone <- m.timed(StageJumpAccount, func() error {
				// Seed the jump-server account with the first key.
				if err := createJumpServerAccountFn(opts.Username, opts.Username+"-container", opts.SSHKeys[0], opts.Verbose); err != nil {
					return fmt.Errorf("failed to create jump server account: %w", err)
				}
				// Then authorize the REST of the keys host-side. CreateJumpServerAccount
				// only seeds the host /home/<user>/.ssh/authorized_keys with SSHKeys[0];
				// without this loop the remaining keys land in the CONTAINER's
				// authorized_keys (addSSHKeys, step 7) but NOT in the host jump-user
				// file that ServeAuthorizedKeys exposes and the sentinel syncs into
				// sshpiper. A client using any key other than SSHKeys[0] is then
				// rejected at the sentinel (publickey) even though the box would accept
				// it — e.g. an automation/runner key that sorts after a registered key.
				// Mirrors the seed-then-authorize-the-rest pattern in collaborator.go.
				for _, key := range opts.SSHKeys[1:] {
					if err := addAuthorizedKeyFn(opts.Username, key); err != nil {
						return fmt.Errorf("failed to authorize additional jump-server ssh key: %w", err)
					}
				}
				return nil
			})
		}()
	} else {
		// No keys is not "no account" (#2489). The host-side account is what the
		// sentinel routes SSH to; skipping it left a RUNNING box that no
		// certificate or later key push could ever reach ("host user does not
		// exist"). Create it empty; keys are added to it later.
		if opts.Verbose {
			fmt.Println("       No SSH keys provided, creating the jump server account without keys")
		}
		jumpAccountDone = make(chan error, 1)
		go func() {
			jumpAccountDone <- m.timed(StageJumpAccount, func() error {
				if err := ensureJumpServerAccountFn(opts.Username); err != nil {
					return fmt.Errorf("failed to create jump server account: %w", err)
				}
				return nil
			})
		}()
	}

	// Step 4: Wait for network
	if opts.Verbose {
		fmt.Println("  [4/7] Waiting for network...")
	}

	var ipAddr string
	if err := m.timed(StageWaitNetwork, func() error {
		var err error
		ipAddr, err = m.incus.WaitForNetwork(containerName, 30*time.Second)
		return err
	}); err != nil {
		return nil, m.abortCreate(containerName, opts.Username, jumpAccountDone, accountPreexisted,
			fmt.Errorf("failed to get container IP: %w", err))
	}

	if opts.Verbose {
		fmt.Printf("  Container IP: %s\n", ipAddr)
	}

	// Drop the dotenv copy of the monitoring env vars for nested
	// docker / docker-compose apps (which don't inherit the LXC env).
	// Best-effort: the Incus-config env (config.Env) is already set for
	// native LXC apps, so a file-write failure shouldn't fail create.
	// See #370.
	if len(config.Env) > 0 {
		if err := m.WriteOTelEnvFile(containerName, config.Env); err != nil {
			log.Printf("[otel] %q: failed to write env file: %v (native-LXC env still stamped)", containerName, err)
		}
	}

	// Signal provisioning state — container is running but still installing packages
	if opts.OnProvisioning != nil {
		opts.OnProvisioning()
	}

	// Step 5: Install packages
	if opts.Verbose {
		if opts.Stack != "" {
			fmt.Printf("  [5/7] Installing Podman, SSH, tools, and %s stack...\n", opts.Stack)
		} else {
			fmt.Println("  [5/7] Installing Podman, SSH, and tools...")
		}
	}

	family := ostype.FamilyForOSType(opts.OSType)
	var stackWarnings []string
	if usingBakedImage {
		// Baked base image (#1037): the bake already ran this exact
		// installPackages (same image, same podman setting, no stack) into
		// the image this box was cloned from — the multi-minute in-container
		// package install is the whole cost the bake exists to skip.
		if opts.Verbose {
			fmt.Println("  [5/7] Package install pre-baked into the base image — skipping")
		}
	} else if err := m.timed(StageInstallPackages, func() error {
		var err error
		stackWarnings, err = m.installPackagesCollect(containerName, opts.EnablePodman, opts.Stack, opts.StackParameters, opts.Username, family)
		return err
	}); err != nil {
		return nil, m.abortCreate(containerName, opts.Username, jumpAccountDone, accountPreexisted,
			fmt.Errorf("failed to install packages: %w", err))
	}

	if config.ManagedToolchainRoot != "" {
		if err := m.incus.Exec(containerName, []string{"sh", "-c", toolchain.SetupScript()}); err != nil {
			// Optional for box creation (NONE/FULL_SUDO must remain usable).
			// BUILD_TOOLS repeats this check and refuses a broken/conflicting
			// tool setup before starting any run.
			log.Printf("[toolchains] %q: tools unavailable: %v", containerName, err)
		}
	}

	// Bring the box under the sshd policy at birth (#2424), on the baked
	// path too (it skips installPackages, but the baked image carries the
	// drop-in). Without the marker the posture reconciler would read a
	// tenant edit made before its first pass as "never applied" and
	// backfill it silently instead of raising a finding.
	m.markSSHDPolicy(containerName)

	// Make podman workloads reboot-durable (#387). Runs on BOTH the baked
	// and full paths: the rootful half is already enabled in a baked image
	// (idempotent re-enable, harmless), but the rootless half is per-user
	// (linger + user service) and can only run once the tenant is known.
	if opts.EnablePodman {
		m.enablePodmanRestartDurability(containerName, opts.Username)
	}

	// Rootless podman needs AppArmor profiles inside an unprivileged box. Runs
	// on both paths too: a baked image does not know whether the box cloned
	// from it is privileged.
	if opts.EnablePodman && !opts.EnablePodmanPrivileged {
		if w := m.installPodmanAppArmorProfiles(containerName, family); w != "" {
			stackWarnings = append(stackWarnings, w)
		}
	}

	// Step 6: Create user
	if opts.Verbose {
		fmt.Printf("  [6/7] Creating user: %s...\n", opts.Username)
	}

	if err := m.timed(StageCreateUser, func() error {
		return m.createUser(containerName, opts.Username, family)
	}); err != nil {
		return nil, m.abortCreate(containerName, opts.Username, jumpAccountDone, accountPreexisted,
			fmt.Errorf("failed to create user: %w", err))
	}

	// The stack's user-level steps need the user that now exists (#4219).
	stackWarnings = append(stackWarnings, m.runStackUserSteps(containerName, opts.Stack, opts.StackParameters, opts.Username, family)...)

	// Step 7: Add SSH keys (including jump server's key for ProxyJump support)
	allKeys := make([]string, 0, len(opts.SSHKeys)+1)

	// Add jump server's SSH key automatically for ProxyJump support
	jumpServerKey, err := getJumpServerSSHKey()
	if err == nil && jumpServerKey != "" {
		allKeys = append(allKeys, jumpServerKey)
		if opts.Verbose {
			fmt.Println("  [7/7] Adding SSH keys (including jump server key for ProxyJump)...")
		}
	} else {
		if opts.Verbose {
			fmt.Println("  [7/7] Adding SSH keys...")
		}
	}

	// Add user-provided keys
	allKeys = append(allKeys, opts.SSHKeys...)

	if len(allKeys) > 0 {
		if opts.Verbose {
			fmt.Printf("       Adding %d SSH key(s)...\n", len(allKeys))
		}

		if err := m.timed(StageAddSSHKeys, func() error {
			return m.addSSHKeys(containerName, opts.Username, allKeys)
		}); err != nil {
			return nil, m.abortCreate(containerName, opts.Username, jumpAccountDone, accountPreexisted,
				fmt.Errorf("failed to add SSH keys: %w", err))
		}
	} else {
		if opts.Verbose {
			fmt.Println("       No SSH keys to add, skipping...")
		}
	}

	// Step 8: Provision git source into the workspace (optional).
	// The daemon fetches the repo via incus exec — no caller→box SSH.
	// A failed fetch fails the create: a box without its source is
	// useless, and a half-populated workspace is worse than none.
	if opts.GitSource != "" {
		if opts.Verbose {
			fmt.Printf("  [8/8] Fetching git source %s into %s...\n", opts.GitSource, gitWorkspacePath(opts.WorkspacePath))
		}
		if err := m.timed(StageGitSource, func() error {
			return m.provisionGitSource(containerName, opts)
		}); err != nil {
			return nil, m.abortCreate(containerName, opts.Username, jumpAccountDone, accountPreexisted,
				fmt.Errorf("failed to provision git source: %w", err))
		}
	}

	// Join the jump-account goroutine (step 3). Every failure return above
	// joins it too, through abortCreate (#2850): it used to be skipped, which
	// left the host account behind, and left the goroutine free to create it
	// after the rollback had already run.
	if jumpAccountDone != nil {
		if err := <-jumpAccountDone; err != nil {
			return nil, m.abortCreate(containerName, opts.Username, nil, accountPreexisted, err)
		}
	}

	// Get container info
	var info *incus.ContainerInfo
	if err := m.timed(StageGetInfo, func() error {
		var err error
		info, err = m.incus.GetContainer(containerName)
		return err
	}); err != nil {
		return nil, fmt.Errorf("failed to get container info: %w", err)
	}

	// Keep the warnings with the box (#4200): an async creator holds only the
	// CREATING answer, so GetContainer is where it reads them. Only written
	// when there is one: the instance is new, so it starts without the key.
	kept := m.keepProvisioningWarnings(containerName, stackWarnings)

	if m.observeStage != nil {
		m.observeStage(StageTotal, time.Since(createStart))
	}
	if info != nil {
		info.Warnings = stackWarnings
		info.ProvisioningWarnings = kept
	}
	return info, nil
}

// keepProvisioningWarnings writes the bounded warnings to the box's
// ProvisioningWarningsKey and returns what it kept. Best-effort: a refused
// write is logged, the create still succeeds, and nothing is reported kept.
func (m *Manager) keepProvisioningWarnings(containerName string, warnings []string) []string {
	value := incus.EncodeProvisioningWarnings(warnings)
	if value == "" {
		return nil
	}
	if err := m.incus.SetConfig(containerName, incus.ProvisioningWarningsKey, value); err != nil {
		log.Printf("Warning: could not keep %d provisioning warning(s) on %q: %v (they reach the create response and this log only)", len(warnings), containerName, err)
		return nil
	}
	return incus.BoundProvisioningWarnings(warnings)
}

// generatePassword generates a random password of the given byte length (hex-encoded).
func generatePassword(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate random password: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// provisionWindowsVM handles the Windows-specific provisioning after the VM
// has been created, started, and labelled.
func (m *Manager) provisionWindowsVM(vmName string, opts *CreateOptions) (*incus.ContainerInfo, error) {
	if opts.Verbose {
		fmt.Println("  [3/4] Waiting for Windows VM network (this may take 1-2 minutes)...")
	}

	// Windows VMs take much longer to boot than Linux containers
	ipAddr, err := m.incus.WaitForNetwork(vmName, 120*time.Second)
	if err != nil {
		_ = m.cleanup(vmName)
		return nil, fmt.Errorf("failed to get VM IP: %w", err)
	}

	if opts.Verbose {
		fmt.Printf("  VM IP: %s\n", ipAddr)
	}

	// Signal provisioning state
	if opts.OnProvisioning != nil {
		opts.OnProvisioning()
	}

	// Generate and set Administrator password
	if opts.Verbose {
		fmt.Println("  [4/4] Setting Administrator password and verifying RDP...")
	}

	password, err := generatePassword(16)
	if err != nil {
		_ = m.cleanup(vmName)
		return nil, fmt.Errorf("failed to generate password: %w", err)
	}

	// Set Administrator password via PowerShell
	psCmd := fmt.Sprintf(
		"Set-LocalUser -Name Administrator -Password (ConvertTo-SecureString '%s' -AsPlainText -Force)",
		password,
	)
	if err := m.incus.Exec(vmName, []string{"powershell", "-Command", psCmd}); err != nil {
		_ = m.cleanup(vmName)
		return nil, fmt.Errorf("failed to set Administrator password: %w", err)
	}

	// Verify RDP is listening on port 3389
	rdpCheck := "Test-NetConnection -ComputerName localhost -Port 3389 -InformationLevel Quiet"
	if err := m.incus.Exec(vmName, []string{"powershell", "-Command", rdpCheck}); err != nil {
		if opts.Verbose {
			fmt.Println("  Warning: RDP port 3389 check failed — RDP may not be enabled in the golden image")
		}
	}

	// Store RDP password as a label on the VM for the server to retrieve
	opts.RDPPassword = password
	if err := m.incus.SetLabels(vmName, map[string]string{
		"rdp-password": password,
	}); err != nil {
		log.Printf("Warning: failed to store RDP password label: %v", err)
	}

	info, err := m.incus.GetContainer(vmName)
	if err != nil {
		return nil, fmt.Errorf("failed to get VM info: %w", err)
	}

	if opts.Verbose {
		fmt.Printf("  Windows VM ready: RDP at %s:3389 (user: Administrator)\n", ipAddr)
	}

	return info, nil
}

// installPackages installs required packages in the container
// stackEnvPrefix builds a shell fragment that exports stack parameters as
// environment variables (CONTAINARIUM_STACK_<name>) for the install script.
// Returns empty string if params is empty. Values are single-quoted with
// embedded single-quotes escaped.
func stackEnvPrefix(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	var b strings.Builder
	for k, v := range params {
		// Single-quote escape: close, escape, reopen. 'foo'\''bar' => foo'bar
		escaped := strings.ReplaceAll(v, "'", `'\''`)
		b.WriteString("export CONTAINARIUM_STACK_")
		b.WriteString(k)
		b.WriteString("='")
		b.WriteString(escaped)
		b.WriteString("'; ")
	}
	return b.String()
}

// cloudInitPresent reports whether containerName's image has cloud-init on
// its PATH (#1530). A probe failure (transport error) or a non-zero exit
// (genuinely absent, or a shell that doesn't support `command -v` — neither
// worth distinguishing here) both count as "not present": the wait this
// guards is a courtesy, not a correctness requirement, so failing safe here
// only costs a skipped wait, never a false "it's fine to proceed" on a boot
// that's actually still settling.
func (m *Manager) cloudInitPresent(containerName string) bool {
	_, _, exitCode, err := m.incus.ExecWithExitCode(containerName, []string{"sh", "-c", "command -v cloud-init"})
	return err == nil && exitCode == 0
}

func (m *Manager) installPackages(containerName string, enablePodman bool, stackID string, stackParams map[string]string, username string, family ostype.OSFamily) error {
	return m.installPackagesInto(containerName, enablePodman, stackID, stackParams, username, family, nil)
}

// installPackagesCollect is installPackages that also returns a warning for
// each stack step that failed. A failed stack step does not fail the create
// (#4171), but the caller must be able to see it.
func (m *Manager) installPackagesCollect(containerName string, enablePodman bool, stackID string, stackParams map[string]string, username string, family ostype.OSFamily) ([]string, error) {
	var warnings []string
	err := m.installPackagesInto(containerName, enablePodman, stackID, stackParams, username, family, &warnings)
	return warnings, err
}

// runStackUserSteps runs the stack steps that need the box's user: its
// post-install commands (as that user, with the stack parameters exported as
// CONTAINARIUM_STACK_<name> env vars through su -c, which runs a shell that
// evaluates the export and the command) and docker group membership. It must
// run after the user exists: before that, `su - <user>` and `usermod` fail and
// the steps never take effect (#4219). A failed step does not fail the create;
// each one is returned as a warning naming it (#4171).
func (m *Manager) runStackUserSteps(containerName, stackID string, stackParams map[string]string, username string, family ostype.OSFamily) []string {
	if stackID == "" {
		return nil
	}
	var warnings []string
	envPrefix := stackEnvPrefix(stackParams)
	if stack, err := stacks.GetDefault().GetStack(stackID); err == nil {
		steps := stack.GetPostInstallForFamily(string(family))
		for i, cmd := range steps {
			userCmd := []string{"su", "-", username, "-c", envPrefix + cmd}
			if err := m.execChecked(containerName, userCmd); err != nil {
				w := stackStepWarning(stackID, "post-install", i+1, len(steps), cmd, err)
				log.Printf("Warning: stack post-install on %q: %s", containerName, w)
				warnings = append(warnings, w)
			}
		}
	}

	// Add user to docker group if docker stack is selected
	if stackID == "docker" || stackID == "gpu-docker" {
		m.execBestEffort(containerName, "docker group membership", []string{"usermod", "-aG", "docker", username})
	}
	return warnings
}

// stackStepWarning describes a failed stack step for the create response. It
// names the step by its position and the start of its command, never the
// parameter-bearing environment prefix the step ran with.
func stackStepWarning(stackID, phase string, idx, total int, cmd string, err error) string {
	cmd = strings.Join(strings.Fields(strings.ToValidUTF8(cmd, "")), " ")
	if r := []rune(cmd); len(r) > 80 {
		cmd = string(r[:80]) + "..."
	}
	// The warning travels in a proto3 string field, which must be valid UTF-8
	// and is documented as one line; the step's output tail is cut at a byte
	// offset and spans lines, so repair and collapse it here.
	w := fmt.Sprintf("stack %q %s step %d of %d failed (%s): %v", stackID, phase, idx, total, cmd, err)
	return strings.Join(strings.Fields(strings.ToValidUTF8(w, "")), " ")
}

func (m *Manager) installPackagesInto(containerName string, enablePodman bool, stackID string, stackParams map[string]string, username string, family ostype.OSFamily, warnings *[]string) error {
	pkgMgr := ospkg.ForFamily(family)
	familyStr := string(family)

	// Wait a bit for cloud-init to finish, but only when the image actually
	// ships it (#1530): a benchmark investigation found images:ubuntu/24.04
	// — this daemon's default create base — has no cloud-init at all, so
	// this wait was pure dead time on every stackless create against it
	// (~5s of the ~90s a create took at 200m CPU).
	if m.cloudInitPresent(containerName) {
		wait := m.cloudInitWait
		if wait == 0 {
			wait = defaultCloudInitWait
		}
		time.Sleep(wait)
	}

	// Update package lists
	if err := m.execChecked(containerName, pkgMgr.UpdateCmd()); err != nil {
		return fmt.Errorf("package repo update failed: %w", err)
	}

	// Build package list from OS-specific base packages
	packages := pkgMgr.BasePackages()

	// Stack pre-install steps below fetch repository keys with curl and gpg,
	// before the package install that would otherwise bring them in.
	if family == ostype.Debian && (enablePodman || stackID != "") {
		if err := m.execChecked(containerName, pkgMgr.InstallCmd([]string{"curl", "gpg"})); err != nil {
			return fmt.Errorf("failed to install prerequisites: %w", err)
		}
	}

	// Podman comes from the distribution's own repositories. A third-party
	// repository used here once left boxes without podman when one of its
	// mirrors was inconsistent (#4160).
	if enablePodman {
		packages = append(packages, "podman")
	}

	// Collect base script packages and run their pre-install commands
	stackMgr := stacks.GetDefault()
	baseScripts := stackMgr.GetAllBaseScripts()
	for _, bs := range baseScripts {
		for _, cmd := range bs.GetPreInstallForFamily(familyStr) {
			cmd = strings.ReplaceAll(cmd, "{{USERNAME}}", username)
			m.execBestEffort(containerName, "base script pre-install", []string{"bash", "-c", cmd})
		}
		packages = append(packages, bs.GetPackagesForFamily(familyStr)...)
	}

	// Add stack-specific packages and run pre-install commands
	envPrefix := stackEnvPrefix(stackParams)
	if stackID != "" {
		stack, err := stackMgr.GetStack(stackID)
		if err == nil {
			// Run pre-install commands as root (e.g., adding repos). Stack
			// parameters are exported as CONTAINARIUM_STACK_<name> env vars.
			steps := stack.GetPreInstallForFamily(familyStr)
			for i, cmd := range steps {
				if err := m.execChecked(containerName, []string{"bash", "-c", envPrefix + cmd}); err != nil {
					w := stackStepWarning(stackID, "pre-install", i+1, len(steps), cmd, err)
					log.Printf("Warning: stack pre-install on %q: %s", containerName, w)
					if warnings != nil {
						*warnings = append(*warnings, w)
					}
				}
			}
			packages = append(packages, stack.GetPackagesForFamily(familyStr)...)
		}
	}

	// Install packages
	if err := m.execChecked(containerName, pkgMgr.InstallCmd(packages)); err != nil {
		return fmt.Errorf("package install failed: %w", err)
	}

	// mosh + tmux-on-login for phone clients (#2121). User-independent, so
	// it stays inside installPackages and lands in baked images too.
	m.installLoginExtras(containerName, pkgMgr)

	// Enable services and install podman-compose
	if enablePodman {
		if err := m.execChecked(containerName, []string{"systemctl", "enable", "podman"}); err != nil {
			return fmt.Errorf("failed to enable podman: %w", err)
		}
		if err := m.execChecked(containerName, []string{"systemctl", "start", "podman"}); err != nil {
			return fmt.Errorf("failed to start podman: %w", err)
		}

		// #908: point the box's podman at the operator-configured registry
		// mirror(s) so multi-GB image pulls come from the LAN, not the WAN. A
		// non-destructive registries.conf.d drop-in; no-op when no mirror is
		// configured. Best-effort: a mirror-config failure must not fail box
		// provisioning — podman still pulls from upstream (today's behavior).
		if err := m.writeRegistryMirrors(containerName); err != nil {
			log.Printf("Warning: registry-mirror config on %q: %v", containerName, err)
		}

		// Install podman-compose via pip
		if err := m.execChecked(containerName, pkgMgr.PipInstallCmd()); err != nil {
			log.Printf("Warning: failed to install pip: %v", err)
		} else {
			if err := m.execChecked(containerName, []string{"pip3", "install", "--break-system-packages", "podman-compose"}); err != nil {
				log.Printf("Warning: failed to install podman-compose via pip: %v", err)
			}
		}

		// Per-user podman reboot durability runs from Create (not here):
		// installPackages must stay user-independent so BakeBaseImage
		// (#1037) can run it into a shared base image. See issue #387.
	}

	// Key-only SSH inside the box (#2424). A box sshd otherwise inherits
	// the image default (PasswordAuthentication yes), and the owner's
	// NOPASSWD sudo is one `passwd` away from making that reachable. The
	// managed drop-in sorts before every distro/cloud-init drop-in, so it
	// wins under sshd's first-match rule. It is user-independent, so it
	// lands in baked base images too; the posture reconciler
	// (internal/security) re-asserts it on running boxes afterwards.
	// Fatal on failure: a box this daemon cannot write a file into is not
	// a box the rest of provisioning will succeed on either.
	if err := m.execChecked(containerName, []string{"mkdir", "-p", sshdpolicy.DropInDir}); err != nil {
		return fmt.Errorf("failed to create %s: %w", sshdpolicy.DropInDir, err)
	}
	if err := m.incus.WriteFile(containerName, sshdpolicy.DropInPath, sshdpolicy.DropInContent(), sshdpolicy.DropInMode); err != nil {
		return fmt.Errorf("failed to write sshd policy drop-in: %w", err)
	}

	sshService := pkgMgr.SSHServiceName()
	if err := m.execChecked(containerName, []string{"systemctl", "enable", sshService}); err != nil {
		return fmt.Errorf("failed to enable %s: %w", sshService, err)
	}
	// restart, not start: an image that ships sshd already running would
	// otherwise keep serving the pre-drop-in configuration.
	if err := m.execChecked(containerName, []string{"systemctl", "restart", sshService}); err != nil {
		return fmt.Errorf("failed to restart %s: %w", sshService, err)
	}

	// Run base scripts post-install commands as root
	for _, bs := range baseScripts {
		for _, cmd := range bs.GetPostInstallForFamily(familyStr) {
			cmd = strings.ReplaceAll(cmd, "{{USERNAME}}", username)
			m.execBestEffort(containerName, "base script post-install", []string{"bash", "-c", cmd})
		}
	}

	// The stack steps that run as the box's user (post-install, docker group
	// membership) are not run here: this function is user-independent and the
	// user does not exist yet. Create runs them with runStackUserSteps once the
	// user is created (#4219).

	// Install cgroup wrappers so nested containers see LXC resource limits
	isDockerStack := stackID == "docker" || stackID == "gpu-docker"
	if err := m.installCgroupWrappers(containerName, enablePodman, isDockerStack); err != nil {
		log.Printf("Warning: failed to install cgroup wrappers: %v", err)
	}

	// Install OCI runtime for Docker so Compose v2 and API-created containers
	// also see LXC cgroup limits (CLI wrapper only catches docker CLI calls)
	if isDockerStack {
		if err := m.installDockerOCIRuntime(containerName); err != nil {
			log.Printf("Warning: failed to install Docker OCI runtime: %v", err)
		}
		// Configure NVIDIA runtime for Docker if gpu-docker stack
		if stackID == "gpu-docker" {
			m.execBestEffort(containerName, "nvidia docker runtime", []string{"nvidia-ctk", "runtime", "configure", "--runtime=docker"})
			m.execBestEffort(containerName, "docker restart for the nvidia runtime", []string{"systemctl", "restart", "docker"})
		}
	}

	return nil
}

// enablePodmanRestartDurability makes podman workloads in a freshly-provisioned
// tenant survive a host reboot/preemption. The LXC already auto-starts
// (boot.autostart=true) and host boot → Incus → tenant systemd is in place; the
// remaining link is restarting the podman containers themselves. This wires up
// both podman runtimes:
//
//   - rootful: enable the system podman-restart.service, which on boot restarts
//     every root-owned container created with --restart=always|unless-stopped.
//   - rootless: enable-linger for the tenant user so their systemd --user
//     manager starts at boot even with no login session, and enable the *user*
//     podman-restart.service (installed by symlink so it doesn't depend on a
//     live user bus at provision time) to do the same for their containers.
//
// All best-effort and non-fatal: a missing unit (older podman) or any failure
// is logged, not propagated, so it never blocks container creation. It only
// restarts containers that carry a restart policy — callers/tenants must still
// create workloads with --restart=always (or a compose `restart: always`). See
// issue #387.
// enableUserUnitScript runs inside the box as root, with the account name as $1.
// The account owns its home, so it can plant a symlink at any path below it.
// The script refuses a symlink on the path and changes ownership without
// following links (#3670).
const enableUserUnitScript = `set -e
home=$(getent passwd "$1" | cut -d: -f6)
unit=$(ls /usr/lib/systemd/user/podman-restart.service /lib/systemd/user/podman-restart.service 2>/dev/null | head -1)
[ -n "$home" ] && [ -n "$unit" ] || { echo "podman-restart user unit or home not found; skipping" >&2; exit 0; }
# The account owns its home, so it can plant a symlink on any of these paths.
# Refuse rather than let root mkdir, ln or chown through one (#3670).
for p in "$home/.config" "$home/.config/systemd" "$home/.config/systemd/user" "$home/.config/systemd/user/default.target.wants"; do
  if [ -L "$p" ]; then echo "refusing: $p is a symlink" >&2; exit 1; fi
done
mkdir -p "$home/.config/systemd/user/default.target.wants"
ln -sfn "$unit" "$home/.config/systemd/user/default.target.wants/podman-restart.service"
chown -R -h "$1:$1" "$home/.config"`

func (m *Manager) enablePodmanRestartDurability(containerName, username string) {
	// Rootful: system-wide podman-restart.service.
	if err := m.incus.Exec(containerName, []string{"systemctl", "enable", "podman-restart.service"}); err != nil {
		log.Printf("Warning: failed to enable system podman-restart.service in %q: %v", containerName, err)
	}

	// Rootless: linger + user podman-restart.service for the tenant user.
	if username == "" {
		return
	}
	if err := m.incus.Exec(containerName, []string{"loginctl", "enable-linger", username}); err != nil {
		log.Printf("Warning: failed to enable-linger for %q in %q: %v", username, containerName, err)
	}
	// Enable the user unit by creating the wants symlink directly. `systemctl
	// --user enable` would need a live user bus (not guaranteed mid-provision),
	// whereas the symlink is what enable produces and is picked up when the
	// lingering user manager starts at boot. Idempotent (ln -sf). Resolves the
	// home dir and the shipped unit path at run time so it works across distros.
	if err := m.incus.Exec(containerName, []string{"bash", "-c", enableUserUnitScript, "bash", username}); err != nil {
		log.Printf("Warning: failed to enable user podman-restart.service for %q in %q: %v", username, containerName, err)
	}
}

// podmanAppArmorScript lets an account without root create a user namespace in
// the box, which rootless podman needs. It runs as root and does nothing where
// that already works. Its last line on stderr is the reason it failed.
//
// Only the download has a deadline, so that an unreachable mirror cannot hold up
// the create. The install itself works from the local cache and is not cut
// short: killing dpkg would leave the box's package database half-configured.
const podmanAppArmorScript = `userns_ok() { runuser -u nobody -- unshare --user true 2>/dev/null; }
userns_ok && exit 0
export DEBIAN_FRONTEND=noninteractive
timeout -k 10 90 sh -c 'apt-get -o DPkg::Lock::Timeout=30 update && apt-get -o DPkg::Lock::Timeout=30 install -y --download-only apparmor' || { echo "could not download the apparmor package" >&2; exit 1; }
apt-get -o DPkg::Lock::Timeout=30 install -y --no-download apparmor || { echo "could not install the apparmor package" >&2; exit 1; }
userns_ok || { echo "the apparmor package of this release has no profile for it" >&2; exit 1; }`

// installPodmanAppArmorProfiles lets the box's user run podman without sudo in
// an unprivileged box. A host with kernel.apparmor_restrict_unprivileged_userns=1
// (the default since Ubuntu 23.10) refuses a user namespace to a process with
// no AppArmor profile, and an unprivileged box has an AppArmor namespace of its
// own, which starts without the host's profiles. Rootless podman then fails with
// "cannot clone: Permission denied". The apparmor package of Ubuntu 24.04 brings
// the profiles and loads them again at every boot; older releases do not.
//
// Never call this for a privileged box: it is AppArmor-unconfined and has no
// namespace of its own, so a profile loaded in it could replace the host's.
//
// It returns a warning for the box's owner, or "". A failure does not fail the
// create, because podman run as root works without the profiles.
func (m *Manager) installPodmanAppArmorProfiles(containerName string, family ostype.OSFamily) string {
	if family != ostype.Debian {
		return ""
	}
	err := m.execChecked(containerName, []string{"/bin/sh", "-c", podmanAppArmorScript})
	if err == nil {
		return ""
	}
	log.Printf("Warning: rootless podman may not work in %q: %v", containerName, err)
	return "podman works only with sudo in this box: setting up rootless podman failed (AppArmor profiles)"
}

// timedExecer is the optional capability a Manager's incus backend can
// offer: an Exec bounded by an explicit deadline instead of blocking
// forever on a wedged operation. Detected via type assertion so a backend
// that doesn't implement it (test doubles that predate it) falls back to
// the ordinary, unbounded Exec — mirrors the compactSigner pattern in
// containarium-cloud's internal/auth/metrics_token.go.
type timedExecer interface {
	ExecWithTimeout(containerName string, command []string, timeout time.Duration) error
}

// createUserTimeout bounds createUser's exec (cloud#1128): a wedged Incus
// operation has previously hung this step forever, which pins the
// container's reported state at CREATING with no terminal state ever
// reached — the goroutine that would report ERROR never gets that far. A
// var (not const) so tests can shrink it.
var createUserTimeout = 60 * time.Second

// createUser creates a user in the container with sudo access.
//
// The three account commands run as ONE `sh -c` exec, not three: each
// in-guest Exec is a websocket-upgrading Incus operation at ~50-150ms
// apiece, and this path is on every create (Finding 2 in
// docs/architecture/two-digit-ms-sandbox-spawn.md). Every argv is
// rendered through shellJoin, so nothing in it — username included —
// is ever interpreted by the shell.
func (m *Manager) createUser(containerName, username string, family ostype.OSFamily) error {
	pkgMgr := ospkg.ForFamily(family)

	script := shellJoin(pkgMgr.CreateUserCmd(username, "")) + // OS-aware: adduser on Debian, useradd on RHEL
		" && " + shellJoin([]string{"usermod", "-aG", pkgMgr.SudoGroup(), username}) + // "sudo" on Debian, "wheel" on RHEL
		// Podman typically runs rootless; group membership is best-effort
		// (ignored when the group doesn't exist), as it always was.
		" && { " + shellJoin([]string{"usermod", "-aG", "podman", username}) + " || true; }"

	execFn := m.incus.Exec
	if te, ok := m.incus.(timedExecer); ok {
		execFn = func(name string, cmd []string) error {
			return te.ExecWithTimeout(name, cmd, createUserTimeout)
		}
	}
	if err := execFn(containerName, []string{"/bin/sh", "-c", script}); err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}

	// Allow passwordless sudo
	// SECURITY FIX: Use Incus file push API instead of shell echo
	// This prevents potential shell injection if username validation is ever relaxed
	sudoersLine := fmt.Sprintf("%s ALL=(ALL) NOPASSWD:ALL\n", username)
	sudoersPath := fmt.Sprintf("/etc/sudoers.d/%s", username)

	if err := m.incus.WriteFile(containerName, sudoersPath, []byte(sudoersLine), "0440"); err != nil {
		return fmt.Errorf("failed to configure sudo: %w", err)
	}

	return nil
}

// SetAuthorizedKeys sets a user's authorized_keys to exactly the given set of
// SSH public keys. It is the exported entry point for the box.BoxBackend seam
// (pkg/core/box/lxc); it delegates to the same addSSHKeys path the create flow
// uses, which overwrites authorized_keys via the Incus file push API. The
// container name follows the create-time convention (<username>-container).
func (m *Manager) SetAuthorizedKeys(username string, sshKeys []string) error {
	return m.addSSHKeys(username+"-container", username, sshKeys)
}

// addSSHKeysStagingPath is where addSSHKeys stages the authorized_keys
// content (via the file push API, root-owned 0600) before the placement
// exec installs it into the user's home. Suffixed per-user so concurrent
// seeding of different accounts can't collide.
func addSSHKeysStagingPath(username string) string {
	return "/run/containarium.authorized_keys." + username
}

// addSSHKeys sets the SSH public keys in a user's authorized_keys.
// SECURITY: Uses Incus file push API to avoid shell injection vulnerabilities
//
// One WriteFile + one exec, not three execs around a write: the content
// is staged via the file API (so key material still never passes through
// a shell), then a single script creates the directory and installs the
// file with the right mode and owner. Each in-guest Exec is a
// websocket-upgrading Incus operation at ~50-150ms apiece (Finding 2 in
// docs/architecture/two-digit-ms-sandbox-spawn.md). The username reaches
// the script only as a positional parameter, never spliced into the
// script text — same idiom as enablePodmanRestartDurability.
func (m *Manager) addSSHKeys(containerName, username string, sshKeys []string) error {
	content, err := authorizedKeysContent(sshKeys)
	if err != nil {
		return err
	}
	staging := addSSHKeysStagingPath(username)
	if err := m.incus.WriteFile(containerName, staging, content, "0600"); err != nil {
		return fmt.Errorf("failed to write authorized_keys: %w", err)
	}
	if err := m.incus.Exec(containerName, placeSSHKeysCmd(username, staging)); err != nil {
		return fmt.Errorf("failed to install authorized_keys: %w", err)
	}
	return nil
}

// authorizedKeysContent builds an authorized_keys file, one key per line.
func authorizedKeysContent(sshKeys []string) ([]byte, error) {
	// Build authorized_keys content safely (no shell involved).
	// Validate each key to prevent placeholder/template strings (e.g., "YOUR_KEY")
	// from being written as if they were valid SSH keys.
	var keysContent strings.Builder
	for _, key := range sshKeys {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if err := ValidateSSHPublicKey(key); err != nil {
			return nil, fmt.Errorf("invalid SSH key: %w", err)
		}
		keysContent.WriteString(key)
		keysContent.WriteString("\n")
	}

	return []byte(keysContent.String()), nil
}

// placeSSHKeysCmd is the in-box command that installs the staged file as the
// user's authorized_keys and removes it.
func placeSSHKeysCmd(username, staging string) []string {
	// $1 = .ssh dir, $2 = username, $3 = staged content.
	const placeKeys = `set -e
install -d -m 700 -o "$2" -g "$2" "$1"
install -m 600 -o "$2" -g "$2" "$3" "$1/authorized_keys"
rm -f "$3"`
	return []string{"/bin/sh", "-c", placeKeys, "sh", fmt.Sprintf("/home/%s/.ssh", username), username, staging}
}

// List lists all containers
func (m *Manager) List() ([]incus.ContainerInfo, error) {
	return m.incus.ListContainers()
}

// Get gets information about a specific container
// SetEnv sets an environment variable on an existing container.
// Thin wrapper over the incus client's SetEnv so callers in the
// internal/server layer don't need to import the incus package
// directly. Used by AdoptMigratedContainer to re-stamp OTel env
// vars at the destination's collector IP after a migration.
func (m *Manager) SetEnv(containerName, key, value string) error {
	// The Backend interface used in tests doesn't expose SetEnv, so
	// we type-assert to the concrete client. Tests using the mock
	// backend won't exercise this path (AdoptMigratedContainer is
	// not in the unit test surface today).
	if real, ok := m.incus.(*incus.Client); ok {
		return real.SetEnv(containerName, key, value)
	}
	return fmt.Errorf("SetEnv not supported on this incus backend (mock?)")
}

// UnsetEnv removes an environment variable from an existing
// container's Incus config (deletes the key rather than setting it
// to empty — empty-string OTEL_* vars are treated as misconfigured
// by some SDKs, so absence is the right "disabled" representation).
// Idempotent. Used by ToggleMonitoring's disable path.
func (m *Manager) UnsetEnv(containerName, key string) error {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.UnsetEnv(containerName, key)
	}
	return fmt.Errorf("UnsetEnv not supported on this incus backend (mock?)")
}

// SetConfig writes an arbitrary Incus config key on a container.
// Used by ToggleAutoSleep to persist the user.containarium.* keys
// that Phase 2 and Phase 3 will read.
func (m *Manager) SetConfig(containerName, key, value string) error {
	return m.incus.SetConfig(containerName, key, value)
}

// UnsetConfig removes an arbitrary Incus config key from a container.
// Used by SetContainerTTL's clear path (duration_seconds == 0) so the
// "no TTL" state is represented by key absence — symmetric with
// UnsetEnv for the OTel keys. Idempotent: missing keys are not an
// error on the backend.
func (m *Manager) UnsetConfig(containerName, key string) error {
	return m.incus.UnsetConfig(containerName, key)
}

// GetContainerImageFingerprint returns the Incus-computed
// fingerprint of the image the container was created from
// (Phase 3.1 Phase-C). Thin delegate so the server-layer
// digest verifier doesn't need a direct reference to the
// incus backend.
func (m *Manager) GetContainerImageFingerprint(containerName string) (string, error) {
	return m.incus.GetContainerImageFingerprint(containerName)
}

// WriteFile writes a byte slice into the named container at
// `path` with `mode` (e.g. "0400"). Used by the Phase 4.3
// file-delivery secret stamper. Type-asserts to the concrete
// client like SetEnv does; the mock backend used in tests
// surfaces a descriptive error rather than silently
// no-op'ing.
func (m *Manager) WriteFile(containerName, path string, content []byte, mode string) error {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.WriteFile(containerName, path, content, mode)
	}
	return fmt.Errorf("WriteFile not supported on this incus backend (mock?)")
}

// ReadFileStream retrieves a file without buffering it in host memory.
func (m *Manager) ReadFileStream(containerName, path string) (io.ReadCloser, error) {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.ReadFileStream(containerName, path)
	}
	return nil, fmt.Errorf("ReadFileStream not supported on this incus backend")
}

// WriteFileStream consumes a file stream, including any final read error.
func (m *Manager) WriteFileStream(containerName, path string, content io.Reader, mode string) error {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.WriteFileStream(containerName, path, content, mode)
	}
	return fmt.Errorf("WriteFileStream not supported on this incus backend")
}

// PushFile is WriteFile streamed from content instead of held in memory
// (the guardrail deploy gate delivers whole datasets this way).
func (m *Manager) PushFile(containerName, path string, content io.ReadSeeker, mode string) error {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.PushFile(containerName, path, content, mode)
	}
	return fmt.Errorf("PushFile not supported on this incus backend (mock?)")
}

// Exec runs a command inside the container. Phase 4.3 uses
// it to mkdir + chmod the /run/secrets directory once per
// stamp; broader callers like AdoptMigratedContainer already
// reach Exec directly via the incus.Client. Type-asserts to
// the concrete client.
func (m *Manager) Exec(containerName string, command []string) error {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.Exec(containerName, command)
	}
	return fmt.Errorf("Exec not supported on this incus backend (mock?)")
}

// ExecWithOutput runs a command inside the container and returns its
// stdout/stderr. Used by the backup server to surface pg_dump /
// pg_restore diagnostics (which go to stderr) when the command fails.
// Type-asserts to the concrete client.
func (m *Manager) ExecWithOutput(containerName string, command []string) (string, string, error) {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.ExecWithOutput(containerName, command)
	}
	return "", "", fmt.Errorf("ExecWithOutput not supported on this incus backend (mock?)")
}

// ExecWithExitCode runs a command inside the container and reports a
// non-zero exit as data (exitCode) rather than folding it into err — the
// caller needs to distinguish "ran and failed" (e.g. `id` reporting no
// such user, #1487) from "couldn't run it at all" (transport/backend
// error). Unlike ExecWithOutput, ExecWithExitCode is already part of the
// incus.Backend interface, so this is a direct call, not a type-assertion
// to the concrete client — it works against the mock backend in tests.
func (m *Manager) ExecWithExitCode(containerName string, command []string) (stdout, stderr string, exitCode int, err error) {
	return m.incus.ExecWithExitCode(containerName, command)
}

// ReadFile pulls a file from inside the container into host memory.
// Used by the backup server to retrieve a pg_dump artifact written to
// the container's /tmp before shipping it off-host. Suitable for
// logical dumps (typically MBs); not for arbitrarily large files.
// Type-asserts to the concrete client.
func (m *Manager) ReadFile(containerName, path string) ([]byte, error) {
	if real, ok := m.incus.(*incus.Client); ok {
		return real.ReadFile(containerName, path)
	}
	return nil, fmt.Errorf("ReadFile not supported on this incus backend (mock?)")
}

// WriteOTelEnvFile drops the monitoring env vars as a dotenv file at
// OTelEnvFilePath inside the container, so docker-compose / nested
// docker apps can consume them via `env_file:` — they don't inherit
// the LXC's Incus-config environment. See #370. Thin shim over the
// shared WriteEnvFile delivery (#492).
func (m *Manager) WriteOTelEnvFile(containerName string, env map[string]string) error {
	return m.WriteEnvFile(containerName, OTelEnvFile, env)
}

// RemoveOTelEnvFile deletes the dotenv file written by
// WriteOTelEnvFile. Used on the monitoring-disable path so a stale
// endpoint doesn't linger. Best-effort by nature (rm -f); a missing
// file is not an error. Thin shim over the shared RemoveEnvFile (#492).
func (m *Manager) RemoveOTelEnvFile(containerName string) error {
	return m.RemoveEnvFile(containerName, OTelEnvFile)
}

func (m *Manager) Get(username string) (*incus.ContainerInfo, error) {
	containerName := username + "-container"
	return m.incus.GetContainer(containerName)
}

// GetConsoleLog returns the container's boot-time console ring-buffer log.
// See incus.Backend.GetConsoleLog.
func (m *Manager) GetConsoleLog(username string) (string, error) {
	containerName := username + "-container"
	return m.incus.GetConsoleLog(containerName)
}

// Stop stops a running container
func (m *Manager) Stop(username string, force bool) error {
	containerName := username + "-container"
	return m.incus.StopContainer(containerName, force)
}

// Start starts a stopped container. The boot.autostart value an ordinary stop
// recorded is restored on the way (#4311); see startInstance.
func (m *Manager) Start(username string) error {
	return m.startInstance(username + "-container")
}

// StopIfRunning stops the container unless it is already stopped (#3242). A
// stop request asks for an end state; when that state already holds the call
// succeeds with changed=false and sends no action to the backend, so callers can
// skip post-stop work (stamping stopped_at, dropping the key, emitting an
// event). The state is re-read when the backend's stop fails: a concurrent stop
// that won the race leaves the instance Stopped, which is success for this
// caller too (changed=false). Any other failure, including a lookup that
// reports the instance missing, is returned unchanged for the caller to
// classify.
func (m *Manager) StopIfRunning(username string, force bool) (changed bool, err error) {
	return m.ensureState(username+"-container", "Stopped", func(n string) error { return m.incus.StopContainer(n, force) })
}

// StartIfStopped is the start counterpart of StopIfRunning: an instance that is
// already Running is success with changed=false (#3242).
//
// Like Start it restores the boot.autostart value an ordinary stop recorded
// (#4311), including on a box found already running with the record still on
// it (started outside the daemon, or by a start that lost a race).
func (m *Manager) StartIfStopped(username string) (changed bool, err error) {
	name := username + "-container"
	changed, err = m.ensureState(name, "Running", m.startInstance)
	if err == nil && !changed {
		m.restoreAutostartIfRunning(name)
	}
	return changed, err
}

func (m *Manager) ensureState(containerName, want string, act func(string) error) (bool, error) {
	info, err := m.incus.GetContainer(containerName)
	if err != nil {
		return false, err
	}
	if info != nil && info.State == want {
		return false, nil
	}
	if err := act(containerName); err != nil {
		// Close the read-then-act race: someone else reached the end state.
		if cur, gerr := m.incus.GetContainer(containerName); gerr == nil && cur != nil && cur.State == want {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Delete deletes a container
func (m *Manager) Delete(username string, force bool) error {
	containerName := username + "-container"

	// Get container state
	info, err := m.incus.GetContainer(containerName)
	if err != nil {
		return fmt.Errorf("container not found: %w", err)
	}

	// Stop if running
	if info.State == "Running" {
		if err := m.incus.StopContainer(containerName, force); err != nil {
			return fmt.Errorf("failed to stop container: %w", err)
		}
	}

	// Delete
	if err := m.incus.DeleteContainer(containerName); err != nil {
		return fmt.Errorf("failed to delete container: %w", err)
	}

	return nil
}

// cleanup removes a container (used on creation failure)
// jumpAccountJoinTimeout bounds how long a failing create waits for the
// concurrent account creation (flock -w 30 and a few retries bound it already;
// this is the backstop). A var so a test can shorten it.
var jumpAccountJoinTimeout = 2 * time.Minute

// abortCreate rolls back a Linux create that failed after step 3 started the
// host jump-account goroutine, and returns cause (#2850). The container is
// removed as before. Then, if the account goroutine is still in flight
// (jumpAccountDone non-nil) it is waited for, so the account cannot be created
// after the removal below; and an account that did not exist when this create
// started is removed, because nothing else will: the daemon's delete path acts
// on a box that exists, and this one is gone. An account that already existed
// is not ours and is left alone.
//
// Best-effort and quiet: a failure to remove the account is logged and never
// replaces cause, which is what the caller needs to see.
func (m *Manager) abortCreate(containerName, username string, jumpAccountDone <-chan error, accountPreexisted bool, cause error) error {
	_ = m.cleanup(containerName)
	if jumpAccountDone != nil {
		select {
		case <-jumpAccountDone:
		case <-time.After(jumpAccountJoinTimeout):
			log.Printf("[create] %q: the jump-account step did not finish within %s; leaving the host account %q for the operator", containerName, jumpAccountJoinTimeout, username)
			return cause
		}
	}
	if accountPreexisted {
		return cause
	}
	if err := deleteJumpServerAccountFn(username, false); err != nil {
		log.Printf("[create] %q: could not remove the host account %q left by the failed create: %v", containerName, username, err)
	}
	return cause
}

func (m *Manager) cleanup(containerName string) error {
	// Try to stop first (ignore errors)
	_ = m.incus.StopContainer(containerName, true)

	// Delete
	return m.incus.DeleteContainer(containerName)
}

// GetServerInfo gets information about the Incus server
func (m *Manager) GetServerInfo() (*incus.ServerInfo, error) {
	server, err := m.incus.GetServerInfo()
	if err != nil {
		return nil, err
	}

	// Convert to our own type for easier use
	info := &incus.ServerInfo{
		Version:       server.Environment.ServerVersion,
		KernelVersion: server.Environment.KernelVersion,
	}

	return info, nil
}

// getJumpServerSSHKey reads the jump server's SSH public key for ProxyJump support
func getJumpServerSSHKey() (string, error) {
	// First, try the systemd-accessible location (set up by startup script)
	systemdKeyPath := "/etc/containarium/jump_server_key.pub"
	if keyBytes, err := os.ReadFile(systemdKeyPath); err == nil {
		key := strings.TrimSpace(string(keyBytes))
		if key != "" {
			return key, nil
		}
	}

	// Fallback: Try common SSH public key locations
	// Note: This won't work if ProtectHome=true in systemd service
	// SECURITY FIX: Removed hardcoded developer username path
	homeDirectories := []string{
		os.Getenv("HOME"),
		"/home/ubuntu", // Common on Ubuntu systems
		"/home/admin",  // Common admin user
		"/root",        // Fallback to root
	}

	keyTypes := []string{"id_ed25519.pub", "id_rsa.pub", "id_ecdsa.pub"}

	for _, homeDir := range homeDirectories {
		if homeDir == "" {
			continue
		}
		for _, keyType := range keyTypes {
			keyPath := homeDir + "/.ssh/" + keyType
			if keyBytes, err := os.ReadFile(keyPath); err == nil {
				key := strings.TrimSpace(string(keyBytes))
				if key != "" {
					return key, nil
				}
			}
		}
	}

	// No SSH key found - this is OK, just means ProxyJump won't work automatically
	return "", nil
}

// Resize dynamically adjusts container resources (CPU, memory, disk) without downtime
func (m *Manager) Resize(containerName, cpu, memory, disk string, verbose bool) error {
	if verbose {
		fmt.Printf("Resizing container: %s\n", containerName)
	}

	// Check if container exists
	_, err := m.incus.GetContainer(containerName)
	if err != nil {
		return fmt.Errorf("container not found: %w", err)
	}

	changed := false

	// Resize Disk FIRST — if the container's disk is full, Incus cannot write
	// its backup.yaml for any config change. Expanding disk must happen before
	// CPU/memory changes so those updates can succeed.
	if disk != "" {
		if verbose {
			fmt.Printf("  Setting disk size: %s\n", disk)
		}
		if err := m.incus.SetDeviceSize(containerName, "root", disk); err != nil {
			return fmt.Errorf("failed to set disk size: %w", err)
		}
		changed = true
	}

	// Resize CPU
	if cpu != "" {
		if verbose {
			fmt.Printf("  Setting CPU limit: %s\n", cpu)
		}
		if err := m.incus.SetCPULimit(containerName, cpu); err != nil {
			if strings.Contains(err.Error(), "disk quota exceeded") || strings.Contains(err.Error(), "no space left") {
				return fmt.Errorf("container disk is full. Include a larger disk size in the resize request, or clean up disk space first")
			}
			return fmt.Errorf("failed to set CPU limit: %w", err)
		}
		changed = true
	}

	// Resize Memory
	if memory != "" {
		if verbose {
			fmt.Printf("  Setting memory limit: %s\n", memory)
		}
		if err := m.incus.SetConfig(containerName, "limits.memory", memory); err != nil {
			if strings.Contains(err.Error(), "disk quota exceeded") || strings.Contains(err.Error(), "no space left") {
				return fmt.Errorf("container disk is full. Include a larger disk size in the resize request, or clean up disk space first")
			}
			return fmt.Errorf("failed to set memory limit: %w", err)
		}
		changed = true
	}

	if !changed {
		return fmt.Errorf("no resources specified to resize")
	}

	if verbose {
		fmt.Println("  ✓ Resources updated successfully (no restart required)")
	}

	return nil
}

// CleanupDisk frees disk space inside a user's container
func (m *Manager) CleanupDisk(username string) (string, int64, error) {
	containerName := username + "-container"

	// Verify container exists
	_, err := m.incus.GetContainer(containerName)
	if err != nil {
		return "", 0, fmt.Errorf("container not found: %w", err)
	}

	return m.incus.CleanupDisk(containerName)
}

// InstallStack installs a stack or base script on a running container
func (m *Manager) InstallStack(username, stackID string) error {
	containerName := username + "-container"
	effectiveUser := username

	// Try username-container first; fall back to literal name (for core containers)
	info, err := m.incus.GetContainer(containerName)
	if err != nil {
		// Try the name directly (e.g., "containarium-core-caddy")
		info, err = m.incus.GetContainer(username)
		if err != nil {
			return fmt.Errorf("container not found: %w", err)
		}
		containerName = username
		// For non-standard containers, fall back to "ubuntu" as the user
		effectiveUser = "ubuntu"
	}
	if info.State != "Running" {
		return fmt.Errorf("container is not running (state: %s)", info.State)
	}

	// Verify the effective user exists in the container; fall back to "ubuntu"
	// A non-zero exit is the answer "no such user" (#4162); anything else is
	// a failure to ask, and falling back to ubuntu on it would run the
	// install as the wrong user.
	if err := m.incus.Exec(containerName, []string{"id", effectiveUser}); err != nil {
		var exitErr *incus.ExitError
		if !errors.As(err, &exitErr) {
			return fmt.Errorf("check user %q in %q: %w", effectiveUser, containerName, err)
		}
		log.Printf("User %q not found in %q, falling back to ubuntu", effectiveUser, containerName)
		effectiveUser = "ubuntu"
	}

	// Look up in both stacks and base_scripts
	stackMgr := stacks.GetDefault()
	stack, isBaseScript, err := stackMgr.GetStackOrBaseScript(stackID)
	if err != nil {
		return fmt.Errorf("unknown stack or base script: %s", stackID)
	}

	// Detect OS family from container label, or probe the container
	var family ostype.OSFamily
	if osLabel, ok := info.Labels[ostype.OSTypeLabelKey]; ok {
		family = ostype.FamilyFromLabel(osLabel)
	} else {
		family = ostype.DetectFamily(m.incus, containerName)
	}
	pkgMgr := ospkg.ForFamily(family)
	familyStr := string(family)

	// Update package repos. A base script that installs no packages (the
	// startup reconcile's timezone script) has nothing to refresh the index
	// for; running the update anyway cost every running container a round of
	// mirror traffic on each daemon start and failed outright on boxes without
	// the package manager (#2617). Dev stacks keep the update: their
	// pre-install steps may install packages themselves.
	pkgs := stack.GetPackagesForFamily(familyStr)
	if !isBaseScript || len(pkgs) > 0 {
		if err := m.incus.Exec(containerName, pkgMgr.UpdateCmd()); err != nil {
			return fmt.Errorf("package repo update failed: %w", err)
		}
	}

	// Run pre-install commands as root
	for _, cmd := range stack.GetPreInstallForFamily(familyStr) {
		cmd = strings.ReplaceAll(cmd, "{{USERNAME}}", effectiveUser)
		if err := m.incus.Exec(containerName, []string{"bash", "-c", cmd}); err != nil {
			log.Printf("Warning: pre-install command failed: %v", err)
		}
	}

	// Install packages
	if len(pkgs) > 0 {
		if err := m.incus.Exec(containerName, pkgMgr.InstallCmd(pkgs)); err != nil {
			return fmt.Errorf("package install failed: %w", err)
		}
	}

	// Run post-install commands
	for _, cmd := range stack.GetPostInstallForFamily(familyStr) {
		cmd = strings.ReplaceAll(cmd, "{{USERNAME}}", effectiveUser)
		if isBaseScript {
			// Base scripts: run as root
			if err := m.incus.Exec(containerName, []string{"bash", "-c", cmd}); err != nil {
				log.Printf("Warning: post-install command failed: %v", err)
			}
		} else {
			// Dev stacks: run as user
			userCmd := []string{"su", "-", effectiveUser, "-c", cmd}
			if err := m.incus.Exec(containerName, userCmd); err != nil {
				log.Printf("Warning: stack post-install command failed: %v", err)
			}
		}
	}

	// Record the stack so list/get report it (#2859). Single-valued: a second
	// stack replaces the first, matching Container.stack. Base scripts are not
	// stacks (the startup reconcile runs one in every box) and never record.
	// A failure to record is logged, not returned: the install itself succeeded.
	// One retry on any SetConfig error (no typed conflict error exists): the
	// write is a read-modify-write that can lose an Incus ETag race to another
	// config update on the same instance, and a second attempt re-reads.
	if !isBaseScript {
		err := m.incus.SetConfig(containerName, incus.StackKey, stackID)
		if err != nil {
			err = m.incus.SetConfig(containerName, incus.StackKey, stackID)
		}
		if err != nil {
			log.Printf("Warning: installed stack %q in %q but could not record it: %v", stackID, containerName, err)
		}
	}

	// Install cgroup wrapper for docker stack so nested containers see LXC limits
	if stackID == "docker" {
		if err := m.installCgroupWrappers(containerName, false, true); err != nil {
			log.Printf("Warning: failed to install docker cgroup wrapper: %v", err)
		}
		if err := m.installDockerOCIRuntime(containerName); err != nil {
			log.Printf("Warning: failed to install Docker OCI runtime: %v", err)
		}
	}

	return nil
}

// GetInfo returns detailed information about a container
func (m *Manager) GetInfo(containerName string) (*incus.ContainerInfo, error) {
	return m.incus.GetContainer(containerName)
}

// ContainerExists checks if a container exists
func (m *Manager) ContainerExists(containerName string) bool {
	_, err := m.incus.GetContainer(containerName)
	return err == nil
}

// GetMetrics returns runtime metrics for a container
func (m *Manager) GetMetrics(username string) (*incus.ContainerMetrics, error) {
	containerName := username + "-container"
	return m.incus.GetContainerMetrics(containerName)
}

// GetAllMetrics returns runtime metrics for all containers
func (m *Manager) GetAllMetrics() ([]*incus.ContainerMetrics, error) {
	containers, err := m.incus.ListContainers()
	if err != nil {
		return nil, err
	}

	var metrics []*incus.ContainerMetrics
	for _, c := range containers {
		m, err := m.incus.GetContainerMetrics(c.Name)
		if err != nil {
			continue // Skip containers that fail
		}
		metrics = append(metrics, m)
	}

	return metrics, nil
}

// SetLabels sets labels on a container, replacing all existing labels
func (m *Manager) SetLabels(username string, labels map[string]string) error {
	containerName := username + "-container"
	return m.incus.SetLabels(containerName, labels)
}

// GetLabels retrieves labels from a container
func (m *Manager) GetLabels(username string) (map[string]string, error) {
	containerName := username + "-container"
	return m.incus.GetLabels(containerName)
}

// SetTenant sets the container's explicit owning tenant
// (incus.TenantLabelKey), which status/list report in place of the name
// convention. Takes the container name, not a username: the whole point
// is a box whose owner is not the name it was created under (#2199).
func (m *Manager) SetTenant(containerName, tenant string) error {
	if tenant == "" {
		return fmt.Errorf("tenant is required")
	}
	return m.incus.UpdateContainerConfig(containerName, incus.TenantLabelKey, tenant)
}

// AddLabel adds or updates a single label on a container
func (m *Manager) AddLabel(username, key, value string) error {
	containerName := username + "-container"
	return m.incus.AddLabel(containerName, key, value)
}

// RemoveLabel removes a single label from a container
func (m *Manager) RemoveLabel(username, key string) error {
	containerName := username + "-container"
	return m.incus.RemoveLabel(containerName, key)
}

// ListWithLabels lists containers filtered by labels
func (m *Manager) ListWithLabels(labelFilter map[string]string) ([]incus.ContainerInfo, error) {
	containers, err := m.incus.ListContainers()
	if err != nil {
		return nil, err
	}

	if len(labelFilter) == 0 {
		return containers, nil
	}

	// Filter by labels
	var filtered []incus.ContainerInfo
	for _, c := range containers {
		if incus.MatchLabels(c.Labels, labelFilter) {
			filtered = append(filtered, c)
		}
	}

	return filtered, nil
}

// markSSHDPolicy stamps the host-side marker that tells the sshd posture
// reconciler this box was provisioned under the key-only policy. Best
// effort: a box without the marker is still key-only, it just gets the
// reconciler's silent first-pass backfill instead of tamper detection.
func (m *Manager) markSSHDPolicy(containerName string) {
	if err := m.incus.SetConfig(containerName, sshdpolicy.MarkerKey, sshdpolicy.MarkerValue); err != nil {
		log.Printf("[sshd-policy] %q: set %s: %v", containerName, sshdpolicy.MarkerKey, err)
	}
}

// Hold places an operator hold on the box (#3721): it marks the instance
// held and turns boot.autostart off, so neither the daemon nor a host or
// Incus restart starts it. The boot.autostart value the box had is recorded
// so Release can put it back. Idempotent: holding a held box keeps the value
// recorded by the first hold and re-asserts boot.autostart=false.
//
// The hold key is written before boot.autostart, so an interrupted Hold
// leaves a box that is marked held (wake and skill runs already refuse it)
// and ReassertHolds finishes the job at the next daemon start.
func (m *Manager) Hold(username string) error {
	name := username + "-container"
	defer m.lockBox(name)()
	cfg, _, err := m.incus.GetRawInstance(name)
	if err != nil {
		return fmt.Errorf("read config of %s: %w", name, err)
	}
	if cfg[incus.HoldKey] != "true" {
		if prev := cfg[incus.BootAutostartKey]; prev != "" {
			err = m.incus.SetConfig(name, incus.HoldPrevAutostartKey, prev)
		} else {
			err = m.incus.UnsetConfig(name, incus.HoldPrevAutostartKey)
		}
		if err != nil {
			return fmt.Errorf("record %s of %s: %w", incus.BootAutostartKey, name, err)
		}
		if err := m.incus.SetConfig(name, incus.HoldKey, "true"); err != nil {
			return fmt.Errorf("set %s on %s: %w", incus.HoldKey, name, err)
		}
	}
	if err := m.incus.SetConfig(name, incus.BootAutostartKey, "false"); err != nil {
		return fmt.Errorf("set %s=false on %s: %w", incus.BootAutostartKey, name, err)
	}
	return nil
}

// Release lifts an operator hold (#3721) and restores the boot.autostart
// value recorded by Hold (removing the key when the box had none). released
// is false, with no write made, when the box was not held. The hold key is
// removed after boot.autostart is restored, so an interrupted Release leaves
// the box held and can be retried.
func (m *Manager) Release(username string) (released bool, err error) {
	name := username + "-container"
	defer m.lockBox(name)()
	cfg, _, err := m.incus.GetRawInstance(name)
	if err != nil {
		return false, fmt.Errorf("read config of %s: %w", name, err)
	}
	if cfg[incus.HoldKey] != "true" {
		return false, nil
	}
	if prev := cfg[incus.HoldPrevAutostartKey]; prev != "" {
		err = m.incus.SetConfig(name, incus.BootAutostartKey, prev)
	} else {
		err = m.incus.UnsetConfig(name, incus.BootAutostartKey)
	}
	if err != nil {
		return false, fmt.Errorf("restore %s on %s: %w", incus.BootAutostartKey, name, err)
	}
	if err := m.incus.UnsetConfig(name, incus.HoldKey); err != nil {
		return false, fmt.Errorf("unset %s on %s: %w", incus.HoldKey, name, err)
	}
	// Hold overwrites or removes this key, so a leftover is harmless.
	_ = m.incus.UnsetConfig(name, incus.HoldPrevAutostartKey)
	return true, nil
}

// ReassertHolds turns boot.autostart off again on every held box whose value
// drifted (an interrupted Hold) and returns the held boxes (#3721). Called at
// daemon start. A box whose config cannot be read or written is still
// returned; the first such failure is returned alongside the list.
func (m *Manager) ReassertHolds() ([]incus.ContainerInfo, error) {
	all, err := m.incus.ListContainers()
	if err != nil {
		return nil, err
	}
	var held []incus.ContainerInfo
	var firstErr error
	for _, c := range all {
		if !c.Held {
			continue
		}
		held = append(held, c)
		err := func() error {
			defer m.lockBox(c.Name)()
			cfg, _, err := m.incus.GetRawInstance(c.Name)
			// Read under the lock: a release that finished since the list
			// was taken must not get boot.autostart turned off again.
			if err == nil && cfg[incus.HoldKey] == "true" && cfg[incus.BootAutostartKey] != "false" {
				err = m.incus.SetConfig(c.Name, incus.BootAutostartKey, "false")
			}
			return err
		}()
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("re-assert %s=false on %s: %w", incus.BootAutostartKey, c.Name, err)
		}
	}
	return held, firstErr
}
