package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/hosting"
	"github.com/footprintai/containarium/internal/releases"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/stacks"
	"github.com/footprintai/containarium/pkg/version"
)

const (
	// CorePostgresContainer is the name of the core PostgreSQL container
	CorePostgresContainer = "containarium-core-postgres"

	// CoreCaddyContainer is the name of the core Caddy container
	CoreCaddyContainer = "containarium-core-caddy"

	// Default PostgreSQL credentials
	DefaultPostgresUser     = "containarium"
	DefaultPostgresPassword = "containarium"
	DefaultPostgresDB       = "containarium"
	DefaultPostgresPort     = 5432

	// Default Caddy admin port
	DefaultCaddyAdminPort = 2019

	// CoreSecurityContainer is the name of the core ClamAV security container
	CoreSecurityContainer = "containarium-core-security"

	// CoreGuacamoleContainer is the name of the core Guacamole container
	CoreGuacamoleContainer = "containarium-core-guacamole"

	// CoreVictoriaMetricsContainer is the name of the core Victoria Metrics + Grafana container
	CoreVictoriaMetricsContainer = "containarium-core-victoriametrics"

	// Default Victoria Metrics port
	DefaultVMPort = 8428

	// Default Grafana port
	DefaultGrafanaPort = 3000

	// Default Victoria Metrics retention period
	DefaultVMRetention = "30d"

	// Default vmalert port
	DefaultVMAlertPort = 8880

	// Default Alertmanager port
	DefaultAlertmanagerPort = 9093
)

// Health endpoints inside the metrics container.
const (
	victoriaMetricsHealthURL = "http://localhost:8428/health"
	grafanaHealthURL         = "http://localhost:3000/api/health"
)

// coreBridgeName is the incus managed bridge the core + tenant containers
// attach to. Matches the value hard-coded at the GetNetworkSubnet call sites.
const coreBridgeName = "incusbr0"

// coreStaticIPHostOffsets pins each core container to a stable host number high
// in the bridge subnet (well clear of the low addresses incus' DHCP hands out
// first). incus reserves a NIC's ipv4.address and excludes it from the DHCP
// pool, so these never collide with a tenant lease.
//
// Why (#240): core-caddy's IP is hard-coded into the split-horizon dnsmasq
// record (and historically a host DNAT rule) with NO reconciler. Its DHCP lease
// changes on recreate, stranding those references — internal clients then
// resolve every platform hostname under the base domain to a dead IP. A
// deterministic IP that survives a daemon-driven recreate keeps those
// references self-consistent. Only caddy is pinned today (it's the one those
// references point at); the map is keyed by container name so others can opt in.
//
// Postgres and the metrics container opt in so that the pg_hba.conf written when
// Postgres is first installed can name the one address Grafana will connect from,
// instead of admitting the whole subnet. As with caddy this applies when the
// container is created; an existing container keeps the address it has.
var coreStaticIPHostOffsets = map[string]uint32{
	CoreCaddyContainer:           241,
	CorePostgresContainer:        242,
	CoreVictoriaMetricsContainer: 243,
	CoreOTelCollectorContainer:   244,
	CoreSecurityContainer:        245,
	CoreGuacamoleContainer:       246,
}

// coreStaticIP returns the deterministic static IP for a core container within
// networkCIDR (gateway or network form, e.g. "10.100.0.1/24" — ParseCIDR masks
// either to the network base). Returns ("", nil) when the container has no
// assigned offset (caller falls back to DHCP); an error only when the CIDR is
// unparseable, not IPv4, or too small to hold the offset.
func coreStaticIP(networkCIDR, containerName string) (string, error) {
	offset, ok := coreStaticIPHostOffsets[containerName]
	if !ok {
		return "", nil
	}
	_, ipnet, err := net.ParseCIDR(networkCIDR)
	if err != nil {
		return "", fmt.Errorf("parse network cidr %q: %w", networkCIDR, err)
	}
	base := ipnet.IP.To4()
	if base == nil {
		return "", fmt.Errorf("network %q is not IPv4", networkCIDR)
	}
	ones, bits := ipnet.Mask.Size()
	hostCount := uint32(1) << uint(bits-ones)
	// Reject the network (.0) and broadcast (last) addresses and anything past
	// the subnet — a misconfigured tiny subnet shouldn't yield a bogus IP.
	if offset == 0 || offset >= hostCount-1 {
		return "", fmt.Errorf("host offset %d out of range for %q", offset, networkCIDR)
	}
	out := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(out, binary.BigEndian.Uint32(base)+offset)
	return out.String(), nil
}

// CoreServicesConfig holds configuration for core services
type CoreServicesConfig struct {
	// PostgreSQL settings
	PostgresUser     string
	PostgresPassword string
	PostgresDB       string

	// Network settings
	NetworkCIDR string // e.g., "10.100.0.0/24"

	// Alerting settings
	AlertWebhookURL string // Webhook URL for alert notifications (optional)
}

// CoreServices manages the core infrastructure containers (PostgreSQL, Caddy, VictoriaMetrics+Grafana)
type CoreServices struct {
	incusClient       incus.Backend
	config            CoreServicesConfig
	postgresIP        string
	caddyIP           string
	victoriaMetricsIP string
	otelCollectorIP   string

	// pgPing opens one real connection with the given credentials. It is a
	// field only so tests can script the result; production uses pgxPing.
	pgPing func(context.Context, pgPingArgs) error

	// pgLoginProbe logs in to Postgres the way the daemon will; nil means the
	// real network login. A field only so tests can script the result.
	pgLoginProbe func(context.Context) error

	// sleep pauses between setup and readiness steps; nil means time.Sleep.
	// A field only so tests do not wait in real time.
	sleep func(time.Duration)
}

// pause waits d through cs.sleep, or time.Sleep when none is set.
func (cs *CoreServices) pause(d time.Duration) {
	if cs.sleep != nil {
		cs.sleep(d)
		return
	}
	time.Sleep(d)
}

// coreSetupKey is the instance config key that records whether a core
// container's first-time setup finished (#4210). A container is created with it
// set to pending and it becomes complete only once setup succeeds, so a later
// start can tell a half-configured container from a working one.
const coreSetupKey = "user.containarium.setup"

// coreSetupState is a value of coreSetupKey.
type coreSetupState string

const (
	coreSetupPending  coreSetupState = "pending"
	coreSetupComplete coreSetupState = "complete"
)

// rawInstanceReader reads an instance's config.
type rawInstanceReader interface {
	GetRawInstance(name string) (map[string]string, string, error)
}

// setupPending reports whether an existing core container still needs its
// first-time setup: it was created with the pending marker and setup never
// marked it complete. A container without the key predates the marker and
// was set up by the release that created it, so it is not set up again. An
// error means the marker could not be read; callers must not report the
// service ready on it.
func (cs *CoreServices) setupPending(containerName string) (bool, error) {
	return coreSetupUnfinished(cs.incusClient, containerName)
}

func coreSetupUnfinished(backend rawInstanceReader, containerName string) (bool, error) {
	cfg, _, err := backend.GetRawInstance(containerName)
	if err != nil {
		return false, fmt.Errorf("read setup state of %q: %w", containerName, err)
	}
	state, ok := cfg[coreSetupKey]
	if !ok {
		return false, nil
	}
	return coreSetupState(state) != coreSetupComplete, nil
}

// markSetupComplete records that first-time setup finished. A failure is
// logged, not returned: the service is up, and the next start finds it
// answering and records it then, without installing it again (#4257).
func (cs *CoreServices) markSetupComplete(containerName string) {
	if err := cs.incusClient.UpdateContainerConfig(containerName, coreSetupKey, string(coreSetupComplete)); err != nil {
		log.Printf("Warning: setup of %q completed but could not be recorded (%v); the next start checks the service and tries again", containerName, err)
	}
}

// coreAnswerAttempts and coreAnswerDelay bound how long a container with
// unfinished setup gets to show that its service works. It may have been
// started a moment ago, so one refused attempt proves nothing.
const (
	coreAnswerAttempts = 15
	coreAnswerDelay    = 2 * time.Second
)

// answers reports whether check succeeds within coreAnswerAttempts.
func (cs *CoreServices) answers(ctx context.Context, check func(context.Context) error) bool {
	for i := 0; i < coreAnswerAttempts; i++ {
		if i > 0 {
			cs.pause(coreAnswerDelay)
		}
		if ctx.Err() != nil {
			return false
		}
		if check(ctx) == nil {
			return true
		}
	}
	return false
}

// pendingSetupConfig is the instance config a core container is created with,
// so the pending marker exists from the first moment the container does.
func pendingSetupConfig() map[string]string {
	return map[string]string{coreSetupKey: string(coreSetupPending)}
}

// NewCoreServices creates a new core services manager
func NewCoreServices(incusClient incus.Backend, config CoreServicesConfig) *CoreServices {
	if config.PostgresUser == "" {
		config.PostgresUser = DefaultPostgresUser
	}
	if config.PostgresPassword == "" {
		// Resolve the password the same way the daemon's own connection does
		// (secret file, then env, then the dev default). No caller sets this
		// field, so without this the first-install CREATE USER, the readiness
		// probe and Grafana's config all used the compiled-in default even on
		// a host configured with its own password (#2091). Quiet: this runs
		// several times per start and the daemon already logs the default
		// warning once.
		pw, _, err := ResolvePostgresPasswordQuiet()
		if err != nil {
			log.Printf("ERROR: %v — falling back to the compiled-in default for core services", err)
			pw = DefaultPostgresPassword
		}
		config.PostgresPassword = pw
	}
	if config.PostgresDB == "" {
		config.PostgresDB = DefaultPostgresDB
	}
	if config.NetworkCIDR == "" {
		config.NetworkCIDR = "10.100.0.0/24"
	}

	return &CoreServices{
		incusClient: incusClient,
		config:      config,
		pgPing:      pgxPing,
	}
}

// pinCoreIP gives a container being created the deterministic address it has in
// coreStaticIPHostOffsets, so a recreate reuses it. Best effort: when the
// address cannot be computed it logs and leaves the container on DHCP, which is
// what happened before containers other than caddy were pinned.
func (cs *CoreServices) pinCoreIP(config *incus.ContainerConfig, name string) {
	staticIP, err := coreStaticIP(cs.config.NetworkCIDR, name)
	if err != nil {
		log.Printf("Warning: could not compute stable IP for %s (%v); using DHCP", name, err)
		return
	}
	if staticIP == "" {
		return
	}
	config.NIC = &incus.NICDevice{Name: "eth0", Network: coreBridgeName, IPv4Address: staticIP}
	log.Printf("Assigning stable IP %s to %s", staticIP, name)
}

// ensureCoreReservation sets a ZFS reservation on a core container's dataset so
// it can always write even when user containers fill the pool. This prevents
// cascade failures (e.g. PostgreSQL crashing when the pool is 100% full
// because user containers overflowed their quotas).
//
// Idempotent — safe to call repeatedly. Silently skips on non-ZFS pools.
func (cs *CoreServices) ensureCoreReservation(containerName, size string) {
	dataset := fmt.Sprintf("incus-pool/containers/containers/%s", containerName)
	cmd := exec.Command("zfs", "set", "reservation="+size, dataset)
	if out, err := cmd.CombinedOutput(); err != nil {
		// ZFS may not be present (dir-backed pool) — not fatal
		log.Printf("Note: skipping ZFS reservation for %q: %v (output: %s)", containerName, err, string(out))
	}
}

// ensurePostgresRestartPolicy adds a systemd override so postgresql@16-main
// auto-restarts on failure. Ubuntu 24.04 runs postgres via postgresql@16-main.service
// (a template unit), not plain postgresql.service. Idempotent — safe to call repeatedly.
func (cs *CoreServices) ensurePostgresRestartPolicy() {
	if err := cs.incusClient.Exec(CorePostgresContainer, []string{
		"bash", "-c",
		"mkdir -p /etc/systemd/system/postgresql@.service.d && " +
			"printf '[Service]\\nRestart=on-failure\\nRestartSec=5s\\n' > /etc/systemd/system/postgresql@.service.d/restart.conf && " +
			"systemctl daemon-reload",
	}); err != nil {
		log.Printf("Warning: failed to set postgresql restart policy: %v", err)
	}
}

// EnsurePostgres ensures PostgreSQL container is running and returns the connection string
func (cs *CoreServices) EnsurePostgres(ctx context.Context) (string, error) {
	// Reserve 5GB so postgres can always write (prevents cascade failures)
	cs.ensureCoreReservation(CorePostgresContainer, "5G")

	// Check if container already exists
	info, err := cs.incusClient.GetContainer(CorePostgresContainer)
	if err == nil {
		// Backfill role label and boot priority for containers created before this change
		cs.backfillConfig(CorePostgresContainer, incus.RolePostgres, "100")

		// Container exists
		if info.State == "Running" {
			cs.postgresIP = info.IPAddress
			pending, err := cs.setupPending(CorePostgresContainer)
			if err != nil {
				return "", err
			}
			if pending {
				log.Printf("PostgreSQL container at %s is not recorded as set up", cs.postgresIP)
				return cs.resumePostgresSetup(ctx)
			}
			log.Printf("PostgreSQL container already running at %s", cs.postgresIP)
			// Always re-apply postgresql auto-restart override (idempotent)
			cs.ensurePostgresRestartPolicy()
			return cs.getPostgresConnString(), nil
		}
		// Container exists but not running, start it
		log.Printf("Starting existing PostgreSQL container...")
		if err := cs.incusClient.StartContainer(CorePostgresContainer); err != nil {
			return "", fmt.Errorf("failed to start postgres container: %w", err)
		}
		// Wait for network
		ip, err := cs.incusClient.WaitForNetwork(CorePostgresContainer, 60*time.Second)
		if err != nil {
			return "", fmt.Errorf("failed to get postgres IP: %w", err)
		}
		cs.postgresIP = ip
		pending, err := cs.setupPending(CorePostgresContainer)
		if err != nil {
			return "", err
		}
		if pending {
			log.Printf("PostgreSQL container is not recorded as set up")
			return cs.resumePostgresSetup(ctx)
		}
		// Wait for PostgreSQL to be ready
		if err := cs.waitForPostgres(ctx); err != nil {
			return "", err
		}
		return cs.getPostgresConnString(), nil
	}

	// Container doesn't exist, create it
	log.Printf("Creating PostgreSQL container...")

	config := incus.ContainerConfig{
		Name:      CorePostgresContainer,
		Image:     "images:ubuntu/24.04",
		CPU:       "2",
		Memory:    "2GB",
		AutoStart: true,
		Disk: &incus.DiskDevice{
			Path: "/",
			Pool: cs.incusClient.StoragePool(),
			Size: "10GB",
		},
		ExtraConfig: pendingSetupConfig(),
	}

	cs.pinCoreIP(&config, CorePostgresContainer)

	if err := cs.incusClient.CreateContainer(config); err != nil {
		return "", fmt.Errorf("failed to create postgres container: %w", err)
	}

	// Set role label and boot priority
	cs.setContainerConfigBestEffort(CorePostgresContainer, incus.RoleKey, string(incus.RolePostgres))
	cs.setContainerConfigBestEffort(CorePostgresContainer, "boot.autostart", "true")
	cs.setContainerConfigBestEffort(CorePostgresContainer, "boot.autostart.priority", "100")

	// Start container
	if err := cs.incusClient.StartContainer(CorePostgresContainer); err != nil {
		return "", fmt.Errorf("failed to start postgres container: %w", err)
	}

	// Wait for network
	ip, err := cs.incusClient.WaitForNetwork(CorePostgresContainer, 60*time.Second)
	if err != nil {
		return "", fmt.Errorf("failed to get postgres IP: %w", err)
	}
	cs.postgresIP = ip
	log.Printf("PostgreSQL container IP: %s", cs.postgresIP)

	return cs.completePostgresSetup(ctx)
}

// completePostgresSetup runs first-time setup on the running postgres
// container and records it complete. It runs on a new container and again on
// any later start that finds the setup unfinished (#4210) and no working
// service (#4257).
func (cs *CoreServices) completePostgresSetup(ctx context.Context) (string, error) {
	// Install and configure PostgreSQL
	if err := cs.setupPostgres(ctx); err != nil {
		return "", fmt.Errorf("failed to setup postgres: %w", err)
	}

	// Apply base scripts (timezone, clamav) — best-effort
	cs.applyBaseScripts(CorePostgresContainer, "ubuntu")

	cs.markSetupComplete(CorePostgresContainer)
	return cs.getPostgresConnString(), nil
}

// resumePostgresSetup handles a container still marked pending. If the daemon
// can log in to its database, the install is done and only the marker is
// missing, so packages are not installed again: that needs outbound network,
// and failing it would report a working database as broken (#4257). The access
// rules are still applied, because an earlier run may have left the subnet-wide
// one, and only a database limited to the core clients is recorded complete.
// Otherwise it is used as it is and the next start tries to limit it again.
func (cs *CoreServices) resumePostgresSetup(ctx context.Context) (string, error) {
	if !cs.answers(ctx, cs.daemonLogin) {
		log.Printf("PostgreSQL does not accept the daemon's login; running first-time setup again")
		return cs.completePostgresSetup(ctx)
	}
	log.Printf("PostgreSQL already accepts the daemon's login; not installing it again")
	cs.ensurePostgresRestartPolicy()
	limited, err := cs.configurePostgresAccess(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to setup postgres access: %w", err)
	}
	if !limited {
		log.Printf("Warning: PostgreSQL is in use but its access is not limited to the core clients; the next start tries again")
		return cs.getPostgresConnString(), nil
	}
	cs.markSetupComplete(CorePostgresContainer)
	return cs.getPostgresConnString(), nil
}

// setupPostgres installs and configures PostgreSQL in the container
func (cs *CoreServices) setupPostgres(ctx context.Context) error {
	log.Printf("Installing PostgreSQL...")

	// Wait for apt to be available
	cs.pause(5 * time.Second)

	// Update and install PostgreSQL
	commands := [][]string{
		{"apt-get", "update"},
		{"apt-get", "install", "-y", "postgresql", "postgresql-contrib"},
	}

	for _, cmd := range commands {
		if err := cs.incusClient.Exec(CorePostgresContainer, cmd); err != nil {
			return fmt.Errorf("failed to run %v: %w", cmd, err)
		}
	}

	// Add auto-restart policy for PostgreSQL (idempotent)
	cs.ensurePostgresRestartPolicy()

	// Start PostgreSQL
	if err := cs.incusClient.Exec(CorePostgresContainer, []string{"systemctl", "start", "postgresql"}); err != nil {
		return fmt.Errorf("failed to start postgresql: %w", err)
	}

	if err := cs.incusClient.Exec(CorePostgresContainer, []string{"systemctl", "enable", "postgresql"}); err != nil {
		return fmt.Errorf("failed to enable postgresql: %w", err)
	}

	// The first query below needs a server that accepts connections.
	if err := cs.waitForPostgres(ctx); err != nil {
		return fmt.Errorf("postgresql not ready after start: %w", err)
	}

	// Create user and database. A missing object is created; one that
	// already exists is skipped; any other failure is returned.
	if err := cs.ensurePostgresRoleAndDB(); err != nil {
		return err
	}

	// Configure PostgreSQL to listen on all interfaces
	if err := cs.incusClient.Exec(CorePostgresContainer, []string{
		"bash", "-c", fmt.Sprintf("sed -i \"s/#listen_addresses = 'localhost'/listen_addresses = '*'/\" %s", pgConfPath),
	}); err != nil {
		return fmt.Errorf("failed to update postgresql.conf: %w", err)
	}

	// Limit who may log in to the core clients, turn on connection logging,
	// restart, and prove the daemon can still log in.
	if _, err := cs.configurePostgresAccess(ctx); err != nil {
		return err
	}

	log.Printf("PostgreSQL setup complete")
	return nil
}

// waitForPostgres waits for PostgreSQL to be ready to accept connections
func (cs *CoreServices) waitForPostgres(ctx context.Context) error {
	log.Printf("Waiting for PostgreSQL to be ready...")

	for i := 0; i < 30; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Try to connect
		if err := cs.incusClient.Exec(CorePostgresContainer, []string{
			"su", "-", "postgres", "-c", "pg_isready",
		}); err == nil {
			log.Printf("PostgreSQL is ready")
			return nil
		}

		cs.pause(2 * time.Second)
	}

	return fmt.Errorf("timeout waiting for PostgreSQL to be ready")
}

// getPostgresConnString returns the PostgreSQL connection string
func (cs *CoreServices) getPostgresConnString() string {
	return PostgresDSN(cs.config.PostgresUser, cs.config.PostgresPassword,
		cs.postgresIP, DefaultPostgresPort, cs.config.PostgresDB)
}

// GetPostgresIP returns the PostgreSQL container IP
func (cs *CoreServices) GetPostgresIP() string {
	return cs.postgresIP
}

// EnsureCaddy ensures Caddy container is running and returns the admin URL
func (cs *CoreServices) EnsureCaddy(ctx context.Context, baseDomain string) (string, error) {
	// Reserve 2GB so Caddy can always write (prevents cascade failures)
	cs.ensureCoreReservation(CoreCaddyContainer, "2G")

	// Check if container already exists
	info, err := cs.incusClient.GetContainer(CoreCaddyContainer)
	if err == nil {
		// Backfill role label and boot priority for containers created before this change
		cs.backfillConfig(CoreCaddyContainer, incus.RoleCaddy, "90")

		// Container exists
		if info.State == "Running" {
			cs.caddyIP = info.IPAddress
			log.Printf("Caddy container already running at %s", cs.caddyIP)
			if err := cs.ensureCaddyModules(ctx, baseDomain); err != nil {
				return "", err
			}
			cs.reconcileCaddyDNSEnv()
			return cs.getCaddyAdminURL(), nil
		}
		// Container exists but not running, start it
		log.Printf("Starting existing Caddy container...")
		if err := cs.incusClient.StartContainer(CoreCaddyContainer); err != nil {
			return "", fmt.Errorf("failed to start caddy container: %w", err)
		}
		ip, err := cs.incusClient.WaitForNetwork(CoreCaddyContainer, 60*time.Second)
		if err != nil {
			return "", fmt.Errorf("failed to get caddy IP: %w", err)
		}
		cs.caddyIP = ip
		if err := cs.ensureCaddyModules(ctx, baseDomain); err != nil {
			return "", err
		}
		cs.reconcileCaddyDNSEnv()
		return cs.getCaddyAdminURL(), nil
	}

	// Container doesn't exist, create it
	log.Printf("Creating Caddy container...")

	config := incus.ContainerConfig{
		Name:      CoreCaddyContainer,
		Image:     "images:ubuntu/24.04",
		CPU:       "1",
		Memory:    "512MB",
		AutoStart: true,
		Disk: &incus.DiskDevice{
			Path: "/",
			Pool: cs.incusClient.StoragePool(),
			Size: "5GB",
		},
	}

	// Pin a stable IP so a recreate reuses it — keeps the split-horizon dnsmasq
	// record / host DNAT that reference caddy's IP valid across recreates (#240).
	// Best-effort: a compute failure logs and falls back to DHCP (today's behaviour).
	if staticIP, err := coreStaticIP(cs.config.NetworkCIDR, CoreCaddyContainer); err != nil {
		log.Printf("Warning: could not compute stable IP for %s (%v); using DHCP", CoreCaddyContainer, err)
	} else if staticIP != "" {
		config.NIC = &incus.NICDevice{Name: "eth0", Network: coreBridgeName, IPv4Address: staticIP}
		log.Printf("Assigning stable IP %s to %s (survives recreate; #240)", staticIP, CoreCaddyContainer)
	}

	if err := cs.incusClient.CreateContainer(config); err != nil {
		return "", fmt.Errorf("failed to create caddy container: %w", err)
	}

	// Set role label and boot priority
	cs.setContainerConfigBestEffort(CoreCaddyContainer, incus.RoleKey, string(incus.RoleCaddy))
	cs.setContainerConfigBestEffort(CoreCaddyContainer, "boot.autostart", "true")
	cs.setContainerConfigBestEffort(CoreCaddyContainer, "boot.autostart.priority", "90")

	// Start container
	if err := cs.incusClient.StartContainer(CoreCaddyContainer); err != nil {
		return "", fmt.Errorf("failed to start caddy container: %w", err)
	}

	// Wait for network
	ip, err := cs.incusClient.WaitForNetwork(CoreCaddyContainer, 60*time.Second)
	if err != nil {
		return "", fmt.Errorf("failed to get caddy IP: %w", err)
	}
	cs.caddyIP = ip
	log.Printf("Caddy container IP: %s", cs.caddyIP)

	// Install and configure Caddy
	if err := cs.setupCaddy(ctx, baseDomain); err != nil {
		return "", fmt.Errorf("failed to setup caddy: %w", err)
	}

	// Apply base scripts (timezone, clamav) — best-effort
	cs.applyBaseScripts(CoreCaddyContainer, "ubuntu")

	return cs.getCaddyAdminURL(), nil
}

// caddyReleaseBinaryName is the release asset setupCaddy tries first — one
// Caddy binary with caddy-l4 + every supported DNS-01 provider baked in,
// published by `make build-caddy` alongside the daemon's own release
// artifacts (#1617).
const caddyReleaseBinaryName = "caddy-linux-amd64"

// setupCaddy installs and configures Caddy in the container. It first tries
// downloading + checksum-verifying the release-published binary matching
// this daemon's own version (#1617) — no compiler, no proxy.golang.org
// egress, no per-host drift, and every DNS-01 provider is already baked in
// so switching providers later is a config change, not a rebuild. Falls
// back to building from source with xcaddy (the pre-#1617 behavior) when no
// matching release asset exists yet — an older daemon build, or a release
// that predates this asset — or the download/verify fails for any reason.
func (cs *CoreServices) setupCaddy(ctx context.Context, baseDomain string) error {
	log.Printf("Installing Caddy...")

	// Wait for apt to be available
	time.Sleep(5 * time.Second)

	if err := cs.installPrebuiltCaddy(ctx); err != nil {
		log.Printf("Prebuilt Caddy install unavailable (%v) — falling back to an xcaddy source build", err)
		if err := cs.buildCaddyFromSource(); err != nil {
			return err
		}
	}

	// Assert the binary actually has the module the daemon's own DNS-01
	// config depends on. Cheap, and catches a wrong-build (this daemon's own
	// stale binary, a fallback source build with the module map lookup
	// somehow missing an entry) at provisioning time instead of as a
	// reconcile-loop 500 days later — exactly Containarium-cloud#1351's
	// shape, which this check would have caught immediately (#1617).
	if err := cs.verifyCaddyModules(); err != nil {
		return err
	}

	// Create caddy user and directories (idempotent; log on failure)
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{
		"bash", "-c", "id caddy >/dev/null 2>&1 || useradd --system --home /var/lib/caddy --shell /usr/sbin/nologin caddy",
	}); err != nil {
		log.Printf("Warning: failed to ensure caddy user: %v", err)
	}
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"mkdir", "-p", "/var/lib/caddy", "/etc/caddy"}); err != nil {
		log.Printf("Warning: failed to create caddy directories: %v", err)
	}
	if err := cs.incusClient.Exec(CoreCaddyContainer, hosting.CaddyHomeChownArgs()); err != nil {
		log.Printf("Warning: failed to chown caddy directory: %v", err)
	}

	// Create Caddyfile with admin API enabled
	caddyfile := `{
	admin :2019
}

# Default catch-all - will be configured dynamically via admin API
`

	if err := cs.incusClient.WriteFile(CoreCaddyContainer, "/etc/caddy/Caddyfile", []byte(caddyfile), "0644"); err != nil {
		return fmt.Errorf("failed to write Caddyfile: %w", err)
	}

	// Create systemd service for Caddy. Injects one Environment= line per
	// DNS-01 provider credential Caddy needs to expand from ITS OWN process
	// environment — see caddyServiceUnit (#1597).
	present := resolveDNSProviderCredential()
	systemdUnit := caddyServiceUnit(present)
	if err := cs.incusClient.WriteFile(CoreCaddyContainer, "/etc/systemd/system/caddy.service", []byte(systemdUnit), "0644"); err != nil {
		return fmt.Errorf("failed to write caddy service: %w", err)
	}

	// Enable and start Caddy
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"systemctl", "daemon-reload"}); err != nil {
		log.Printf("Warning: systemctl daemon-reload failed: %v", err)
	}
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"systemctl", "enable", "caddy"}); err != nil {
		return fmt.Errorf("failed to enable caddy: %w", err)
	}
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"systemctl", "restart", "caddy"}); err != nil {
		return fmt.Errorf("failed to restart caddy: %w", err)
	}

	// Wait for Caddy to be ready
	time.Sleep(3 * time.Second)

	log.Printf("Caddy setup complete (with caddy-l4 plugin)")
	return nil
}

// installPrebuiltCaddy downloads and checksum-verifies the release-published
// Caddy binary matching this daemon's own version, entirely inside the caddy
// container (#1617). Returns an error — never fatal to the caller, which
// falls back to buildCaddyFromSource — when this daemon's release has no
// matching asset yet, or the download/verify fails for any reason.
func (cs *CoreServices) installPrebuiltCaddy(ctx context.Context) error {
	tag := "v" + version.GetVersion()
	sum, err := releases.FetchSHA256(ctx, tag, caddyReleaseBinaryName)
	if err != nil {
		return fmt.Errorf("fetch SHA256SUMS for %s: %w", tag, err)
	}
	url := releases.BinaryDownloadURL(tag, caddyReleaseBinaryName)
	// #nosec G204 -- url/sum are computed above from a fixed GitHub host and
	// a hex checksum, not from caller-controlled input.
	script := fmt.Sprintf(`set -e
curl -fsSL %q -o /tmp/caddy.new
echo "%s  /tmp/caddy.new" | sha256sum -c -
chmod +x /tmp/caddy.new
mv /tmp/caddy.new /usr/bin/caddy
`, url, sum)
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"bash", "-c", script}); err != nil {
		return fmt.Errorf("download+verify prebuilt caddy from %s: %w", url, err)
	}
	log.Printf("Installed prebuilt Caddy %s (checksum verified, every DNS-01 provider included)", tag)
	return nil
}

// buildCaddyFromSource is setupCaddy's pre-#1617 behavior: install Go +
// xcaddy in the container and compile Caddy with caddy-l4 and coraza-caddy
// plus, when an ACME
// DNS-01 provider is configured, the matching caddy-dns module — without it
// Caddy rejects the DNS-01 config the daemon emits (#378). Only the
// configured provider's module is included here (unlike the prebuilt asset,
// which bakes in every provider), matching this path's original behavior;
// switching providers on a host that fell back to a source build still needs
// a rebuild.
func (cs *CoreServices) buildCaddyFromSource() error {
	// Install Go and build dependencies (needed for xcaddy)
	commands := [][]string{
		{"apt-get", "update"},
		{"apt-get", "install", "-y", "curl", "golang-go"},
	}
	for _, cmd := range commands {
		if err := cs.incusClient.Exec(CoreCaddyContainer, cmd); err != nil {
			return fmt.Errorf("failed to run %v: %w", cmd, err)
		}
	}

	// Install xcaddy
	log.Printf("Installing xcaddy...")
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{
		"bash", "-c", "GOBIN=/usr/local/bin go install github.com/caddyserver/xcaddy/cmd/xcaddy@" + app.XcaddyVersion,
	}); err != nil {
		return fmt.Errorf("failed to install xcaddy: %w", err)
	}

	// Pin the same Caddy version the prebuilt asset targets (app.CaddyVersion)
	// so a source-build fallback doesn't reintroduce the per-host version
	// drift #1617 removed from the download path.
	buildCmd := "xcaddy build " + app.CaddyVersion +
		" --with " + app.CaddyL4Module + "@" + app.CaddyL4Version +
		" --with " + app.CorazaCaddyModule + "@" + app.CorazaCaddyVersion
	if provider := app.DNSProviderFromEnv(); provider != "" {
		if mod := app.DNSProviderModule(provider); mod != "" {
			buildCmd += " --with " + mod
			log.Printf("Building Caddy %s with caddy-l4, coraza-caddy + DNS-01 provider %q (%s) (this may take a few minutes)...", app.CaddyVersion, provider, mod)
		} else {
			log.Printf("WARNING: CONTAINARIUM_ACME_DNS_PROVIDER=%q has no known caddy-dns module; building Caddy without it — DNS-01 wildcard issuance will fail until a module is added", provider)
		}
	} else {
		log.Printf("Building Caddy %s with caddy-l4 and coraza-caddy (this may take a few minutes)...", app.CaddyVersion)
	}
	buildCmd += " --output /usr/bin/caddy"
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"bash", "-c", buildCmd}); err != nil {
		return fmt.Errorf("failed to build caddy with xcaddy: %w", err)
	}
	return nil
}

// verifyCaddyModules asserts the installed Caddy binary has the module the
// daemon's own DNS-01 config depends on (#1617). No-op when DNS-01 isn't
// configured, or the configured provider has no known module (already
// warned about during a source build).
func (cs *CoreServices) verifyCaddyModules() error {
	provider := app.DNSProviderFromEnv()
	if provider == "" {
		return nil
	}
	mod := app.DNSProviderModule(provider)
	if mod == "" {
		return nil
	}
	stdout, _, err := cs.incusClient.ExecWithOutput(CoreCaddyContainer, []string{"/usr/bin/caddy", "list-modules"})
	if err != nil {
		return fmt.Errorf("caddy list-modules failed: %w", err)
	}
	wantModuleID := "dns.providers." + provider
	if !strings.Contains(stdout, wantModuleID) {
		return fmt.Errorf("installed Caddy binary is missing module %q (built without %s) — "+
			"DNS-01 wildcard issuance will fail with \"unknown module\" until Caddy is reinstalled with "+
			"this provider included (#1617)", wantModuleID, mod)
	}
	return nil
}

// caddyDNSProviderEnv resolves the {env.VAR} placeholders the daemon's
// configured DNS-01 provider config references (app.EnvPlaceholdersInDNSProvider)
// against the DAEMON's own environment — the source of truth an operator
// actually sets CONTAINARIUM_ACME_DNS_PROVIDER alongside. Returns the ones
// that resolve to a non-empty value (to inject into Caddy's own systemd
// environment, since Caddy runs in a separate container and does not share
// the daemon's process environment) and the ones that don't (#1597: Caddy
// silently expands an unset {env.X} to the empty string, and DNS-01 then
// fails per-issuance with a message that reads like a token-scope problem
// rather than "nothing was ever set").
func caddyDNSProviderEnv() (present map[string]string, missing []string) {
	names := app.EnvPlaceholdersInDNSProvider(app.DNSChallengeFromEnv())
	present = make(map[string]string, len(names))
	for _, name := range names {
		if v := os.Getenv(name); v != "" {
			present[name] = v
		} else {
			missing = append(missing, name)
		}
	}
	return present, missing
}

// logMissingDNSProviderCredentials prints one clear, greppable ERROR per
// DNS-01 provider credential the daemon's config references but can't find
// set in its own environment. Deliberately non-fatal — a misconfiguration
// here shouldn't boot-loop the daemon over a transient/self-inflicted
// credential gap — but it must be visible without archaeology through
// Caddy's own ACME logs, which is the whole failure mode #1597 reports:
// five weeks of "configured but not issued, no error is logged".
func logMissingDNSProviderCredentials(missing []string) {
	for _, name := range missing {
		log.Printf("ERROR: CONTAINARIUM_ACME_DNS_PROVIDER's config references {env.%s}, but %s is unset "+
			"(or empty) in the daemon's own environment. Caddy will expand the placeholder to an empty "+
			"string and every DNS-01 challenge will fail — reading, misleadingly, like a token-scope "+
			"problem rather than a missing credential — until %s is set (#1597).", name, name, name)
	}
}

// verifyDNSProviderCredentialFn is a var, not a plain call, so tests that
// exercise reconcileCaddyDNSEnv's propagation/reconcile logic (unrelated to
// verification) can stub it out — without this seam every such test would
// make a real network call to whatever provider API a test token happens to
// name, which is slow, flaky, and points at a live third party.
var verifyDNSProviderCredentialFn = verifyDNSProviderCredential

// verifyDNSProviderCredential authenticates the resolved DNS-01 credential
// against its own provider's API (#1739) — a credential can be present,
// non-empty, and correctly propagated (#1738) and still be revoked,
// expired, or simply wrong. Non-fatal, same as the presence check: an
// ERROR log on rejection, an INFO note when no built-in verifier exists for
// this provider, and — per #1739's own acceptance criterion — nothing at
// all when the credential is confirmed valid.
func verifyDNSProviderCredential(present map[string]string) {
	provider := app.DNSProviderFromEnv()
	if provider == "" || len(present) == 0 {
		return // no DNS-01 configured, or nothing resolved to check (#1738 already reported that)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	attempted, err := app.VerifyDNSProviderCredential(ctx, provider, present)
	if !attempted {
		log.Printf("INFO: no built-in credential verification for DNS-01 provider %q — presence and "+
			"propagation to Caddy were confirmed (#1738), but validity against the provider's own API "+
			"is unchecked (#1739)", provider)
		return
	}
	if err != nil {
		log.Printf("ERROR: DNS-01 provider %q rejected its configured credential: %v — wildcard/DNS-01 "+
			"certificate issuance will fail until this is fixed (#1739)", provider, err)
	}
}

// resolveDNSProviderCredential resolves the DNS-01 provider's {env.VAR}
// placeholders against the daemon's own environment, reports any that are
// missing (#1738), and — for a provider with a built-in verifier — checks
// the resolved credential is actually accepted (#1739). Returns the
// resolved map for the caller to inject into Caddy's systemd environment.
// Shared by setupCaddy (first provisioning) and reconcileCaddyDNSEnv (every
// subsequent daemon start) so both paths get the same checks.
func resolveDNSProviderCredential() map[string]string {
	present, missing := caddyDNSProviderEnv()
	logMissingDNSProviderCredentials(missing)
	verifyDNSProviderCredentialFn(present)
	return present
}

// caddyServiceUnit renders the containarium-core-caddy systemd unit, adding
// one Environment= line per resolved DNS-01 provider credential so Caddy's
// own process can actually expand the {env.VAR} placeholders the daemon's
// emitted TLS config references. Values land only in this container's unit
// file (root-readable only, like any other systemd secret) — never in the
// daemon's own logs. envVars empty (no DNS-01 configured, or nothing
// resolved) renders byte-identical to the unit this function replaced, so
// existing non-DNS-01 hosts see no change.
func caddyServiceUnit(envVars map[string]string) string {
	names := make([]string, 0, len(envVars))
	for name := range envVars {
		names = append(names, name)
	}
	sort.Strings(names)
	var envLines strings.Builder
	for _, name := range names {
		fmt.Fprintf(&envLines, "Environment=%s=%s\n", name, envVars[name])
	}

	return fmt.Sprintf(`[Unit]
Description=Caddy
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
%sExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`, envLines.String())
}

// ensureCaddyModules re-installs Caddy on an ALREADY-provisioned
// container when the currently-running binary is missing the module
// the daemon's own DNS-01 provider needs — caught in review of #1916:
// EnsureCaddy's two "container already exists" paths called
// reconcileCaddyDNSEnv (below) to keep credentials in sync, but never
// re-ran setupCaddy/verifyCaddyModules, so an operator switching DNS-01
// providers on a host whose Caddy binary came from the xcaddy
// source-build fallback (buildCaddyFromSource only bakes in the
// provider configured AT BUILD TIME) would get a binary silently
// missing the new provider's module — reconcileCaddyDNSEnv would still
// happily restart Caddy with the new provider's env var set, pointed at
// a binary that can't use it.
//
// Only ever reinstalls something for that source-build case: the
// prebuilt release binary (#1617's default path) bakes in every known
// provider, so verifyCaddyModules always passes for it and this is a
// cheap `caddy list-modules` no-op on every normal EnsureCaddy call —
// it does not turn every daemon restart into a Caddy reinstall+restart.
func (cs *CoreServices) ensureCaddyModules(ctx context.Context, baseDomain string) error {
	if err := cs.verifyCaddyModules(); err == nil {
		return nil
	}
	log.Printf("Installed Caddy binary is missing the configured DNS-01 provider's module; reinstalling...")
	return cs.setupCaddy(ctx, baseDomain)
}

// reconcileCaddyDNSEnv keeps an ALREADY-provisioned core-caddy container's
// systemd Environment= lines in sync with the daemon's current DNS-01
// provider config. setupCaddy only runs once, at container creation (or
// when ensureCaddyModules above reinstalls it) — an operator who sets (or
// rotates) CONTAINARIUM_ACME_DNS_PROVIDER on a host whose Caddy container
// already exists would otherwise never see it reach Caddy at all. This is
// the exact incident #1597 traced: a credential "believed set" for five
// weeks, silently never wired through.
//
// Only writes and restarts when the rendered unit actually changed — the
// common case, every daemon startup, is a ReadFile and a string compare.
// Called from both of EnsureCaddy's "container already exists" paths.
func (cs *CoreServices) reconcileCaddyDNSEnv() {
	present := resolveDNSProviderCredential()
	desired := caddyServiceUnit(present)
	if current, err := cs.incusClient.ReadFile(CoreCaddyContainer, "/etc/systemd/system/caddy.service"); err == nil && string(current) == desired {
		return
	}

	if err := cs.incusClient.WriteFile(CoreCaddyContainer, "/etc/systemd/system/caddy.service", []byte(desired), "0644"); err != nil {
		log.Printf("Warning: failed to update caddy.service with current DNS-01 provider credentials: %v", err)
		return
	}
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"systemctl", "daemon-reload"}); err != nil {
		log.Printf("Warning: systemctl daemon-reload failed: %v", err)
	}
	if err := cs.incusClient.Exec(CoreCaddyContainer, []string{"systemctl", "restart", "caddy"}); err != nil {
		log.Printf("Warning: failed to restart caddy after updating DNS-01 provider credentials: %v", err)
		return
	}
	log.Printf("caddy.service DNS-01 provider credentials changed; reloaded and restarted")
}

// getCaddyAdminURL returns the Caddy admin API URL
func (cs *CoreServices) getCaddyAdminURL() string {
	return fmt.Sprintf("http://%s:%d", cs.caddyIP, DefaultCaddyAdminPort)
}

// GetCaddyIP returns the Caddy container IP
func (cs *CoreServices) GetCaddyIP() string {
	return cs.caddyIP
}

// updateGrafanaDashboard re-writes the dashboard JSON to pick up new panels on daemon restart.
func (cs *CoreServices) updateGrafanaDashboard() {
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/var/lib/grafana/dashboards/overview.json", []byte(OverviewDashboard), "0644"); err != nil {
		log.Printf("Warning: failed to update Grafana dashboard: %v", err)
	} else {
		log.Printf("Grafana dashboard updated")
	}
}

// EnsureVictoriaMetrics ensures the Victoria Metrics + Grafana container is running
func (cs *CoreServices) EnsureVictoriaMetrics(ctx context.Context, postgresIP string) (string, error) {
	// Reserve 2GB so metrics/alerts keep flowing even when pool is full
	cs.ensureCoreReservation(CoreVictoriaMetricsContainer, "2G")

	// Check if container already exists
	info, err := cs.incusClient.GetContainer(CoreVictoriaMetricsContainer)
	if err == nil {
		// Backfill role label and boot priority
		cs.backfillConfig(CoreVictoriaMetricsContainer, incus.RoleVictoriaMetrics, "80")

		// Container exists
		if info.State == "Running" {
			cs.victoriaMetricsIP = info.IPAddress
			if cs.victoriaMetricsIP == "" {
				// Running but not addressed yet (#4765).
				ip, err := cs.incusClient.WaitForNetwork(CoreVictoriaMetricsContainer, 60*time.Second)
				if err != nil {
					return "", fmt.Errorf("failed to get victoriametrics IP: %w", err)
				}
				cs.victoriaMetricsIP = ip
			}
			pending, err := cs.setupPending(CoreVictoriaMetricsContainer)
			if err != nil {
				return "", err
			}
			if pending {
				log.Printf("VictoriaMetrics container at %s is not recorded as set up", cs.victoriaMetricsIP)
				return cs.resumeVictoriaMetricsSetup(ctx, postgresIP)
			}
			log.Printf("VictoriaMetrics container already running at %s", cs.victoriaMetricsIP)
			// Close anonymous dashboard access on hosts provisioned before
			// the template turned it off (#2079); no-op once converged.
			cs.backfillGrafanaAnonymous()
			// Keep Grafana's database password equal to the daemon's (#2091);
			// no-op once converged, and only written when it actually connects.
			cs.backfillGrafanaDBPassword()
			// Always re-provision the Grafana dashboard to pick up new panels
			cs.updateGrafanaDashboard()
			return cs.victoriaMetricsIP, nil
		}
		// Container exists but not running, start it
		log.Printf("Starting existing VictoriaMetrics container...")
		if err := cs.incusClient.StartContainer(CoreVictoriaMetricsContainer); err != nil {
			return "", fmt.Errorf("failed to start victoriametrics container: %w", err)
		}
		ip, err := cs.incusClient.WaitForNetwork(CoreVictoriaMetricsContainer, 60*time.Second)
		if err != nil {
			return "", fmt.Errorf("failed to get victoriametrics IP: %w", err)
		}
		cs.victoriaMetricsIP = ip
		pending, err := cs.setupPending(CoreVictoriaMetricsContainer)
		if err != nil {
			return "", err
		}
		if pending {
			log.Printf("VictoriaMetrics container is not recorded as set up")
			return cs.resumeVictoriaMetricsSetup(ctx, postgresIP)
		}
		// Wait for services
		if err := cs.waitForVictoriaMetrics(ctx); err != nil {
			return "", err
		}
		cs.backfillGrafanaAnonymous()
		cs.backfillGrafanaDBPassword()
		cs.updateGrafanaDashboard()
		return cs.victoriaMetricsIP, nil
	}

	// Container doesn't exist, create it
	log.Printf("Creating VictoriaMetrics + Grafana container...")

	config := incus.ContainerConfig{
		Name:      CoreVictoriaMetricsContainer,
		Image:     "images:ubuntu/24.04",
		CPU:       "1",
		Memory:    "1GB",
		AutoStart: true,
		Disk: &incus.DiskDevice{
			Path: "/",
			Pool: cs.incusClient.StoragePool(),
			Size: "10GB",
		},
		ExtraConfig: pendingSetupConfig(),
	}

	cs.pinCoreIP(&config, CoreVictoriaMetricsContainer)

	if err := cs.incusClient.CreateContainer(config); err != nil {
		return "", fmt.Errorf("failed to create victoriametrics container: %w", err)
	}

	// Set role label and boot priority
	cs.setContainerConfigBestEffort(CoreVictoriaMetricsContainer, incus.RoleKey, string(incus.RoleVictoriaMetrics))
	cs.setContainerConfigBestEffort(CoreVictoriaMetricsContainer, "boot.autostart", "true")
	cs.setContainerConfigBestEffort(CoreVictoriaMetricsContainer, "boot.autostart.priority", "80")

	// Start container
	if err := cs.incusClient.StartContainer(CoreVictoriaMetricsContainer); err != nil {
		return "", fmt.Errorf("failed to start victoriametrics container: %w", err)
	}

	// Wait for network
	ip, err := cs.incusClient.WaitForNetwork(CoreVictoriaMetricsContainer, 60*time.Second)
	if err != nil {
		return "", fmt.Errorf("failed to get victoriametrics IP: %w", err)
	}
	cs.victoriaMetricsIP = ip
	log.Printf("VictoriaMetrics container IP: %s", cs.victoriaMetricsIP)

	return cs.completeVictoriaMetricsSetup(ctx, postgresIP)
}

// completeVictoriaMetricsSetup runs first-time setup on the running
// VictoriaMetrics + Grafana container and records it complete. It runs on a
// new container and again on any later start that finds the setup unfinished
// (#4210) and no working service (#4257).
func (cs *CoreServices) completeVictoriaMetricsSetup(ctx context.Context, postgresIP string) (string, error) {
	// Install and configure Victoria Metrics + Grafana
	if err := cs.setupVictoriaMetrics(ctx, postgresIP); err != nil {
		return "", fmt.Errorf("failed to setup victoriametrics: %w", err)
	}

	// Apply base scripts (timezone, clamav) — best-effort
	cs.applyBaseScripts(CoreVictoriaMetricsContainer, "ubuntu")

	cs.markSetupComplete(CoreVictoriaMetricsContainer)
	return cs.victoriaMetricsIP, nil
}

// resumeVictoriaMetricsSetup handles a container still marked pending. Starting
// Grafana is the last step of setup, so when both services answer everything
// before it is in place and nothing is downloaded or installed again (#4257).
func (cs *CoreServices) resumeVictoriaMetricsSetup(ctx context.Context, postgresIP string) (string, error) {
	if !cs.answers(ctx, cs.metricsHealth) {
		log.Printf("Victoria Metrics or Grafana does not answer; running first-time setup again")
		return cs.completeVictoriaMetricsSetup(ctx, postgresIP)
	}
	log.Printf("Victoria Metrics and Grafana already answer; not installing them again")
	cs.backfillGrafanaAnonymous()
	cs.backfillGrafanaDBPassword()
	cs.updateGrafanaDashboard()
	cs.markSetupComplete(CoreVictoriaMetricsContainer)
	return cs.victoriaMetricsIP, nil
}

// metricsHealth asks Victoria Metrics and Grafana once whether they are healthy.
func (cs *CoreServices) metricsHealth(context.Context) error {
	for _, url := range []string{victoriaMetricsHealthURL, grafanaHealthURL} {
		if err := cs.probeMetricsHealth(url); err != nil {
			return err
		}
	}
	return nil
}

// Deadlines of one health probe in the metrics container: what curl waits for
// an answer, and what the daemon waits for the exec that runs it, which
// otherwise has a day (#4765).
const (
	healthProbeMaxTime     = 5 * time.Second
	healthProbeExecTimeout = 15 * time.Second
)

// timedExecer is the deadline-bounded exec the Incus client has and
// incus.Backend does not require.
type timedExecer interface {
	ExecWithTimeout(containerName string, command []string, timeout time.Duration) error
}

// probeMetricsHealth asks one health endpoint inside the metrics container.
func (cs *CoreServices) probeMetricsHealth(url string) error {
	command := []string{"curl", "-sf", "--max-time", strconv.Itoa(int(healthProbeMaxTime / time.Second)), url}
	if te, ok := cs.incusClient.(timedExecer); ok {
		return te.ExecWithTimeout(CoreVictoriaMetricsContainer, command, healthProbeExecTimeout)
	}
	return cs.incusClient.Exec(CoreVictoriaMetricsContainer, command)
}

// setupVictoriaMetrics installs Victoria Metrics and Grafana in the container
func (cs *CoreServices) setupVictoriaMetrics(ctx context.Context, postgresIP string) error {
	log.Printf("Installing Victoria Metrics + Grafana...")

	// Wait for apt to be available
	cs.pause(5 * time.Second)

	// Install prerequisites
	commands := [][]string{
		{"apt-get", "update"},
		{"apt-get", "install", "-y", "curl", "wget", "apt-transport-https", "software-properties-common", "gnupg"},
	}

	for _, cmd := range commands {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to run %v: %w", cmd, err)
		}
	}

	// Install Victoria Metrics single-node binary
	vmCommands := [][]string{
		{"bash", "-c", "wget -qO /tmp/victoria-metrics.tar.gz https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/v1.108.1/victoria-metrics-linux-amd64-v1.108.1.tar.gz"},
		{"bash", "-c", "tar -xzf /tmp/victoria-metrics.tar.gz -C /usr/local/bin/ victoria-metrics-prod"},
		{"bash", "-c", "chmod +x /usr/local/bin/victoria-metrics-prod"},
		{"mkdir", "-p", "/var/lib/victoria-metrics"},
	}

	for _, cmd := range vmCommands {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to install victoria-metrics: %w", err)
		}
	}

	// Create Victoria Metrics systemd service
	vmService := `[Unit]
Description=Victoria Metrics
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/victoria-metrics-prod -storageDataPath=/var/lib/victoria-metrics -retentionPeriod=30d -httpListenAddr=:8428 -opentelemetry.usePrometheusNaming
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/systemd/system/victoria-metrics.service", []byte(vmService), "0644"); err != nil {
		return fmt.Errorf("failed to write victoria-metrics service: %w", err)
	}

	// Start Victoria Metrics
	vmStartCommands := [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", "victoria-metrics"},
		{"systemctl", "start", "victoria-metrics"},
	}

	for _, cmd := range vmStartCommands {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to start victoria-metrics: %w", err)
		}
	}

	// Wait for Victoria Metrics
	if err := cs.waitForVictoriaMetrics(ctx); err != nil {
		return fmt.Errorf("victoria-metrics not ready: %w", err)
	}

	// Install Grafana OSS
	grafanaCommands := [][]string{
		{"bash", "-c", "wget -q -O /usr/share/keyrings/grafana.key https://apt.grafana.com/gpg.key"},
		{"bash", "-c", "echo 'deb [signed-by=/usr/share/keyrings/grafana.key] https://apt.grafana.com stable main' | tee /etc/apt/sources.list.d/grafana.list"},
		{"apt-get", "update"},
		{"apt-get", "install", "-y", "grafana"},
	}

	for _, cmd := range grafanaCommands {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to install grafana: %w", err)
		}
	}

	// Create grafana database in PostgreSQL container
	createGrafanaDBCmd := "CREATE DATABASE grafana OWNER containarium;"
	if err := cs.ensurePostgresObject("database", "grafana",
		"SELECT 1 FROM pg_database WHERE datname='grafana'", createGrafanaDBCmd); err != nil {
		return err
	}

	// Configure Grafana (anonymous access off — see renderGrafanaIni)
	grafanaIni := renderGrafanaIni(postgresIP, DefaultPostgresUser, cs.config.PostgresPassword, cs.grafanaAdminPasswordForProvisioning())

	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, grafanaIniPath, []byte(grafanaIni), "0644"); err != nil {
		return fmt.Errorf("failed to write grafana.ini: %w", err)
	}

	// Provision Victoria Metrics datasource
	if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, []string{"mkdir", "-p", "/etc/grafana/provisioning/datasources"}); err != nil {
		return fmt.Errorf("failed to create datasource dir: %w", err)
	}

	datasourceYaml := `apiVersion: 1
deleteDatasources:
  - name: VictoriaMetrics
    orgId: 1
datasources:
  - name: VictoriaMetrics
    uid: victoriametrics
    type: prometheus
    access: proxy
    url: http://localhost:8428
    isDefault: true
    editable: false
`
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/grafana/provisioning/datasources/vm.yaml", []byte(datasourceYaml), "0644"); err != nil {
		return fmt.Errorf("failed to write datasource config: %w", err)
	}

	// Provision dashboards
	if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, []string{"mkdir", "-p", "/etc/grafana/provisioning/dashboards"}); err != nil {
		return fmt.Errorf("failed to create dashboard provisioning dir: %w", err)
	}

	dashboardProvisionYaml := `apiVersion: 1
providers:
  - name: 'default'
    orgId: 1
    folder: 'Containarium'
    type: file
    disableDeletion: false
    updateIntervalSeconds: 30
    options:
      path: /var/lib/grafana/dashboards
      foldersFromFilesStructure: false
`
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/grafana/provisioning/dashboards/default.yaml", []byte(dashboardProvisionYaml), "0644"); err != nil {
		return fmt.Errorf("failed to write dashboard provisioning config: %w", err)
	}

	// Create dashboards directory and write the single consolidated dashboard
	if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, []string{"mkdir", "-p", "/var/lib/grafana/dashboards"}); err != nil {
		return fmt.Errorf("failed to create dashboards dir: %w", err)
	}

	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/var/lib/grafana/dashboards/overview.json", []byte(OverviewDashboard), "0644"); err != nil {
		return fmt.Errorf("failed to write overview dashboard: %w", err)
	}

	// Start Grafana
	grafanaStartCommands := [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", "grafana-server"},
		{"systemctl", "start", "grafana-server"},
	}

	for _, cmd := range grafanaStartCommands {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to start grafana: %w", err)
		}
	}

	// Wait for Grafana
	if err := cs.waitForGrafana(ctx); err != nil {
		return fmt.Errorf("grafana not ready: %w", err)
	}

	log.Printf("VictoriaMetrics + Grafana setup complete")
	return nil
}

// waitForVictoriaMetrics waits for Victoria Metrics to be ready
func (cs *CoreServices) waitForVictoriaMetrics(ctx context.Context) error {
	log.Printf("Waiting for Victoria Metrics to be ready...")

	for i := 0; i < 30; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err := cs.probeMetricsHealth(victoriaMetricsHealthURL); err == nil {
			log.Printf("Victoria Metrics is ready")
			return nil
		}

		cs.pause(2 * time.Second)
	}

	return fmt.Errorf("timeout waiting for Victoria Metrics to be ready")
}

// waitForGrafana waits for Grafana to be ready
func (cs *CoreServices) waitForGrafana(ctx context.Context) error {
	log.Printf("Waiting for Grafana to be ready...")

	for i := 0; i < 30; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err := cs.probeMetricsHealth(grafanaHealthURL); err == nil {
			log.Printf("Grafana is ready")
			return nil
		}

		cs.pause(2 * time.Second)
	}

	return fmt.Errorf("timeout waiting for Grafana to be ready")
}

// GetVictoriaMetricsIP returns the Victoria Metrics container IP
func (cs *CoreServices) GetVictoriaMetricsIP() string {
	return cs.victoriaMetricsIP
}

// GetVictoriaMetricsURL returns the Victoria Metrics HTTP API URL
func (cs *CoreServices) GetVictoriaMetricsURL() string {
	return fmt.Sprintf("http://%s:%d", cs.victoriaMetricsIP, DefaultVMPort)
}

// applyBaseScripts runs all base scripts on a container using the given username.
// Errors are logged but not fatal — base scripts are best-effort on core containers.
func (cs *CoreServices) applyBaseScripts(containerName, username string) {
	stackMgr := stacks.GetDefault()
	baseScripts := stackMgr.GetAllBaseScripts()
	if len(baseScripts) == 0 {
		return
	}

	log.Printf("Applying base scripts to %q (user=%q)...", containerName, username)

	// Collect all packages
	var allPkgs []string
	for _, bs := range baseScripts {
		// Pre-install
		for _, cmd := range bs.PreInstall {
			cmd = strings.ReplaceAll(cmd, "{{USERNAME}}", username)
			cs.execBestEffort(containerName, "base script step", []string{"bash", "-c", cmd})
		}
		allPkgs = append(allPkgs, bs.Packages...)
	}

	// Install packages in one shot
	if len(allPkgs) > 0 {
		cs.execBestEffort(containerName, "apt-get update", []string{"apt-get", "update"})
		installCmd := append([]string{"apt-get", "install", "-y"}, allPkgs...)
		cs.execBestEffort(containerName, "apt-get install", installCmd)
	}

	// Post-install
	for _, bs := range baseScripts {
		for _, cmd := range bs.PostInstall {
			cmd = strings.ReplaceAll(cmd, "{{USERNAME}}", username)
			cs.execBestEffort(containerName, "base script step", []string{"bash", "-c", cmd})
		}
	}

	log.Printf("Base scripts applied to %q", containerName)
}

// GetGrafanaURL returns the Grafana URL
func (cs *CoreServices) GetGrafanaURL() string {
	return fmt.Sprintf("http://%s:%d", cs.victoriaMetricsIP, DefaultGrafanaPort)
}

// GetGuacamoleIP returns the IP of the Guacamole core container, or "" if not found.
func (cs *CoreServices) GetGuacamoleIP() string {
	containers, err := cs.incusClient.ListContainers()
	if err != nil {
		return ""
	}
	for _, c := range containers {
		if c.Role == incus.RoleGuacamole && c.State == "Running" {
			return c.IPAddress
		}
	}
	return ""
}

// SetupAlerting installs vmalert and Alertmanager inside the VictoriaMetrics
// container. It writes default rules, configures Alertmanager with the
// webhook URL, creates systemd services, and starts both.
// Idempotent: if vmalert is already running, it only updates rules and config.
func (cs *CoreServices) SetupAlerting(ctx context.Context, webhookURL, bearerToken string) error {
	// Auto-detect VictoriaMetrics IP if not already set
	if cs.victoriaMetricsIP == "" {
		info, err := cs.incusClient.GetContainer(CoreVictoriaMetricsContainer)
		if err != nil {
			return fmt.Errorf("VictoriaMetrics container not found: %w", err)
		}
		if info.State != "Running" {
			return fmt.Errorf("VictoriaMetrics container is not running (state: %s)", info.State)
		}
		cs.victoriaMetricsIP = info.IPAddress
	}

	// Check if vmalert is already installed.
	// ExecWithOutput returns the exit status as an error, like Exec.
	_, _, checkErr := cs.incusClient.ExecWithOutput(CoreVictoriaMetricsContainer, []string{
		"test", "-x", "/usr/local/bin/vmalert-prod",
	})
	alreadyInstalled := checkErr == nil

	if alreadyInstalled {
		log.Printf("vmalert already installed, updating rules and config...")
	} else {
		log.Printf("Setting up alerting (vmalert + Alertmanager)...")
	}

	// Create directories
	mkdirCmds := [][]string{
		{"mkdir", "-p", "/etc/vmalert/rules"},
		{"mkdir", "-p", "/etc/alertmanager"},
		{"mkdir", "-p", "/var/lib/alertmanager"},
	}
	for _, cmd := range mkdirCmds {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to create dirs: %w", err)
		}
	}

	if !alreadyInstalled {
		// Download vmalert binary (from VictoriaMetrics release, same version as VM)
		vmAlertCmds := [][]string{
			{"bash", "-c", "wget -qO /tmp/vmutils.tar.gz https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/v1.108.1/vmutils-linux-amd64-v1.108.1.tar.gz"},
			{"bash", "-c", "tar -xzf /tmp/vmutils.tar.gz -C /usr/local/bin/ vmalert-prod"},
			{"chmod", "+x", "/usr/local/bin/vmalert-prod"},
		}
		for _, cmd := range vmAlertCmds {
			if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
				return fmt.Errorf("failed to install vmalert: %w", err)
			}
		}

		// Download Alertmanager binary
		amCmds := [][]string{
			{"bash", "-c", "wget -qO /tmp/alertmanager.tar.gz https://github.com/prometheus/alertmanager/releases/download/v0.27.0/alertmanager-0.27.0.linux-amd64.tar.gz"},
			{"bash", "-c", "tar -xzf /tmp/alertmanager.tar.gz -C /tmp/ alertmanager-0.27.0.linux-amd64/alertmanager"},
			{"bash", "-c", "mv /tmp/alertmanager-0.27.0.linux-amd64/alertmanager /usr/local/bin/alertmanager"},
			{"chmod", "+x", "/usr/local/bin/alertmanager"},
			{"bash", "-c", "rm -rf /tmp/alertmanager-0.27.0.linux-amd64"},
		}
		for _, cmd := range amCmds {
			if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
				return fmt.Errorf("failed to install alertmanager: %w", err)
			}
		}
	}

	// Write default alert rules (always update to latest)
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/vmalert/rules/default.yml", []byte(DefaultAlertRules), "0644"); err != nil {
		return fmt.Errorf("failed to write default rules: %w", err)
	}

	// Write empty custom rules file
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/vmalert/rules/custom.yml", []byte("groups: []\n"), "0644"); err != nil {
		return fmt.Errorf("failed to write custom rules: %w", err)
	}

	// Write Alertmanager config
	amConfig := cs.generateAlertmanagerConfig(webhookURL, bearerToken)
	if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/alertmanager/alertmanager.yml", []byte(amConfig), "0644"); err != nil {
		return fmt.Errorf("failed to write alertmanager config: %w", err)
	}

	if !alreadyInstalled {
		// Create vmalert systemd service
		vmAlertService := fmt.Sprintf(`[Unit]
Description=vmalert - VictoriaMetrics alerting engine
After=network.target victoria-metrics.service

[Service]
Type=simple
ExecStart=/usr/local/bin/vmalert-prod \
  -datasource.url=http://localhost:%d \
  -remoteRead.url=http://localhost:%d \
  -remoteWrite.url=http://localhost:%d \
  -notifier.url=http://localhost:%d \
  -rule="/etc/vmalert/rules/*.yml" \
  -evaluationInterval=30s \
  -httpListenAddr=:%d
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, DefaultVMPort, DefaultVMPort, DefaultVMPort, DefaultAlertmanagerPort, DefaultVMAlertPort)

		if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/systemd/system/vmalert.service", []byte(vmAlertService), "0644"); err != nil {
			return fmt.Errorf("failed to write vmalert service: %w", err)
		}

		// Create Alertmanager systemd service
		amService := fmt.Sprintf(`[Unit]
Description=Prometheus Alertmanager
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/alertmanager \
  --config.file=/etc/alertmanager/alertmanager.yml \
  --storage.path=/var/lib/alertmanager \
  --web.listen-address=:%d \
  --web.external-url=http://localhost:%d/alertmanager/
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, DefaultAlertmanagerPort, DefaultAlertmanagerPort)

		if err := cs.incusClient.WriteFile(CoreVictoriaMetricsContainer, "/etc/systemd/system/alertmanager.service", []byte(amService), "0644"); err != nil {
			return fmt.Errorf("failed to write alertmanager service: %w", err)
		}
	}

	// Start/restart services (always run to pick up config/rules changes)
	startCmds := [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", "alertmanager"},
		{"systemctl", "restart", "alertmanager"},
		{"systemctl", "enable", "vmalert"},
		{"systemctl", "restart", "vmalert"},
	}
	for _, cmd := range startCmds {
		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, cmd); err != nil {
			return fmt.Errorf("failed to start alerting services: %w", err)
		}
	}

	// Wait for health
	if err := cs.waitForVMAlert(ctx); err != nil {
		return fmt.Errorf("vmalert not ready: %w", err)
	}
	if err := cs.waitForAlertmanager(ctx); err != nil {
		return fmt.Errorf("alertmanager not ready: %w", err)
	}

	log.Printf("Alerting setup complete (vmalert :%d, Alertmanager :%d)", DefaultVMAlertPort, DefaultAlertmanagerPort)
	return nil
}

// generateAlertmanagerConfig creates the Alertmanager YAML configuration
func (cs *CoreServices) generateAlertmanagerConfig(webhookURL, bearerToken string) string {
	if webhookURL == "" {
		// No webhook configured — use a null receiver
		return `global:
  resolve_timeout: 5m

route:
  receiver: 'null'
  group_by: ['alertname', 'severity']
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h

receivers:
  - name: 'null'
`
	}

	// Only the daemon's relay takes a token; external webhooks get none.
	auth := ""
	if bearerToken != "" {
		auth = fmt.Sprintf(`        http_config:
          authorization:
            credentials: '%s'
`, bearerToken)
	}

	return fmt.Sprintf(`global:
  resolve_timeout: 5m

route:
  receiver: 'webhook'
  group_by: ['alertname', 'severity']
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    - match:
        severity: critical
      repeat_interval: 1h
      receiver: 'webhook'

receivers:
  - name: 'webhook'
    webhook_configs:
      - url: '%s'
        send_resolved: true
%s`, webhookURL, auth)
}

// UpdateAlertmanagerWebhook regenerates the Alertmanager config with a new webhook URL
// and restarts Alertmanager to apply the change.
func (cs *CoreServices) UpdateAlertmanagerWebhook(ctx context.Context, webhookURL, bearerToken string) error {
	amConfig := cs.generateAlertmanagerConfig(webhookURL, bearerToken)

	// Write updated config to container
	if err := cs.incusClient.WriteFile(
		CoreVictoriaMetricsContainer,
		"/etc/alertmanager/alertmanager.yml",
		[]byte(amConfig),
		"0644",
	); err != nil {
		return fmt.Errorf("failed to write alertmanager config: %w", err)
	}

	// Restart alertmanager to pick up new config
	if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, []string{
		"systemctl", "restart", "alertmanager",
	}); err != nil {
		return fmt.Errorf("failed to restart alertmanager: %w", err)
	}

	log.Printf("Alertmanager webhook updated and restarted")
	return nil
}

// waitForVMAlert waits for vmalert to be ready
func (cs *CoreServices) waitForVMAlert(ctx context.Context) error {
	log.Printf("Waiting for vmalert to be ready...")

	for i := 0; i < 30; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, []string{
			"curl", "-sf", fmt.Sprintf("http://localhost:%d/-/healthy", DefaultVMAlertPort),
		}); err == nil {
			log.Printf("vmalert is ready")
			return nil
		}

		time.Sleep(2 * time.Second)
	}

	return fmt.Errorf("timeout waiting for vmalert to be ready")
}

// waitForAlertmanager waits for Alertmanager to be ready
func (cs *CoreServices) waitForAlertmanager(ctx context.Context) error {
	log.Printf("Waiting for Alertmanager to be ready...")

	for i := 0; i < 30; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err := cs.incusClient.Exec(CoreVictoriaMetricsContainer, []string{
			"curl", "-sf", fmt.Sprintf("http://localhost:%d/alertmanager/-/healthy", DefaultAlertmanagerPort),
		}); err == nil {
			log.Printf("Alertmanager is ready")
			return nil
		}

		time.Sleep(2 * time.Second)
	}

	return fmt.Errorf("timeout waiting for Alertmanager to be ready")
}

// EnsureSecurity ensures the ClamAV security container is running
func (cs *CoreServices) EnsureSecurity(ctx context.Context) error {
	// Reserve 2GB so scans can continue even when pool is full
	cs.ensureCoreReservation(CoreSecurityContainer, "2G")

	// Check if container already exists
	info, err := cs.incusClient.GetContainer(CoreSecurityContainer)
	if err == nil {
		cs.backfillConfig(CoreSecurityContainer, incus.RoleSecurity, "70")

		if info.State == "Running" {
			log.Printf("Security container already running at %s", info.IPAddress)
			return nil
		}
		log.Printf("Starting existing Security container...")
		if err := cs.incusClient.StartContainer(CoreSecurityContainer); err != nil {
			return fmt.Errorf("failed to start security container: %w", err)
		}
		if _, err := cs.incusClient.WaitForNetwork(CoreSecurityContainer, 60*time.Second); err != nil {
			return fmt.Errorf("failed to get security container IP: %w", err)
		}
		return nil
	}

	// Container doesn't exist, create it
	log.Printf("Creating ClamAV security container...")

	config := incus.ContainerConfig{
		Name:      CoreSecurityContainer,
		Image:     "images:ubuntu/24.04",
		CPU:       "4",
		Memory:    "4GB",
		AutoStart: true,
		Disk: &incus.DiskDevice{
			Path: "/",
			Pool: cs.incusClient.StoragePool(),
			Size: "5GB",
		},
	}

	cs.pinCoreIP(&config, CoreSecurityContainer)

	if err := cs.incusClient.CreateContainer(config); err != nil {
		return fmt.Errorf("failed to create security container: %w", err)
	}

	cs.setContainerConfigBestEffort(CoreSecurityContainer, incus.RoleKey, string(incus.RoleSecurity))
	cs.setContainerConfigBestEffort(CoreSecurityContainer, "boot.autostart", "true")
	cs.setContainerConfigBestEffort(CoreSecurityContainer, "boot.autostart.priority", "70")

	if err := cs.incusClient.StartContainer(CoreSecurityContainer); err != nil {
		return fmt.Errorf("failed to start security container: %w", err)
	}

	if _, err := cs.incusClient.WaitForNetwork(CoreSecurityContainer, 60*time.Second); err != nil {
		return fmt.Errorf("failed to get security container IP: %w", err)
	}

	if err := cs.setupSecurity(ctx); err != nil {
		return fmt.Errorf("failed to setup security: %w", err)
	}

	// Apply base scripts (timezone) — best-effort
	cs.applyBaseScripts(CoreSecurityContainer, "ubuntu")

	return nil
}

// setupSecurity prepares the security container. ClamAV is deliberately NOT
// installed here any more (#2631): the central scanner mounted tenant rootfs
// into this container, could not read them, and has been removed; malware
// scanning moves inside each tenant's own box. The container stays because the
// ZAP scanner is installed into it (internal/zap).
func (cs *CoreServices) setupSecurity(ctx context.Context) error {
	log.Printf("Security container ready (no ClamAV: malware scanning runs inside the tenant's own box, #2631)")
	return nil
}

// backfillConfig ensures role label and boot priority are set on an existing
// setContainerConfigBestEffort applies a non-critical container config key
// (role label, boot autostart/priority). These are cosmetic/boot-tuning
// settings the creation flow should not fail on; a failure is logged.
func (cs *CoreServices) setContainerConfigBestEffort(containerName, key, value string) {
	if err := cs.incusClient.UpdateContainerConfig(containerName, key, value); err != nil {
		log.Printf("Warning: failed to set %s=%s on %q: %v", key, value, containerName, err)
	}
}

// container. This handles upgrades from older versions that lack these keys.
func (cs *CoreServices) backfillConfig(containerName string, role incus.Role, priority string) {
	cfg, _, err := cs.incusClient.GetRawInstance(containerName)
	if err != nil {
		return
	}
	if cfg[incus.RoleKey] == "" {
		if err := cs.incusClient.UpdateContainerConfig(containerName, incus.RoleKey, string(role)); err != nil {
			log.Printf("Warning: failed to backfill role on %q: %v", containerName, err)
		} else {
			log.Printf("Backfilled role=%s on %q", role, containerName)
		}
	}
	if cfg["boot.autostart.priority"] == "" {
		if err := cs.incusClient.UpdateContainerConfig(containerName, "boot.autostart.priority", priority); err != nil {
			log.Printf("Warning: failed to backfill boot priority on %q: %v", containerName, err)
		}
	}
	if cfg["boot.autostart"] == "" {
		cs.setContainerConfigBestEffort(containerName, "boot.autostart", "true")
	}
}

// execBestEffort runs a step whose failure must not fail setup, and logs a
// failure with the container, the step and the error (#4193).
func (cs *CoreServices) execBestEffort(containerName, step string, command []string) {
	if err := cs.incusClient.Exec(containerName, command); err != nil {
		log.Printf("Warning: %s failed on %q: %v", step, containerName, err)
	}
}
