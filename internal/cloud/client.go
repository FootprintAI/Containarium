package cloud

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"

	cloudv1 "github.com/footprintai/containarium/pkg/pb/containarium/cloud/v1"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// hostBearerMetadataKey is the gRPC metadata header the cloud-daemon's
// HostBearerInterceptor reads to authenticate the host. Wire contract with the
// cloud repo's internal/auth.HostBearerMetadataKey — a literal here because that
// const lives in the cloud module's internal/ (not importable), and we vendor
// only the proto, not the auth package.
const hostBearerMetadataKey = "host-bearer"

// defaultHeartbeatInterval is the actuation heartbeat cadence. The cloud-side
// staleness threshold is ~3 missed beats; see the cloud container-actuation PRD.
const defaultHeartbeatInterval = 30 * time.Second

// driverRefreshInterval is how often the daemon re-mints and pushes a fresh
// driver token (#557). Set to ⅔ of the 30-day OSS cap so there is always at
// least 10 days of runway before expiry, even if one refresh cycle fails.
const driverRefreshInterval = 20 * 24 * time.Hour

// PolicySink receives each AssignmentBatch's per-org network policies so the
// daemon can converge its NetworkPolicyStore (where the eBPF enforcer applies
// them). The daemon implements this; keeping it an interface lets the client be
// tested with a fake and keeps internal/cloud free of an internal/server import.
type PolicySink interface {
	// SyncNetworkPolicies is handed the full set of policies on the current
	// batch (a snapshot, like assignments). Implementations converge their store
	// to exactly this set, keyed by org.
	SyncNetworkPolicies(ctx context.Context, policies []*cloudv1.NetworkPolicy) error
}

// ContainerSpec is the host-local shape of one cloud assignment the actuator
// acts on. LocalName is the Incus instance name (cld-<short-uuid>); OrgID is
// stamped as the container's user.containarium.tenant label so the network-policy
// enforcer identifies it.
type ContainerSpec struct {
	LocalName string
	OrgID     string
	Image     string
	RAMMB     int32
	DiskGB    int32
	GPUCount  int32
	// SecretEnv are name→value pairs the actuator injects as container
	// environment (from Assignment.secret_env).
	SecretEnv map[string]string
	// Routes are the hostname→port exposures for this container (from
	// Assignment.routes); the actuator registers them at the host edge.
	Routes []RouteSpec
}

// RouteSpec is one hostname→container-port exposure (from cloudv1.PortRoute).
type RouteSpec struct {
	Domain     string
	TargetPort int32
	Protocol   string
}

// ContainerActuator drives local Incus state toward an assignment's
// desired_state. The daemon implements it (create/start/stop/delete + stamp the
// tenant label); the interface keeps internal/cloud free of an Incus dependency
// and lets the reconcile decision be unit-tested with a fake. Each method is
// idempotent — the reconciler may call it for an already-converged container.
type ContainerActuator interface {
	EnsureRunning(ctx context.Context, spec ContainerSpec) error
	EnsureStopped(ctx context.Context, localName string) error
	EnsureDeleted(ctx context.Context, localName string) error
}

// ObservedState is the host-observed assignment state carried in
// ReportContainerStateRequest.state. The wire field is a string owned by the
// cloud contract (actuation_service.proto); these are its allowed values.
type ObservedState string

const (
	ObservedStateActive   ObservedState = "active"
	ObservedStateStopped  ObservedState = "stopped"
	ObservedStateDegraded ObservedState = "degraded"
)

// ErrContainerDegraded is wrapped by EnsureRunning when a container that is
// already running cannot be brought to its desired configuration (e.g. its
// tenant label could not be stamped). The container is left running and the
// reconciler reports it "degraded" rather than "active".
var ErrContainerDegraded = errors.New("container degraded")

// HostCheck is one line of the host's `doctor` self-check — mirrors the
// proto HostCapabilityCheck so callers (the daemon's probe) don't depend on
// generated types.
type HostCheck struct {
	Name   string
	OK     bool
	Detail string
}

// HostSecurityPosture is a measured hardening snapshot, separate from the
// capability self-check. A nil posture means no measurement, not a pass.
type HostSecurityPosture struct {
	Checks     []HostCheck
	MeasuredAt time.Time
}

// HostStatus is the host's self-measured capability profile + `doctor`
// self-check, reported to the cloud so the BYO fleet view goes live.
type HostStatus struct {
	AgentVersion  string
	CPUCores      int32
	TotalRAMMB    int32
	TotalDiskGB   int32
	TotalGPUCount int32
	GPUSpec       string
	// Spare headroom — currently-available, self-measured.
	AvailRAMMB    int32
	AvailDiskGB   int32
	AvailGPUCount int32
	SelfCheckOK   bool
	Checks        []HostCheck
	Posture       *HostSecurityPosture
}

// StatusProbe gathers the host's current capability profile + self-check.
// The daemon implements it (hardware introspection + `containarium doctor`);
// the interface keeps internal/cloud free of those deps and lets the report
// loop be tested with a fake.
type StatusProbe interface {
	Probe(ctx context.Context) (HostStatus, error)
}

// DriverMinter mints a fresh BYOC driver token (an admin JWT signed with this
// host's own jwt.secret). Called by the driver-refresh loop (#557) ~every 20
// days to keep the cloud-stored credential from reaching the 30-day expiry cap.
// Returns the raw JWT string. The function is optional in Deps; nil = no refresh.
type DriverMinter func() (string, error)

// Deps are the daemon-provided collaborators. All optional: nil Policies
// skips network-policy sync, nil Containers skips container reconcile, nil
// Status skips capability reporting. With all nil the client is
// heartbeat-only.
type Deps struct {
	Policies   PolicySink
	Containers ContainerActuator
	Status     StatusProbe
	// Driver, when non-nil, enables autonomous driver-token refresh (#557).
	// The daemon provides this when cloud.yaml has a JWTSecretFile set (i.e.
	// the host enrolled as a BYOC backend with a driver token).
	Driver DriverMinter
	// Sessions, when non-nil, handles ASSIGNMENT_KIND_TERMINATE_USER_SESSIONS
	// assignments (#2522); nil leaves them unhandled.
	Sessions SessionTerminator
}

// SessionTerminator ends every live SSH session a user holds on this host
// without deleting anything. The daemon implements it with the same server
// function `containarium sessions terminate` reaches; the interface keeps
// internal/cloud free of an internal/server import.
type SessionTerminator interface {
	// orgID, when non-empty, limits the walk to boxes owned by that org (#2546).
	TerminateUserSessions(ctx context.Context, userID, orgID string) error
}

// unaryActuation is the subset of the actuation API the client drives over a
// unary transport (heartbeat + capability report). Both the gRPC
// ActuationServiceClient and the REST transport (#722) satisfy it; the
// CallOption args are part of the gRPC signature and ignored by REST.
type unaryActuation interface {
	Heartbeat(context.Context, *cloudv1.HeartbeatRequest, ...grpc.CallOption) (*cloudv1.HeartbeatResponse, error)
	ReportHostStatus(context.Context, *cloudv1.ReportHostStatusRequest, ...grpc.CallOption) (*cloudv1.ReportHostStatusResponse, error)
	GetSSHTrustBundle(context.Context, *cloudv1.GetSSHTrustBundleRequest, ...grpc.CallOption) (*cloudv1.GetSSHTrustBundleResponse, error)
}

// sshAuthorizer is the managed-mode SSH authorization call. It is kept
// separate from unaryActuation because the REST transport does not expose the
// host-bearer gRPC channel used by AuthorizeSSH.
type sshAuthorizer interface {
	AuthorizeSSH(context.Context, *pb.AuthorizeSSHRequest, ...grpc.CallOption) (*pb.AuthorizeSSHResponse, error)
}

// Client is the host-side cloud-actuation client. Slice 3 implements the
// heartbeat; WatchAssignments + the reconciler land in slice 4. The actuation
// proto is vendored (proto/containarium/cloud/v1), so this builds in the default
// OSS binary with no private dependency; it is inert unless the host is enrolled
// (~/.containarium/cloud.yaml present).
type Client struct {
	cfg        *Config
	interval   time.Duration
	sink       PolicySink        // optional; nil = no policy reconcile
	containers ContainerActuator // optional; nil = no container reconcile

	status StatusProbe  // optional; nil = no capability reporting
	driver DriverMinter // optional; nil = no driver-token refresh (#557)

	sessions SessionTerminator // optional; nil = terminate assignments ignored
	// terminated holds the assignment_ids of TERMINATE_USER_SESSIONS
	// assignments already carried out, so the snapshot resent on every batch
	// does not end the user's sessions again. In memory: after a daemon
	// restart a still-live assignment runs once more, which only ends
	// sessions the cloud still wants ended.
	terminatedMu sync.Mutex
	terminated   map[string]bool

	conn *grpc.ClientConn
	// ac handles the unary actuation RPCs (heartbeat + status); it is either the
	// gRPC client or the REST transport (#722). watchAC is the gRPC client used
	// for the WatchAssignments stream — nil in REST mode, where a (push-driven)
	// BYOC host pulls no assignments and the watch loop is not started.
	ac      unaryActuation
	watchAC cloudv1.ActuationServiceClient
	sshAC   sshAuthorizer

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	failures int // consecutive heartbeat failures, for observability

	// sshTrustMu guards the SSH CA trust-bundle cache. Separate from mu
	// (heartbeat bookkeeping) since a caller reading the cache (the
	// gateway's /authorized-keys handler, on the sentinel-facing side) does
	// so on every sentinel poll, independent of heartbeat timing.
	sshTrustMu      sync.Mutex
	sshTrustVersion string    // last version successfully cached; "" = none yet
	sshTrustFile    string    // rendered TrustedUserCAKeys file content for sshTrustVersion
	sshTrustSig     []byte    // the cloud's signature over sshTrustFile; nil = unsigned
	sshTrustKeyID   string    // key id that made sshTrustSig
	sshTrustIssued  time.Time // the cloud's issue time for the signed bundle
}

// New builds a client from a validated config. deps are optional collaborators
// (see Deps) — both nil makes the client heartbeat-only.
func New(cfg *Config, deps Deps) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Client{
		cfg: cfg, interval: defaultHeartbeatInterval,
		sink: deps.Policies, containers: deps.Containers,
		status: deps.Status, driver: deps.Driver, sessions: deps.Sessions,
	}, nil
}

// Start dials the control plane and launches the heartbeat loop. A dial error is
// returned; per-beat errors are logged and retried (a control-plane outage must
// not crash the daemon or stop local containers).
func (c *Client) Start(ctx context.Context) error {
	if isRESTControlPlane(c.cfg.ControlPlane) {
		if err := checkControlPlaneTransport(c.cfg.ControlPlane, c.cfg.Insecure); err != nil {
			return err
		}
		// REST transport (#722): no gRPC dial. WatchAssignments (streaming) is
		// unavailable over REST, so the watch loop is skipped — a BYOC host on a
		// REST-only control plane is push-driven (the cloud drives it via the
		// sentinel peer-proxy) and pulls no assignments.
		c.ac = newRESTActuation(c.cfg.ControlPlane, c.cfg.Token)
	} else {
		conn, err := c.dial()
		if err != nil {
			return fmt.Errorf("cloud: dial control plane %s: %w", c.cfg.ControlPlane, err)
		}
		c.conn = conn
		gc := cloudv1.NewActuationServiceClient(conn)
		c.ac, c.watchAC, c.sshAC = gc, gc, gc
	}
	c.ctx, c.cancel = context.WithCancel(ctx)

	c.wg.Add(1)
	go c.heartbeatLoop()
	wantWatch := c.sink != nil || c.containers != nil
	watch := wantWatch && c.watchAC != nil
	if wantWatch && c.watchAC == nil {
		log.Printf("[cloud] REST transport: assignment-watch disabled (push-driven host; policy/container pull is gRPC-only)")
	}
	if watch {
		c.wg.Add(1)
		go c.watchLoop()
	}
	if c.status != nil {
		c.wg.Add(1)
		go c.statusLoop()
	}
	if c.driver != nil {
		c.wg.Add(1)
		go c.driverRefreshLoop()
	}
	log.Printf("[cloud] actuation client started: host=%s control-plane=%s (heartbeat %s, watch=%v, status=%v, driver-refresh=%v)",
		c.cfg.HostID, c.cfg.ControlPlane, c.interval, watch, c.status != nil, c.driver != nil)
	return nil
}

// AuthorizeSSH forwards a sentinel authorization request over the enrolled
// host-bearer channel. The cloud call is deliberately bounded here so every
// managed-mode caller gets the same fail-closed deadline.
func (c *Client) AuthorizeSSH(ctx context.Context, req *pb.AuthorizeSSHRequest, opts ...grpc.CallOption) (*pb.AuthorizeSSHResponse, error) {
	if c.sshAC == nil {
		return nil, fmt.Errorf("cloud: SSH authorization unavailable (client not started or REST transport)")
	}
	ctx, cancel := context.WithTimeout(c.authContext(ctx), 2*time.Second)
	defer cancel()
	return c.sshAC.AuthorizeSSH(ctx, req, opts...)
}

// Stop ends the loops and closes the connection. Safe to call once after Start.
func (c *Client) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

func (c *Client) dial() (*grpc.ClientConn, error) {
	return dialControlPlane(c.cfg.ControlPlane, c.cfg.Insecure)
}

// dialControlPlane builds a gRPC client connection to the control plane.
// Shared by the running Client and the one-shot Enroll helper.
func dialControlPlane(addr string, insecureTLS bool) (*grpc.ClientConn, error) {
	var creds credentials.TransportCredentials
	if insecureTLS {
		creds = insecure.NewCredentials()
	} else {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
}

// EnrollOptions carries the optional BYOC driver-routing fields of EnrollHost
// (cloud #554). Both empty = a plain enroll (host registered + heartbeating but
// not cloud-drivable).
type EnrollOptions struct {
	// DriverToken is an admin JWT this host minted with its own jwt.secret;
	// the cloud seals + replays it to drive this host through the sentinel
	// peer-proxy.
	DriverToken string
	// OSSBackendID is this host's tunnel/`pool join` spot-id — what the
	// sentinel `/peer/<id>/` proxy keys on.
	OSSBackendID string
	// AdoptForeign acknowledges that this host already runs cloud-managed
	// containers belonging to other organizations, and enrolls it anyway
	// (cloud #1006). Default false: the cloud refuses such a host rather than
	// silently claiming it around the existing residents. The cloud makes and
	// audits the decision — this flag only carries the operator's consent.
	AdoptForeign bool
}

// Enroll redeems a single-use join token against the control plane and
// returns the registered host id plus the durable host bearer to persist.
// One-shot (no running client / host bearer yet — the token authenticates
// itself in the body). Used by `containarium cloud enroll` for the BYO
// self-service flow.
//
// On a FIRST enroll, the returned host id matches the join token's own
// embedded host_id, so the bearer is (coincidentally) the join token itself.
// On a RE-enroll (cloud #572, an existing host row matched by oss_backend_id),
// the cloud updates the EXISTING row's bearer hash but returns that row's own,
// different id — the join token's embedded host_id was only ever a throwaway,
// never itself created as a host row. Persisting the raw join token in that
// case produces a bearer whose embedded host_id resolves to nothing, and
// every subsequent heartbeat/status call permanently 401s. bearerToken is
// therefore always reconstructed as "<returned host id>.<token's secret
// half>" rather than returning the raw joinToken — correct in both cases,
// and a no-op string-rebuild on first enroll.
//
// opts optionally carries the BYOC driver token + backend id (cloud #554) so a
// tunnel-joined host becomes cloud-drivable in the same round-trip.
func Enroll(ctx context.Context, controlPlane, joinToken string, insecureTLS bool, opts EnrollOptions) (hostID, bearerToken string, err error) {
	// REST control plane (#722): redeem over grpc-gateway instead of gRPC.
	if isRESTControlPlane(controlPlane) {
		if err := checkControlPlaneTransport(controlPlane, insecureTLS); err != nil {
			return "", "", err
		}
		return enrollREST(ctx, controlPlane, joinToken, opts)
	}
	conn, err := dialControlPlane(controlPlane, insecureTLS)
	if err != nil {
		return "", "", fmt.Errorf("cloud: dial control plane %s: %w", controlPlane, err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := cloudv1.NewActuationServiceClient(conn).EnrollHost(ctx, &cloudv1.EnrollHostRequest{
		JoinToken:    joinToken,
		DriverToken:  opts.DriverToken,
		OssBackendId: opts.OSSBackendID,
		AdoptForeign: opts.AdoptForeign,
	})
	if err != nil {
		return "", "", fmt.Errorf("cloud: enroll: %w", err)
	}
	return resp.GetHostId(), rebuildBearer(resp.GetHostId(), joinToken), nil
}

// rebuildBearer reconstructs a "<hostID>.<secret>" host bearer from a freshly
// enrolled/re-enrolled host id and the join token presented to redeem it. The
// join token is itself "<throwaway host_id>.<secret>" — only the secret half
// is reused; the durable bearer's host_id is always the id the cloud actually
// returned. Falls back to the raw joinToken if it isn't in the expected
// "<id>.<secret>" shape (defensive; the server would already have rejected a
// malformed token before responding).
func rebuildBearer(hostID, joinToken string) string {
	_, secret, ok := strings.Cut(joinToken, ".")
	if !ok || secret == "" {
		return joinToken
	}
	return hostID + "." + secret
}

// statusLoop reports the host's capability profile + self-check on the same
// cadence as the heartbeat. Best-effort: a failed probe or RPC is logged and
// retried next tick — capability staleness must never crash the daemon.
func (c *Client) statusLoop() {
	defer c.wg.Done()
	t := time.NewTicker(c.interval)
	defer t.Stop()
	c.reportStatusOnce() // immediate first report so the fleet row goes live fast
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			c.reportStatusOnce()
		}
	}
}

func (c *Client) reportStatusOnce() {
	st, err := c.status.Probe(c.ctx)
	if err != nil {
		log.Printf("[cloud] status probe failed: %v", err)
		return
	}
	var posture *cloudv1.HostSecurityPosture
	if st.Posture != nil {
		posture = &cloudv1.HostSecurityPosture{Checks: hostChecksProto(st.Posture.Checks)}
		if !st.Posture.MeasuredAt.IsZero() {
			posture.MeasuredAt = timestamppb.New(st.Posture.MeasuredAt)
		}
	}
	ctx, cancel := context.WithTimeout(c.authContext(c.ctx), 10*time.Second)
	defer cancel()
	if _, err := c.ac.ReportHostStatus(ctx, &cloudv1.ReportHostStatusRequest{
		AgentVersion:  st.AgentVersion,
		CpuCores:      st.CPUCores,
		TotalRamMb:    st.TotalRAMMB,
		TotalDiskGb:   st.TotalDiskGB,
		TotalGpuCount: st.TotalGPUCount,
		GpuSpec:       st.GPUSpec,
		AvailRamMb:    st.AvailRAMMB,
		AvailDiskGb:   st.AvailDiskGB,
		AvailGpuCount: st.AvailGPUCount,
		SelfCheckOk:   st.SelfCheckOK,
		Checks:        hostChecksProto(st.Checks),
		Posture:       posture,
	}); err != nil {
		log.Printf("[cloud] report host status: %v", err)
	}
}

func hostChecksProto(checks []HostCheck) []*cloudv1.HostCapabilityCheck {
	out := make([]*cloudv1.HostCapabilityCheck, 0, len(checks))
	for _, ck := range checks {
		out = append(out, &cloudv1.HostCapabilityCheck{Name: ck.Name, Ok: ck.OK, Detail: ck.Detail})
	}
	return out
}

// driverRefreshLoop re-mints the BYOC driver token on a ~20-day cycle so the
// cloud-stored credential never reaches the 30-day cap (#557). Fires once
// immediately on startup so a freshly-enrolled daemon pushes a token right
// away, then sleeps for driverRefreshInterval between rounds. Best-effort:
// mint/RPC failures are logged and retried on the next cycle — one missed
// refresh leaves ~10 days of runway before the old token expires.
func (c *Client) driverRefreshLoop() {
	defer c.wg.Done()
	c.refreshDriverTokenOnce()
	t := time.NewTicker(driverRefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			c.refreshDriverTokenOnce()
		}
	}
}

func (c *Client) refreshDriverTokenOnce() {
	tok, err := c.driver()
	if err != nil {
		log.Printf("[cloud] driver-token refresh: mint failed: %v", err)
		return
	}
	ctx, cancel := context.WithTimeout(c.authContext(c.ctx), 10*time.Second)
	defer cancel()
	if _, err := c.ac.ReportHostStatus(ctx, &cloudv1.ReportHostStatusRequest{
		DriverToken: tok,
	}); err != nil {
		log.Printf("[cloud] driver-token refresh: push failed: %v", err)
		return
	}
	log.Printf("[cloud] driver-token refreshed (next in %s)", driverRefreshInterval)
}

func (c *Client) heartbeatLoop() {
	defer c.wg.Done()
	t := time.NewTicker(c.interval)
	defer t.Stop()
	c.beat() // immediate first beat so registration shows up without waiting a full interval
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			c.beat()
		}
	}
}

func (c *Client) beat() {
	if err := c.heartbeatOnce(c.ctx); err != nil {
		c.mu.Lock()
		c.failures++
		n := c.failures
		c.mu.Unlock()
		log.Printf("[cloud] heartbeat failed (%d consecutive): %v", n, err)
		return
	}
	c.mu.Lock()
	hadFailures := c.failures > 0
	c.failures = 0
	c.mu.Unlock()
	if hadFailures {
		log.Printf("[cloud] heartbeat recovered")
	}
}

// heartbeatOnce sends a single Heartbeat with the host-bearer metadata.
func (c *Client) heartbeatOnce(ctx context.Context) error {
	hbCtx, cancel := context.WithTimeout(c.authContext(ctx), 10*time.Second)
	defer cancel()
	resp, err := c.ac.Heartbeat(hbCtx, &cloudv1.HeartbeatRequest{})
	if err != nil {
		return err
	}
	c.refreshSSHTrustBundleIfStale(ctx, resp.GetSshTrustVersion())
	return nil
}

// refreshSSHTrustBundleIfStale fetches and caches a new SSH CA trust bundle
// when the heartbeat's advertised version differs from what this client has
// cached (cloud design #1076 Change C, cloud issue #1082 / #1928).
//
// Best-effort and separate from the heartbeat's own error return: a fetch
// failure is logged and retried on the next heartbeat. Failing the heartbeat
// itself over a stale trust bundle would mark a healthy host stale and get
// its containers reassigned — wildly disproportionate to "the CA trust hint
// is a beat behind".
func (c *Client) refreshSSHTrustBundleIfStale(ctx context.Context, wantVersion string) {
	if wantVersion == "" {
		return // this cloud daemon has no SSH CA configured
	}
	c.sshTrustMu.Lock()
	have := c.sshTrustVersion
	c.sshTrustMu.Unlock()
	if have == wantVersion {
		return
	}

	fetchCtx, cancel := context.WithTimeout(c.authContext(ctx), 10*time.Second)
	defer cancel()
	resp, err := c.ac.GetSSHTrustBundle(fetchCtx, &cloudv1.GetSSHTrustBundleRequest{KnownVersion: have})
	if err != nil {
		log.Printf("[cloud] ssh trust bundle fetch failed (keeping version %q): %v", have, err)
		return
	}
	if resp.GetUnchanged() {
		// The version we already had was still current by the time this
		// request reached the server (the heartbeat hint and this fetch
		// raced a rotation) — nothing to install, just record the version.
		c.sshTrustMu.Lock()
		c.sshTrustVersion = resp.GetVersion()
		c.sshTrustMu.Unlock()
		return
	}
	if len(resp.GetCaKeys()) == 0 {
		// Refuse to cache an empty bundle. Mirrors sshca.BuildTrustBundle's
		// own refusal on the cloud side: a host that installed this would
		// trust NOTHING, locking out every certificate-auth user, which is
		// worse than keeping a stale-but-working bundle.
		log.Printf("[cloud] ssh trust bundle fetch returned no CA keys (keeping version %q)", have)
		return
	}

	// A signed bundle is relayed byte-for-byte as the cloud rendered it, so
	// the signature stays valid; an unsigned one is rendered here as before.
	file := resp.GetTrustedUserCaKeysFile()
	var sig []byte
	var issued time.Time
	if file != "" && len(resp.GetSignature()) > 0 {
		sig = resp.GetSignature()
		issued = resp.GetGeneratedAt().AsTime()
	} else {
		file = renderTrustedUserCAKeysFile(resp.GetCaKeys())
	}
	c.sshTrustMu.Lock()
	c.sshTrustFile = file
	c.sshTrustVersion = resp.GetVersion()
	c.sshTrustSig, c.sshTrustKeyID, c.sshTrustIssued = sig, resp.GetSigningKeyId(), issued
	c.sshTrustMu.Unlock()
	log.Printf("[cloud] ssh trust bundle updated: version=%s keys=%d", resp.GetVersion(), len(resp.GetCaKeys()))
}

// SSHTrustedUserCAKeys returns the most recently cached SSH CA trust-bundle
// file content (sshd TrustedUserCAKeys form) and its version. ok is false
// when nothing has been cached yet — either the cloud daemon has no SSH CA
// configured, or this client hasn't completed a heartbeat/fetch cycle yet.
//
// This is how a host relays trust to a sentinel that has no cloud
// credential of its own: the sentinel already pulls this host's
// /authorized-keys on a timer over an existing authenticated channel, and
// the gateway handler for that endpoint reads this accessor to include the
// bundle in its response — see internal/gateway/keys_handler.go.
func (c *Client) SSHTrustedUserCAKeys() (content, version string, ok bool) {
	c.sshTrustMu.Lock()
	defer c.sshTrustMu.Unlock()
	return c.sshTrustFile, c.sshTrustVersion, c.sshTrustVersion != ""
}

// SSHTrustSignature returns the cloud's signature over the bundle
// SSHTrustedUserCAKeys currently returns. ok is false when that bundle is
// unsigned. Relayed verbatim to the sentinel; the host never verifies it.
func (c *Client) SSHTrustSignature() (sig []byte, keyID string, issuedAt time.Time, ok bool) {
	c.sshTrustMu.Lock()
	defer c.sshTrustMu.Unlock()
	return c.sshTrustSig, c.sshTrustKeyID, c.sshTrustIssued, len(c.sshTrustSig) > 0
}

// renderTrustedUserCAKeysFile renders CA keys as sshd's TrustedUserCAKeys
// file expects: one authorized_keys-form key per line. Mirrors the cloud
// repo's sshca.TrustBundle.TrustedUserCAKeysFile() rendering exactly, so a
// host's copy is byte-identical to what the cloud itself would write.
func renderTrustedUserCAKeysFile(keys []*cloudv1.SSHCAKey) string {
	var sb strings.Builder
	for _, k := range keys {
		state := "retired"
		if k.GetActive() {
			state = "active"
		}
		// The comment is for an operator reading the file on a host; sshd
		// ignores it. Seeing WHICH key is which during a rotation is the
		// difference between a two-minute check and an incident.
		fmt.Fprintf(&sb, "# kid=%s (%s)\n%s\n", k.GetKeyId(), state, strings.TrimSpace(k.GetPublicKey()))
	}
	return sb.String()
}

// authContext attaches the host bearer the cloud interceptor authenticates on.
func (c *Client) authContext(ctx context.Context) context.Context {
	return metadata.AppendToOutgoingContext(ctx, hostBearerMetadataKey, c.cfg.Token)
}

// watchBackoff is the reconnect schedule for the WatchAssignments stream:
// exponential with a 60s cap. Jitter is omitted (single host per process; no
// thundering herd to spread).
var watchBackoff = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 60 * time.Second}

// watchLoop opens the WatchAssignments server stream and reconciles each batch,
// reconnecting with capped exponential backoff on any stream error. Runs until
// the client context is cancelled.
func (c *Client) watchLoop() {
	defer c.wg.Done()
	attempt := 0
	for {
		if c.ctx.Err() != nil {
			return
		}
		err := c.watchOnce() //nolint:staticcheck // SA4023 (related information): see the check in watchLoop
		if c.ctx.Err() != nil {
			return
		}
		// Stream ended (error or clean EOF) — back off, then re-open. A fresh
		// WatchAssignments resends the full snapshot, so the reconcile is
		// self-correcting; we never lose state by reconnecting.
		d := watchBackoff[attempt]
		if attempt < len(watchBackoff)-1 {
			attempt++
		}
		if err != nil { //nolint:staticcheck // SA4023: watchOnce only returns on a stream error today; keep the check if that changes
			log.Printf("[cloud] watch stream ended (%v); reconnecting in %s", err, d)
		}
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(d):
		}
	}
}

// watchOnce opens one stream and reconciles batches until it errors. On the
// first successful batch it resets nothing — the caller's backoff index resets
// only via a successful reconnect cycle (kept simple: any return re-enters the
// loop). Returns the stream error (nil on a clean server close).
func (c *Client) watchOnce() error { //nolint:staticcheck // SA4023 (related information): see the check in watchLoop
	stream, err := c.watchAC.WatchAssignments(c.authContext(c.ctx), &cloudv1.WatchAssignmentsRequest{})
	if err != nil {
		return err
	}
	for {
		batch, err := stream.Recv()
		if err != nil {
			return err
		}
		c.reconcile(batch)
	}
}

// reconcile applies one batch: (1) converge per-org network policies into the
// sink (the #315 cloud-extension loop), then (2) reconcile each assignment's
// container toward its desired_state (or carry out its other kind).
func (c *Client) reconcile(batch *cloudv1.AssignmentBatch) {
	if c.sink != nil {
		if err := c.sink.SyncNetworkPolicies(c.ctx, batch.GetNetworkPolicies()); err != nil {
			log.Printf("[cloud] sync network policies: %v", err)
		}
	}
	live := make(map[string]bool, len(batch.GetAssignments()))
	for _, a := range batch.GetAssignments() {
		live[a.GetAssignmentId()] = true
		c.reconcileAssignment(a)
	}
	// The batch is the full live set: forget terminations the cloud has
	// released, so the record stays bounded.
	c.terminatedMu.Lock()
	for id := range c.terminated {
		if !live[id] {
			delete(c.terminated, id)
		}
	}
	c.terminatedMu.Unlock()
}

// reconcileAssignment dispatches on the assignment's kind. A container
// assignment (kind UNSPECIFIED or CONTAINER) drives one container toward its
// desired_state and reports the observed state back. The reconcile is
// idempotent (the actuator no-ops a converged container), so re-sent
// snapshots are safe.
func (c *Client) reconcileAssignment(a *cloudv1.Assignment) {
	if a.GetKind() == cloudv1.AssignmentKind_ASSIGNMENT_KIND_TERMINATE_USER_SESSIONS {
		c.reconcileTermination(a)
		return
	}
	if c.containers == nil {
		return
	}
	name := localContainerName(a.GetContainerId())
	switch a.GetDesiredState() {
	case "running":
		routes := make([]RouteSpec, 0, len(a.GetRoutes()))
		for _, r := range a.GetRoutes() {
			routes = append(routes, RouteSpec{Domain: r.GetDomain(), TargetPort: r.GetTargetPort(), Protocol: r.GetProtocol()})
		}
		if err := c.containers.EnsureRunning(c.ctx, ContainerSpec{
			LocalName: name, OrgID: a.GetOrgId(), Image: a.GetImage(),
			RAMMB: a.GetRamMb(), DiskGB: a.GetDiskGb(), GPUCount: a.GetGpuCount(),
			SecretEnv: a.GetSecretEnv(), Routes: routes,
		}); err != nil {
			log.Printf("[cloud] ensure running %s: %v", name, err)
			if errors.Is(err, ErrContainerDegraded) {
				c.report(a.GetContainerId(), ObservedStateDegraded)
			}
			return // leave the cloud's observed state stale; next snapshot retries
		}
		c.report(a.GetContainerId(), ObservedStateActive)
	case "stopped":
		if err := c.containers.EnsureStopped(c.ctx, name); err != nil {
			log.Printf("[cloud] ensure stopped %s: %v", name, err)
			return
		}
		c.report(a.GetContainerId(), ObservedStateStopped)
	case "deleted":
		if err := c.containers.EnsureDeleted(c.ctx, name); err != nil {
			log.Printf("[cloud] ensure deleted %s: %v", name, err)
		}
		// No state report — the cloud releases the assignment once the host
		// stops reporting it (there is no "deleted" observed-state value).
	default:
		// Unknown / empty desired_state — leave it alone (informational only).
	}
}

// reconcileTermination ends every live SSH session of a.user_id on this host
// (the deactivation fan-out of docs/architecture/ssh-live-authorization.md).
// It runs once per assignment_id: a replay of a carried-out assignment is a
// no-op reported as success. A failure is not recorded, so the next
// delivery retries. An assignment without an id cannot be deduplicated and
// runs on every delivery; ending sessions again is harmless.
//
// A user_id the host cannot map to a local login (ErrUserNotMapped, #2602)
// is logged at warn with the assignment id and counted as its own outcome,
// never as a walk that found no sessions. It is recorded as handled: a
// retry cannot map it later, since a deactivated user cannot log in again.
func (c *Client) reconcileTermination(a *cloudv1.Assignment) terminationOutcome {
	if c.sessions == nil {
		return terminationIgnored
	}
	id, user, org := a.GetAssignmentId(), a.GetUserId(), a.GetOrgId()
	if user == "" {
		log.Printf("[cloud] terminate-sessions assignment %q has no user_id; ignored", id)
		return terminationIgnored
	}
	if id != "" && c.terminationDone(id) {
		return terminationReplayed // already carried out
	}
	outcome := terminationEnded
	if err := c.sessions.TerminateUserSessions(c.ctx, user, org); errors.Is(err, ErrUserNotMapped) {
		log.Printf("[cloud] WARN terminate-sessions assignment %s: %v; no sessions ended", id, err)
		outcome = terminationUnmapped
	} else if err != nil {
		log.Printf("[cloud] terminate sessions for %q (assignment %s): %v", user, id, err)
		recordTerminationOutcome(c.ctx, terminationFailed)
		return terminationFailed
	}
	if id != "" {
		c.terminatedMu.Lock()
		if c.terminated == nil {
			c.terminated = map[string]bool{}
		}
		c.terminated[id] = true
		c.terminatedMu.Unlock()
	}
	recordTerminationOutcome(c.ctx, outcome)
	if outcome == terminationEnded {
		log.Printf("[cloud] terminated sessions for %q (assignment %s)", user, id)
	}
	return outcome
}

func (c *Client) terminationDone(id string) bool {
	c.terminatedMu.Lock()
	defer c.terminatedMu.Unlock()
	return c.terminated[id]
}

// report sends observed container state back to the cloud (best-effort). Part
// of the pull/reconcile path, so it only runs in gRPC mode (the REST transport
// runs no watch loop); watchAC is nil otherwise.
func (c *Client) report(containerID string, state ObservedState) {
	if c.watchAC == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.authContext(c.ctx), 10*time.Second)
	defer cancel()
	if _, err := c.watchAC.ReportContainerState(ctx, &cloudv1.ReportContainerStateRequest{
		ContainerId: containerID, State: string(state),
	}); err != nil {
		log.Printf("[cloud] report state %s=%s: %v", containerID, state, err)
	}
}

// localContainerName maps a cloud container UUID to the host-local Incus name.
// The cld- prefix keeps cloud-assigned containers from colliding with
// operator-managed <tenant>-container names. Best-effort short form; the cloud
// container_id is the durable key carried in ReportContainerState.
func localContainerName(containerID string) string {
	short := strings.ReplaceAll(containerID, "-", "")
	if len(short) > 12 {
		short = short[:12]
	}
	if short == "" {
		short = "unknown"
	}
	return "cld-" + short
}
