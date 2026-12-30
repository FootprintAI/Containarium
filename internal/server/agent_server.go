package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/agentengine"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/coderun/engine"
	"github.com/footprintai/containarium/internal/modelgateway"
	"github.com/footprintai/containarium/internal/netpolicy"
	"github.com/footprintai/containarium/internal/runlease"
	"github.com/footprintai/containarium/internal/tracker"
	boxlxc "github.com/footprintai/containarium/pkg/core/box/lxc"
	// Aliased: this file's RunAgentSkill/provisionSkillBox already use
	// "container" as a local variable name (the *pb.Container being built).
	containerpkg "github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/skills"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/footprintai/containarium/pkg/version"
)

// agentBoxPrefix is the box/tenant name prefix RunAgentSkill assigns to a
// skill's box (agent-<skill-id>). The minted in-box JWT carries this as its
// subject, so a call originating from an agent box authenticates as
// agent-<skill-id> — which is how SendAgentTask recovers the real caller.
const agentBoxPrefix = "agent-"

// agentTokenTTL bounds the lifetime of the JWT minted for a skill's in-box
// agent loop. Short by design: a skill run is a bounded task, not a session.
const agentTokenTTL = 30 * time.Minute

// agentSeedRoot and agentWorkspaceRoot are the fixed parents of every run's
// own seed directory and (when it fetches a repo, #1859) workspace inside the
// box. Per-run (#1860): before this, every run of a skill shared one seed
// directory at the box level, so two concurrent runs of the same skill — or a
// crew member / queue worker sharing the box with a one-off run — collided on
// each other's prompt, token, and (once #1859 landed) checkout. seedDirFor and
// workspaceDirFor turn a run id, already validated by resolveRunID as a
// single safe path segment, into that run's own directory under these roots.
// The in-box agent loop (the agent-runtime image's job) reads its seed from
// AGENT_SEED_DIR, set to seedDirFor's result at launch.
const (
	agentSeedRoot      = "/etc/containarium/agent/runs"
	agentWorkspaceRoot = "/workspace/runs"
)

// seedDirFor returns the per-run seed directory for runID.
func seedDirFor(runID string) string { return agentSeedRoot + "/" + runID }

// workspaceDirFor returns the per-run workspace directory for runID.
func workspaceDirFor(runID string) string { return agentWorkspaceRoot + "/" + runID }

// workspaceSeed is the Go side of the daemon<->runtime workspace contract
// (design doc §5, coding-skill-on-a-repo, cloud repo). Written as
// <seed>/workspace.json whenever a run fetched a git source, so the in-box
// runtime can bind its file tools to the checkout (AGENTBOX_ROOT) and cite
// the commit it is working from, without re-deriving either from the run id.
type workspaceSeed struct {
	Path      string `json:"path"`
	GitSource string `json:"git_source"`
	GitRef    string `json:"git_ref"`
	GitCommit string `json:"git_commit"`
}

// workspacePromptNote is appended to the run's system prompt when a checkout
// exists. The in-box runtime does not read workspace.json yet, so its file
// tools root at the box user's HOME and the agent burns tool calls hunting for
// a repository the daemon already cloned (#2512).
func workspacePromptNote(seed workspaceSeed) string {
	note := "\n\nYour repository checkout is at " + seed.Path
	if seed.GitCommit != "" {
		note += " (commit " + seed.GitCommit + ")"
	}
	return note + ". Relative paths in the task are relative to that directory; " +
		"use absolute paths under it with the file tools, and do not search for the repository."
}

// buildWorkspaceSeedScript writes seed as JSON into seedDir/workspace.json,
// and appends workspacePromptNote to seedDir/system_prompt.txt.
// Mirrors buildAgentSeedScript's shape (mkdir -p, single-quoted printf) since
// every field here — a caller-supplied repo URL and ref included — needs the
// same shell-injection guard that function already carries.
func buildWorkspaceSeedScript(seedDir string, seed workspaceSeed) string {
	raw, err := json.Marshal(seed)
	if err != nil {
		// workspaceSeed has no field that can fail to marshal (four plain
		// strings) — reachable only if that ever changes, and a marshal
		// failure here must not crash the run: a workspace.json write is a
		// nicety for a future runtime, not a correctness requirement for the
		// fetch that already succeeded.
		raw = []byte(`{}`)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "mkdir -p %s\n", seedDir)
	fmt.Fprintf(&b, "printf '%%s' %s > %s/workspace.json\n", shellSingleQuote(string(raw)), seedDir)
	if seed.Path != "" {
		fmt.Fprintf(&b, "printf '%%s' %s >> %s/system_prompt.txt\n", shellSingleQuote(workspacePromptNote(seed)), seedDir)
	}
	return b.String()
}

// Run-lease reasons, recorded on every revocation and in the end audit row so
// an operator reading jwt_revocations can tell a normal run exit from a run
// that never got off the ground.
const (
	runExitReason         = "run_exit"
	provisionFailedReason = "provision_failed"
	// dispatchSweepReason: the tracker dispatcher's sweep ended the run's
	// lease because it outlived the connection's run timeout (#2026).
	dispatchSweepReason = "dispatch_sweep"
	// dispatchEndedBeforeLaunchReason: the run finished provisioning after
	// its dispatch row had already been failed (the sweep timed it out
	// mid-provision), so it was torn down before its agent launched.
	dispatchEndedBeforeLaunchReason = "dispatch_ended_before_launch"
)

// endRunLeaseCeiling is the design's 6s cap on the REVOCATION half of ending a
// lease: runlease.End derives each credential's 2s revoke context from the one
// endRunLease passes in, so this bounds them together.
//
// It is NOT a bound on runlease.End as a whole, and the arithmetic is worth
// stating exactly because it is easy to assume otherwise. runlease.wipeSeed
// and (#1860) runlease's directory removal each take no context at all —
// they enforce their own 3s with a bare timer apiece — so the true worst case
// is 2s + 2s + 3s + 3s = 10s, and with two credentials the 4s of revokes
// never reach this 6s cap in the first place.
//
// That the wipe/removal steps do not derive from this deadline is the
// property that keeps it safe: slow revokes can never truncate them, so the
// seed files (and, once fetched, the workspace) still leave the box. Anyone
// making wipeSeed or the directory removal context-aware must raise this
// ceiling (or give that step its own budget) in the same change — otherwise
// slow revokes would silently cut a later step short and leave a readable
// `token` / `gateway.env` — or a fetched repo — behind in a box that is
// reused across runs.
const endRunLeaseCeiling = 6 * time.Second

// auditWriteBudget bounds one run-lease audit write.
//
// It has to exist separately from endRunLeaseCeiling: audit.Store.Log opens a
// transaction and takes a GLOBAL pg_advisory_xact_lock with no timeout of its
// own, deliberately serialising every audit appender against every other. The
// run-lease rows are written on a context detached from the caller's, so
// without a deadline here a reachable-but-wedged Postgres — or plain contention
// from another long audit transaction — would block RunAgentSkill inside its
// own deferred cleanup for as long as the database took. A dropped audit row is
// recoverable; a hung RPC is not.
const auditWriteBudget = 3 * time.Second

// runIDPattern is the accepted shape of a caller-supplied run id. Deliberately
// narrow: a run id is caller data that lands in JWT claims and audit rows, so
// it gets a character class with no shell, SQL, or JSON significance. It is
// never interpolated into a shell command.
var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// resolveRunID validates a caller-supplied run id or generates one. Empty
// means "the daemon picks"; anything else must match runIDPattern. "." and
// ".." both match that character class but are rejected explicitly (#1860):
// a run id becomes the single trailing path segment of the run's seed dir
// and workspace (seedDirFor/workspaceDirFor), and either value would resolve
// to the root itself rather than a per-run directory under it.
func resolveRunID(raw string) (string, error) {
	if raw == "" {
		return uuid.NewString(), nil
	}
	if raw == "." || raw == ".." {
		return "", status.Errorf(codes.InvalidArgument, "run_id must not be %q", raw)
	}
	if !runIDPattern.MatchString(raw) {
		return "", status.Errorf(codes.InvalidArgument,
			"run_id must match %s (1-128 chars of letters, digits, dot, underscore, hyphen)", runIDPattern.String())
	}
	return raw, nil
}

// AgentSkillServer implements the gRPC AgentSkillService (Phase 0:
// agent-as-a-box). It is pure orchestration: RunAgentSkill resolves a skill
// from the catalog, provisions its box by reusing RecipeServer.deploy, mints a
// JWT scoped to exactly the skill's allowed_scopes, and seeds the box. The
// in-box agent loop that consumes the seed and produces an artifact is the
// agent-runtime image's responsibility and is intentionally out of scope for
// Phase 0 (artifact_json is returned empty until that lands).
type AgentSkillServer struct {
	graphPeers sync.Map // child run id -> immutable graphPeerSet
	crewPeers  sync.Map // live crew run id -> *crewPeerSet
	// gatewayCalls is the model gateway's per-run call log (run_log.go); nil
	// returns no calls.
	gatewayCalls gatewayCallReader
	pb.UnimplementedAgentSkillServiceServer
	catalog   *skills.Manager
	recipes   *RecipeServer        // box provisioning (reuses CreateContainer/exec/expose)
	tokens    *auth.TokenManager   // mints the skill's scoped in-box token
	netpolicy *NetworkPolicyServer // compiles allowed_peers into a per-box egress policy (Phase 2)
	audit     auditLogger          // records A2A hops and run leases; set once the pool is ready
	gateway   *gatewayProvisioning // model-gateway provisioning (#674); nil ⇒ boxes run in direct mode
	queue     AgentTaskQueue       // pull-based run queue (#674) — Enqueue/Lease/Complete
	// revocations kills a run's credentials when the run ends (#1817). nil on a
	// daemon without Postgres: runs still complete and seed files are still
	// wiped, but the credentials live to their expiry and each run says so in
	// the log. Read only through loadRevocations: after a degraded start the
	// store is swapped in while runs end (#3328).
	revocations atomic.Pointer[revokerRef]
	// runs is the in-memory registry of currently-live runs (#1922) —
	// nil until dual_server.go wires the same instance into both this
	// server and ContainerServer via SetRunRegistry. Registration is
	// nil-guarded at each call site rather than inside Registry itself,
	// matching this file's existing convention for audit/revocations.
	runs *runlease.Registry
	// dispatched tracks the tracker-dispatched runs this daemon holds
	// (#2026), from StartRun until their end has been reported, so the
	// dispatcher's sweep can tell a live run from a lost one and end a
	// timed-out run's lease exactly once. Zero value is ready to use.
	dispatched dispatchedRuns
	// platformMCPPort is the daemon HTTP port an in-box platform MCP dials
	// (#1922 D4). Zero (the default, and every daemon that hasn't wired it)
	// means no run is given tracker tools: platformMCPSeedScript refuses to
	// write a URL it cannot make usable.
	platformMCPPort int
	// trackerConnections validates a caller-supplied
	// RunAgentSkillRequest.tracker_connection against the caller's own
	// tenant before it's minted into the run's JWT (#1922 step 6, design
	// note decision D3). Nil on a daemon without the tracker store wired
	// (--standalone, or Postgres unavailable): a request naming a
	// tracker_connection then fails closed rather than minting an
	// unvalidated claim — see RunAgentSkill. Read through
	// loadTrackerConnections: the tracker store's late install (#3329)
	// sets it while RPCs are served.
	trackerConnectionsRef liveValue[trackerConnectionChecker]
	// lineageReservationsRef sweeps a run's leftover fan-out reservations
	// when its lease ends (#2062). Nil on a daemon without the tracker
	// store wired: there is nothing to sweep. Read through
	// loadLineageReservations, for the same reason.
	lineageReservationsRef liveValue[lineageReservationReleaser]
	// Run journal read path (#2096). runIndex remembers each run's member
	// skills for TailRunLog; crewRunMembers resolves a crew run from its
	// durable record (wired by NewCrewServer); execScript is a test seam over
	// the container manager; runLogPoll overrides the follow poll interval;
	// journalRetention is how long a run's journal is kept on a member box.
	//
	// recordSkillRun and reapSkillRun (#2122) extend the same durable-record
	// path to a standalone skill run: recordSkillRun is called once a skill
	// run's box is provisioned, reapSkillRun once its journal directory is
	// reaped, both wired by NewCrewServer onto the same store crewRunMembers
	// already reads from.
	runIndex       runMemberIndex
	crewRunMembers crewRunMembersFunc
	recordSkillRun recordSkillRunFunc
	// skillRunBox reads the box back from that record (#4598); crewRunBox
	// reads a crew member's box from the crew run's record (#4672).
	skillRunBox  skillRunBoxFunc
	crewRunBox   crewRunBoxFunc
	reapSkillRun reapSkillRunFunc
	execScript   boxScriptFunc
	runLogPoll   time.Duration
	// boxList overrides the container listing runBox searches for an owner's
	// box; nil lists the container manager's boxes.
	boxList          func() ([]incus.ContainerInfo, error)
	journalRetention time.Duration

	// boxOps overrides the container manager for a run's seed, git fetch,
	// workspace seed and lease wipe (#2161). Nil in production; see
	// agentBoxOps.
	boxOps agentBoxOps
	// inBoxOps overrides the container manager for the in-box agent-runtime
	// exec and the artifact.json read. Nil in production; see inBoxRunner.
	inBoxOps inBoxRunner
	// serveReadyTimeout and serveReadyInterval bound how long startServeMode
	// waits for a member's A2A endpoint to answer after launching it (#2936).
	// Zero means serveReadyTimeoutDefault / serveReadyIntervalDefault; tests set
	// them to milliseconds.
	serveReadyTimeout  time.Duration
	serveReadyInterval time.Duration
}

// inBoxRunner is the part of *container.Manager runInBoxAgentResult goes
// through: the agent-runtime exec (a non-zero exit reported as data, so a
// missing runtime is told apart from a failed run) and the artifact read.
type inBoxRunner interface {
	ExecWithExitCode(container string, cmd []string) (stdout, stderr string, exitCode int, err error)
	ReadFile(container, path string) ([]byte, error)
}

var _ inBoxRunner = (*containerpkg.Manager)(nil)

// agentBoxOps is the part of *container.Manager that provisionSkillBoxWith's
// seed / git-fetch / workspace steps and the run-lease wipe go through.
// *container.Manager satisfies it. It exists as a test seam, like execScript
// for TailRunLog: (*container.Manager).Exec only works against a real incus
// client, so without it no unit test gets past the seed to the fetch.
type agentBoxOps interface {
	Exec(container string, cmd []string) error
	FetchGitSource(container string, spec containerpkg.GitSourceSpec) (string, error)
}

var _ agentBoxOps = (*containerpkg.Manager)(nil)

// agentBox returns the boxOps override, else the container manager.
func (s *AgentSkillServer) agentBox() agentBoxOps {
	if s.boxOps != nil {
		return s.boxOps
	}
	return s.recipes.containers.manager
}

// trackerConnectionChecker is the one method of *tracker.Store
// RunAgentSkill needs, narrowed the same way auditLogger narrows
// *audit.Store — so the tenant-ownership check is testable without a
// real Postgres-backed tracker.Store. *tracker.Store satisfies this
// directly.
type trackerConnectionChecker interface {
	Get(ctx context.Context, username, name string) (*tracker.Connection, error)
}

// SetRunRegistry wires the shared in-memory run registry (#1922) — the
// SAME instance dual_server.go also gives to ContainerServer, so a
// tracker write RPC can resolve run_id -> skill/model and ask "is this
// run still live" for a run this server created.
func (s *AgentSkillServer) SetRunRegistry(r *runlease.Registry) {
	s.runs = r
}

// SetPlatformMCPPort wires the daemon HTTP port an in-box platform MCP dials
// (#1922 D4). Called from dual_server.go with the same port the model gateway
// uses; the host half is resolved in-box from the default route.
func (s *AgentSkillServer) SetPlatformMCPPort(port int) {
	s.platformMCPPort = port
}

// SetTrackerConnections wires the tracker-connections store (#1922 step
// 6) so RunAgentSkill can validate a tracker_connection request field
// against the caller's own tenant before minting it into the run's JWT.
// Nil (the default) makes any request naming a tracker_connection fail
// closed with FailedPrecondition.
func (s *AgentSkillServer) SetTrackerConnections(c trackerConnectionChecker) {
	s.trackerConnectionsRef.store(c)
}

// loadTrackerConnections returns the current connection checker, nil
// until one is wired.
func (s *AgentSkillServer) loadTrackerConnections() trackerConnectionChecker {
	return s.trackerConnectionsRef.load()
}

// lineageReservationReleaser is the one method of *tracker.Store
// endRunLease needs (#2062), narrowed like trackerConnectionChecker.
type lineageReservationReleaser interface {
	ReleaseRunReservations(ctx context.Context, username, runID string) (int64, error)
}

// SetLineageReservations wires the tracker store so a run's leftover
// fan-out reservations are swept when its lease ends (#2062). Nil (the
// default) leaves them in place. As with SetRevocationStore, the caller
// must pass a true nil, not a nil *tracker.Store.
func (s *AgentSkillServer) SetLineageReservations(r lineageReservationReleaser) {
	s.lineageReservationsRef.store(r)
}

// loadLineageReservations returns the current reservation releaser, nil
// until one is wired.
func (s *AgentSkillServer) loadLineageReservations() lineageReservationReleaser {
	return s.lineageReservationsRef.load()
}

// auditLogger is the one method of *audit.Store this server uses. Narrowed to
// an interface so what actually lands in audit_logs — the action, the resource
// type, the run id column — is assertable in a unit test; *audit.Store itself
// needs a live Postgres pool, which is why the A2A hop path was only ever
// smoke-tested.
type auditLogger interface {
	Log(ctx context.Context, entry *audit.AuditEntry) error
}

// SetAuditStore wires the audit store once the Postgres pool exists (it isn't
// available at construction). A2A hop and run-lease logging no-op until then.
//
// The nil check is load-bearing now that the field is an interface: a nil
// *audit.Store assigned straight into it would arrive as a non-nil interface
// holding a nil pointer, and the `s.audit == nil` guards below would stop
// firing. Same hazard as SetRevocationStore, but caught here because this
// setter takes the concrete type.
func (s *AgentSkillServer) SetAuditStore(store *audit.Store) {
	if store == nil {
		s.audit = nil
		return
	}
	s.audit = store
}

// SetRevocationStore wires the jti revocation store so a run's credentials can
// be killed when the run ends (#1817), mirroring SetAuditStore: it isn't
// available at construction, and revocation no-ops until it is.
//
// The CALLER must pass a true nil when it has no store. A nil
// *auth.PgRevocationStore handed in here arrives as a NON-nil interface holding
// a nil pointer, which no `== nil` check in this package or in runlease can
// see, and the first revoke of the first run then dereferences nil.
// dual_server.go does that nil check at the one place the concrete pointer
// exists.
func (s *AgentSkillServer) SetRevocationStore(store auth.RevocationStore) {
	s.revocations.Store(&revokerRef{r: store})
}

type revokerRef struct{ r runlease.Revoker }

// loadRevocations is the one read of the run-lease revocation store; a true
// nil when none is set.
func (s *AgentSkillServer) loadRevocations() runlease.Revoker {
	if ref := s.revocations.Load(); ref != nil {
		return ref.r
	}
	return nil
}

// SetGatewayProvisioning enables model-gateway provisioning for skill boxes:
// each provisioned box gets a per-skill gateway token + the SDK base-URL env so
// its model calls route through the daemon-served gateway (key custody +
// metering). Wired from dual_server when a provider key is configured; nil-safe
// (no call ⇒ direct mode).
//
// defaultProvider is what an UNSPECIFIED-engine skill resolves to (today's
// gatewayPrimaryProvider(keys)); httpPort the daemon HTTP port the box dials;
// secret the shared jwt secret; hostIP the bridge gateway IP the box reaches
// the gateway/daemon/DNS on (used to pin skill-box egress to the gateway,
// #674 inc 4; empty disables pinning).
//
// globalProviders and keyResolver (#2222) are agentengine.Resolve's view of
// which providers are ready: globalProviders is the set the daemon holds an
// env/global key for (keys from dual_server's gatewayRegistryFromEnv, not the
// key values themselves); keyResolver checks a per-owner key when a provider
// isn't in that set — nil when the daemon has no secrets store (no Postgres),
// which just means only globalProviders can make a provider ready.
//
// models (#2229) is the real gateway's ListModels, for validating a named-
// engine skill's pinned model against what the resolved provider actually
// serves before minting its token. nil is a legitimate value (direct mode,
// or a caller not wired for this check) — provisionSkillBoxWith treats a nil
// models the same as "can't check", never as a refusal.
// SetNoGlobalKeyFallback mirrors the gateway's DisableGlobalKeyFallback into
// engine readiness, so a run whose owner has no key is refused up front rather
// than admitted on a daemon-global key the gateway will not spend. Call after
// SetGatewayProvisioning; a no-op in direct mode.
func (s *AgentSkillServer) SetNoGlobalKeyFallback(on bool) {
	if s.gateway != nil {
		s.gateway.engines.NoGlobalFallback = on
	}
}

func (s *AgentSkillServer) SetGatewayProvisioning(defaultProvider string, httpPort int, secret []byte, hostIP string, globalProviders map[string]bool, keyResolver modelgateway.KeyResolver, models modelLister) {
	g := &gatewayProvisioning{
		engines: agentengine.Gateway{
			DefaultProvider: defaultProvider,
			GlobalProviders: globalProviders,
			Keys:            keyResolver,
		},
		httpPort: httpPort,
		secret:   secret,
		models:   models,
	}
	if hostIP = strings.TrimSpace(hostIP); hostIP != "" {
		g.egressCIDR = hostIP + "/32"
	}
	s.gateway = g
}

// NewAgentSkillServer wires the agent-skill service to the recipe server (for
// box provisioning), the token manager (for minting scoped in-box tokens), and
// the network policy server (to compile allowed_peers into a per-box egress
// policy at launch). netpolicy may be nil — policy compilation then no-ops.
func NewAgentSkillServer(recipes *RecipeServer, tokens *auth.TokenManager, netpolicy *NetworkPolicyServer) *AgentSkillServer {
	return &AgentSkillServer{
		catalog:   skills.GetDefault(),
		recipes:   recipes,
		tokens:    tokens,
		netpolicy: netpolicy,
		queue:     NewMemAgentTaskQueue(),
	}
}

// ListAgentSkills returns all built-in skills.
func (s *AgentSkillServer) ListAgentSkills(ctx context.Context, _ *pb.ListAgentSkillsRequest) (*pb.ListAgentSkillsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRead); err != nil {
		return nil, err
	}
	return &pb.ListAgentSkillsResponse{Skills: s.catalog.List()}, nil
}

// GetAgentSkill returns a single skill by ID.
func (s *AgentSkillServer) GetAgentSkill(ctx context.Context, req *pb.GetAgentSkillRequest) (*pb.GetAgentSkillResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRead); err != nil {
		return nil, err
	}
	if req.Id == "" {
		return nil, status.Error(codes.InvalidArgument, "id is required")
	}
	skill, err := s.catalog.Get(req.Id)
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	return &pb.GetAgentSkillResponse{Skill: skill}, nil
}

// ProvisionSkillBox creates or reuses a skill's deterministic box
// (agent-<skill_id>) WITHOUT running it: no token is minted, nothing is
// seeded, and the model is never called (#2272). RunAgentSkill/RunCrew are
// otherwise the ONLY path that creates this box, and both require an
// inference credential just to get that far — so a human could never get a
// box provisioned ahead of time to sign in to its coding agent. This RPC is
// the create-or-reuse step on its own, same gate as RunAgentSkill
// (agents:run) since it still creates/starts a container under the tenant.
func (s *AgentSkillServer) ProvisionSkillBox(ctx context.Context, req *pb.ProvisionSkillBoxRequest) (*pb.ProvisionSkillBoxResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRun); err != nil {
		return nil, err
	}
	if req.GetSkillId() == "" {
		return nil, status.Error(codes.InvalidArgument, "skill_id is required")
	}
	skill, err := s.catalog.Get(req.GetSkillId())
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	_, box, fresh, err := s.provisionBoxOnly(ctx, skill, req.GetBackendId(), req.GetPool(), "")
	if err != nil {
		return nil, err
	}
	return &pb.ProvisionSkillBoxResponse{Container: box, FreshlyProvisioned: fresh}, nil
}

// codeEngineFor maps a skill's AgentEngine to the internal/coderun/engine
// Name whose CredentialStatusScript probes it. AGENT_ENGINE_UNSPECIFIED
// resolves to Claude — the only engine the "coding-agent" recipe installs
// today. AGENT_ENGINE_CODEX/GEMINI have no probe yet (#2273 adds Codex's);
// ok=false rather than a guess.
func codeEngineFor(e pb.AgentEngine) (name engine.Name, resolved pb.AgentEngine, ok bool) {
	switch e {
	case pb.AgentEngine_AGENT_ENGINE_UNSPECIFIED, pb.AgentEngine_AGENT_ENGINE_CLAUDE:
		return engine.NameClaude, pb.AgentEngine_AGENT_ENGINE_CLAUDE, true
	default:
		return "", e, false
	}
}

// codeCredentialSourcePB converts the engine package's credential-status
// answer to the wire enum. Never reached with an unrecognized value: the
// caller already validated src via engine.ParseCredentialStatusSource.
func codeCredentialSourcePB(src engine.CredentialStatusSource) pb.CodeCredentialSource {
	switch src {
	case engine.CredentialStatusInteractive:
		return pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_INTERACTIVE
	case engine.CredentialStatusAPIKey:
		return pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_API_KEY
	case engine.CredentialStatusNone:
		return pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_NONE
	case engine.CredentialStatusExpired:
		return pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_EXPIRED
	default:
		return pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_UNSPECIFIED
	}
}

// GetSkillBoxCredentialStatus reports whether a skill's already-provisioned
// box has a credential its configured coding engine would use to sign in —
// NAMES ONLY, never a value (#2272, mirroring #2030's `code install` verify
// posture). Every check the rendered probe runs is a file's existence or an
// env var's name; this method never reads, logs, or transmits a credential
// at any layer, box to daemon to caller. Read-only: agents:read, the same
// gate ListAgentEngines uses for its own readiness report.
func (s *AgentSkillServer) GetSkillBoxCredentialStatus(ctx context.Context, req *pb.GetSkillBoxCredentialStatusRequest) (*pb.GetSkillBoxCredentialStatusResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRead); err != nil {
		return nil, err
	}
	if req.GetSkillId() == "" {
		return nil, status.Error(codes.InvalidArgument, "skill_id is required")
	}
	skill, err := s.catalog.Get(req.GetSkillId())
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}

	name := "agent-" + skill.Id
	if err := auth.AuthorizeTenant(ctx, name); err != nil {
		return nil, err
	}
	if s.recipes == nil || s.recipes.containers == nil || s.recipes.containers.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "no container manager configured on this daemon")
	}
	if info, gerr := s.recipes.containers.manager.Get(name); gerr != nil || info == nil {
		return nil, status.Errorf(codes.NotFound,
			"box %s is not provisioned yet; call ProvisionSkillBox (or run the skill) first", name)
	}

	engineName, resolvedEngine, ok := codeEngineFor(skill.GetEngine())
	if !ok {
		return nil, status.Errorf(codes.Unimplemented,
			"credential-status check for engine %s is not implemented yet", agentengine.EnvValue(skill.GetEngine()))
	}
	src, err := s.probeBoxCredential(name+"-container", engineName, resolvedEngine)
	if err != nil {
		return nil, err
	}

	return &pb.GetSkillBoxCredentialStatusResponse{
		Engine:           resolvedEngine,
		CredentialSource: src,
		CheckedAt:        timestamppb.Now(),
	}, nil
}

// probeBoxCredential runs engineName's credential-status probe in
// containerName and returns the raw wire source for the manual RPC. The
// watcher uses a separate alert-policy script (#2790). Errors are gRPC statuses.
func (s *AgentSkillServer) probeBoxCredential(containerName string, engineName engine.Name, resolvedEngine pb.AgentEngine) (pb.CodeCredentialSource, error) {
	const unknown = pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_UNSPECIFIED
	script, ok := engine.CredentialStatusScript(engineName)
	if !ok {
		return unknown, status.Errorf(codes.Unimplemented,
			"credential-status check for engine %s is not implemented yet", agentengine.EnvValue(resolvedEngine))
	}
	return s.probeBoxCredentialScript(containerName, script)
}

// probeBoxCredentialScript executes either the raw-status or alert-policy probe.
// Both return source names only; neither forwards credential-file contents.
func (s *AgentSkillServer) probeBoxCredentialScript(containerName, script string) (pb.CodeCredentialSource, error) {
	const unknown = pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_UNSPECIFIED
	stdout, stderr, exitCode, execErr := s.recipes.containers.manager.ExecWithExitCode(containerName, []string{"bash", "-c", script})
	if execErr != nil {
		return unknown, status.Errorf(codes.Internal, "checking credential status on %s: %v", containerName, execErr)
	}
	if exitCode != 0 {
		return unknown, status.Errorf(codes.Internal, "credential-status probe on %s exited %d: %s", containerName, exitCode, strings.TrimSpace(stderr))
	}
	src, perr := engine.ParseCredentialStatusSource(strings.TrimSpace(stdout))
	if perr != nil {
		return unknown, status.Errorf(codes.Internal, "credential-status probe on %s: %v", containerName, perr)
	}
	return codeCredentialSourcePB(src), nil
}

// RunAgentSkill provisions a skill's box, mints a token scoped to exactly the
// skill's allowed_scopes, seeds the prompt/token/input into the box, and
// returns the box. Gated on agents:run; the inner provisioning still enforces
// containers:write + tenant authz via CreateContainer.
//
// Phase 0 limitations (documented seams):
//   - The in-box agent loop is the agent-runtime image's job. A run whose
//     in-box agent fails (or whose box does not ship agent-runtime) returns a
//     gRPC error naming the run, never OK with an empty artifact_json.
//   - The box name is derived deterministically from the skill id, so two
//     concurrent runs of the same skill collide. Per-run boxes / a warm pool
//     are a later concern (see docs/EPHEMERAL-SANDBOX-DESIGN.md).
//   - allowed_peers is inert until Phase 2 (eBPF enforcement).
func (s *AgentSkillServer) RunAgentSkill(ctx context.Context, req *pb.RunAgentSkillRequest) (*pb.RunAgentSkillResponse, error) {
	run, err := s.beginSkillRun(ctx, req)
	if err != nil {
		return nil, err
	}
	runID, containerName, box, lease, gitCommit, workspacePath := run.runID, run.containerName, run.box, run.lease, run.gitCommit, run.workspacePath
	// The defer sits AFTER beginSkillRun on purpose: a run that failed to
	// provision has nothing left to end (see beginSkillRun).
	defer s.endRunLease(ctx, lease, s.boxWiper(), runExitReason)

	// Run the in-box agent loop (Phase 4a) and read its artifact back. A
	// failed run is an error, never a success with an empty artifact: the
	// caller cannot otherwise tell "the agent failed" from "the agent had
	// nothing to say". See inBoxRunStatus for the codes.
	//
	// Note on "caller-cancel": runInBoxAgentResult takes no context (it goes
	// through ExecWithExitCode), so cancelling the RPC does NOT interrupt the in-box
	// process — the lease ends when the exec returns, under a detached context.
	// Making the exec cancellable is a separate change and doesn't alter this.
	//
	// #1860: this read happens before the function returns, and `defer`s run
	// after a function's return values are computed but before it returns to
	// its caller — so artifact.json is always read into this Go string BEFORE
	// endRunLease's directory removal ever runs. A run whose artifact was
	// returned never loses it to the wipe.
	artifact, err := s.runInBoxAgentRun(containerName, lease.SeedDir, runID, run.skillID, run.engineRes, run.model)
	if err != nil {
		log.Printf("[agent-skill] run %q: %v", runID, err)
		return nil, inBoxRunStatus(runID, err)
	}
	return &pb.RunAgentSkillResponse{
		Container:     box,
		ArtifactJson:  artifact.output,
		RunId:         runID,
		GitCommit:     gitCommit,
		WorkspacePath: workspacePath,
		Usage:         artifact.usage,
	}, nil
}

// startedSkillRun is what beginSkillRun hands back: a provisioned,
// registered run whose lease the caller must end (endRunLease) once the
// in-box agent returns.
type startedSkillRun struct {
	runID, containerName     string
	skillID                  string
	box                      *pb.Container
	lease                    runlease.Lease
	gitCommit, workspacePath string
	// engineRes and model (#2222) are provisionSkillBoxWith's resolved engine
	// and the skill's manifest model, carried through so whichever exec path
	// a caller launches next (runInBoxAgentResult, a dispatcher's own re-exec) uses
	// the SAME engine the box's gateway token was already bound to.
	engineRes agentengine.Resolved
	model     string
}

// beginSkillRun is RunAgentSkill up to (and including) registering the
// run: scope check, run id, tracker_connection validation against the
// caller's tenant, catalog lookup, box provisioning with the run JWT
// minted (bound to tracker_connection), and run registration. The tracker
// dispatcher's RunStarter (#2022) goes through the same path via
// beginSkillRunWith with dispatchRunOptions. On error nothing is left to
// end: provisionSkillBox ends a partially minted lease itself.
//
// beginSkillRun is the path of RunAgentSkill and of PlanTaskGraph's planner
// run. Together with crew members and the proof-pack producer (RunCrew) it
// gives a run made on behalf of an org its own box (ownerBox). Only
// RunAgentSkill and RunCrew can carry an org: the planner's request has none,
// so the planner stays on the shared box, as do graph-runtime members, queue
// workers and dispatched runs.
func (s *AgentSkillServer) beginSkillRun(ctx context.Context, req *pb.RunAgentSkillRequest) (*startedSkillRun, error) {
	return s.beginSkillRunWith(ctx, req, provisionOptions{ownerBox: true})
}

// provisionOptions are the internal knobs a caller of beginSkillRunWith
// can set that the public RunAgentSkill contract does not expose.
type provisionOptions struct {
	instanceID string // internal isolated graph box identity; empty keeps catalog identity
	// gitSourceBestEffort keeps a run going without a workspace when
	// its git_source cannot be fetched. A tracker-dispatched run (#2023)
	// sets it: its git_source is the connection's repository fetched
	// with NO credential (none may enter the box), which fails for a
	// private repository — that run must still read the issue and post
	// its result comment; only the doc change (SubmitTrackerChange,
	// which needs a recorded git_commit) is unavailable to it.
	gitSourceBestEffort bool
	// engineOverride (#2228) wins over the skill's own manifest `engine` when
	// set — see agentengine.Override. AGENT_ENGINE_UNSPECIFIED (the zero
	// value) means "no override, use the manifest", unchanged pre-#2228
	// behavior for every caller that doesn't set this.
	engineOverride pb.AgentEngine
	// orgID is the validated on_behalf_of_org_id of the request: the
	// org whose provider key the run spends. Empty = derive the owner from the
	// box label or the caller, as before.
	orgID string
	// ownerBox gives a run made on behalf of an org a box of its own, named
	// from the org, so two orgs running one skill never share a box, its UID
	// or its workspace. beginSkillRun sets it (of its callers only
	// RunAgentSkill can carry an org) and so does a crew member's
	// provisioning, whose peers are then addressed by the run's owner.
	// Graph-runtime, queue and dispatched runs keep the per-skill box.
	ownerBox bool
}

// boxOwner is the owner the run's boxes are named for: the org when the run
// gets an owner box, else empty (the per-skill box names).
func (o provisionOptions) boxOwner() string {
	if o.ownerBox {
		return o.orgID
	}
	return ""
}

// beginSkillRunWith is beginSkillRun with internal provisioning options.
func (s *AgentSkillServer) beginSkillRunWith(ctx context.Context, req *pb.RunAgentSkillRequest, opts provisionOptions) (*startedSkillRun, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRun); err != nil {
		return nil, err
	}
	if req.SkillId == "" {
		return nil, status.Error(codes.InvalidArgument, "skill_id is required")
	}

	// Resolve the run id before any box work: it is bound into every credential
	// this run is given, so a malformed one must fail the RPC, not the run.
	runID, err := resolveRunID(req.GetRunId())
	if err != nil {
		return nil, err
	}

	// Validate tracker_connection against the CALLER's own tenant before any
	// box work, same reasoning as the run id above: a request naming a
	// connection it doesn't own must fail the RPC, not mint a claim that
	// looks legitimate. Empty means the run isn't bound to a connection —
	// unchanged, pre-#1922 behavior (#1922 step 6, design note decision D3).
	if err := s.validateTrackerConnection(ctx, req.GetTrackerConnection()); err != nil {
		return nil, err
	}

	skill, err := s.catalog.Get(req.SkillId)
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}

	// #2228: a per-invocation override on the request wins over the
	// manifest's own `engine` field. opts is a local copy (Go passes structs
	// by value), so this only affects this call — a caller's own
	// gitSourceBestEffort (set above us) is preserved alongside it.
	opts.engineOverride = req.GetEngine()
	// #3264: a per-run model wins over the skill's own, on a copy so the shared
	// catalog skill is never mutated; refused before any box work.
	if skill, err = applyRunModel(skill, req); err != nil {
		return nil, err
	}
	if opts.orgID, err = authorizeRunOrg(ctx, req.GetOnBehalfOfOrgId()); err != nil {
		return nil, err
	}
	instance := skill
	if opts.instanceID != "" {
		instance = proto.Clone(skill).(*pb.AgentSkill)
		instance.Id = opts.instanceID
	}
	containerName, box, lease, gitCommit, workspacePath, engineRes, err := s.provisionSkillBoxWith(ctx, instance, req.BackendId, req.Pool, req.InputJson, runID,
		req.GetGitSource(), req.GetGitRef(), req.GetGitCredential(), req.GetTrackerConnection(), opts)
	if err != nil {
		return nil, err
	}

	// Durable run->skill record (#2122), so TailRunLog can still resolve this
	// run's journal after a daemon restart, the same way a crew run already
	// does from its own record. Only a standalone skill run needs this: a
	// crew member is provisioned through provisionSkillBox directly (not
	// through this function), and the crew's own record already covers it.
	// Best-effort — a write failure here degrades to pre-#2122 behavior (the
	// in-memory runIndex still resolves the run until this process exits)
	// rather than failing a run that otherwise provisioned successfully.
	if s.recordSkillRun != nil {
		if err := s.recordSkillRun(ctx, runID, skill.Id, containerName); err != nil {
			log.Printf("[agent-skill] run %q: record durable run index: %v", runID, err)
		}
	}

	// The run holds its credentials for exactly as long as the run (#1817). A
	// provisioning failure has nothing to end but a partially minted lease,
	// which provisionSkillBox ends itself before returning its error — which
	// is why the callers' `defer endRunLease` (RunAgentSkill, and
	// finishDispatchedRun for a dispatched run) only exists once this
	// function has returned a run. From there every exit path — the artifact,
	// an agent error, a cancelled caller — revokes both jtis and wipes the
	// seed files.
	//
	// RESOLVED (#1860) — the box is shared by skill id (agent-<skill-id>) for
	// every run with no owner, and by skill and org for a run made for one
	// org (boxTenantFor), but the seed directory no longer is: every run,
	// crew member, and queue worker gets its own seedDirFor(runID), so this
	// run's exit removes only ITS OWN directory and never touches a co-resident
	// crew member's or worker's files. What remains open, by design and matching
	// #1860's own "Not in scope": a leftover in-box PROCESS (not a file) from an
	// earlier run can still read a later run's live token out of /proc while
	// both happen to share the box's UID — closing that needs a per-run box or a
	// Clean()-style process reset, not a seed-path change. Crew/queue leases are
	// also still never explicitly ended here (they outlive this RPC by design);
	// see docs/architecture/execution-scoped-authorization.md §3.
	// Record this run in the in-memory registry (#1922) so other daemon
	// components — the tracker broker's ClaimTrackerIssue liveness check
	// and identity stamp — can resolve run_id -> skill/model without a
	// database round trip. Box/GitCommit/Workspace/GitRef (#1923) let
	// SubmitTrackerChange resolve the same run to what it needs to
	// bundle and to open a change request against without a second
	// lookup path; GitCommit/Workspace are empty exactly when this run
	// had no git_source, which SubmitTrackerChange must treat as
	// FAILED_PRECONDITION. Symmetric with endRunLease's Unregister
	// below: a run is "live" for exactly the window between successful
	// provisioning (here) and its lease ending.
	if s.runs != nil {
		s.runs.Register(runID, runlease.Info{
			SkillID:   skill.Id,
			Model:     skill.Model,
			Engine:    engineRes.Engine,
			Box:       containerName,
			GitCommit: gitCommit,
			Workspace: workspacePath,
			GitRef:    req.GetGitRef(),
			Owner:     opts.boxOwner(),
		})
	}
	return &startedSkillRun{
		runID: runID, containerName: containerName, skillID: skill.Id, box: box, lease: lease,
		gitCommit: gitCommit, workspacePath: workspacePath, engineRes: engineRes, model: skill.GetModel(),
	}, nil
}

// boxWiper is the seam runlease.End wipes a run's seed files through.
// *container.Manager already satisfies runlease.Wiper; nil when no container
// manager is wired (then the wipe is skipped and reported as not done),
// mirroring runInBoxAgentResult's own guard. The boxOps override, when set, wipes
// too, so a test sees the same box the run was seeded into.
func (s *AgentSkillServer) boxWiper() runlease.Wiper {
	if s.boxOps != nil {
		return s.boxOps
	}
	if s.recipes == nil || s.recipes.containers == nil || s.recipes.containers.manager == nil {
		return nil
	}
	return s.recipes.containers.manager
}

// endRunLease revokes a run's credentials and wipes its seed files, then
// records what happened.
//
// The context is detached from the caller's (context.WithoutCancel) so a
// cancelled or timed-out RPC still gets its credentials killed — the whole
// point of the lease. Every step that can block is bounded: the revokes by
// endRunLeaseCeiling, the wipe by runlease's own timer, and the audit write by
// auditWriteBudget inside auditRunLease. The wiper is passed in rather than
// read off s so the behavior is testable without a live container backend.
func (s *AgentSkillServer) endRunLease(ctx context.Context, lease runlease.Lease, w runlease.Wiper, reason string) {
	if len(lease.Credentials) == 0 && lease.RunID == "" {
		return // nothing was ever issued
	}

	if s.runs != nil {
		s.runs.Unregister(lease.RunID)
	}

	detached := context.WithoutCancel(ctx)
	lctx, cancel := context.WithTimeout(detached, endRunLeaseCeiling)
	out := runlease.End(lctx, lease, s.loadRevocations(), w, reason)
	cancel()

	if len(out.Unrevoked) > 0 {
		// One line per run, naming the run, so an operator running without
		// Postgres can see exactly which credentials are now alive until their
		// 30-minute expiry.
		log.Printf("[agent-skill] run %q: %d credential(s) could not be revoked before expiry (no revocation store, or the store rejected them)",
			lease.RunID, len(out.Unrevoked))
	}
	for _, err := range out.Errs {
		log.Printf("[agent-skill] run %q: ending lease: %v", lease.RunID, err)
	}

	// After the revocations: with its credentials dead the run cannot
	// start another create, so its leftover reservations protect nothing.
	s.releaseLineageReservations(detached, lease.RunID)

	s.auditRunLease(detached, "agent.run_lease_end", lease.RunID, runLeaseEndPayload(lease, reason, out))
}

// lineageReleaseBudget bounds the reservation sweep in endRunLease, for the
// same reason auditWriteBudget bounds the audit write: it runs on a
// detached context inside the RPC's deferred cleanup.
const lineageReleaseBudget = 3 * time.Second

// releaseLineageReservations sweeps the fan-out reservations runID still
// holds (#2062): ones RecordChild could not clear, which would otherwise
// count against the run's max_children_per_run forever. Scoped to the
// run's own tenant — the authenticated subject the run was started for,
// the same identity its token was minted for and auditRunLease records —
// because a run id alone can be caller-chosen. With no subject nothing is
// swept: over-counting is the fail-closed side. Best-effort: a failure is
// logged and leaves the rows, which ListTrackerDispatches still shows.
func (s *AgentSkillServer) releaseLineageReservations(ctx context.Context, runID string) {
	reservations := s.loadLineageReservations()
	if reservations == nil || runID == "" {
		return
	}
	username, _, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok || username == "" {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, lineageReleaseBudget)
	defer cancel()
	n, err := reservations.ReleaseRunReservations(rctx, username, runID)
	if err != nil {
		log.Printf("[agent-skill] run %q: releasing lineage reservations: %v", runID, err)
		return
	}
	if n > 0 {
		log.Printf("[agent-skill] run %q: released %d stale lineage reservation(s) at lease end", runID, n)
	}
}

// agentRuntimeReleaseTag returns the GitHub release tag the agent-runtime box
// pulls its artifacts from. version.GetVersion() is the BARE semver ("0.26.6")
// — the release workflow builds with VERSION=${tag#v}, so the `v` is stripped
// at build time — but the git tag and release are `v`-prefixed ("v0.26.6"),
// and the recipe's post_start uses this value directly in
// raw.githubusercontent.com/<repo>/<ref>/... and releases/download/<ref>/...
// URLs. Without the `v` those 404 and the best-effort assembly silently skips,
// so the box comes up without the in-box loop. Re-add the prefix (idempotent —
// a value that already carries it, or a dev/unpublished version, is left as-is
// and just degrades to skip-assembly as before).
func agentRuntimeReleaseTag() string {
	v := version.GetVersion()
	if v == "" || strings.HasPrefix(v, "v") {
		return v
	}
	return "v" + v
}

// provisionSkillBox provisions a skill's box and gets it ready to run: resolve
// the box recipe, deploy it, mint a JWT scoped to exactly the skill's
// allowed_scopes, seed the prompt/token/input/card, and compile allowed_peers
// into the per-box egress policy. It does NOT run the loop — RunAgentSkill runs
// it one-shot, RunCrew starts it in serve mode. Returns the container name +
// the provisioned Container.
// mintedAgentAct computes the RFC 8693 `act` delegation claim (#1677) for a
// token minted on behalf of the caller authenticated in ctx — used by both
// RunAgentSkill (single skill) and RunCrew (per-member boxes, both funnel
// through provisionSkillBox) via GenerateDelegatedToken.
//
// Derived ONLY from ctx — never from the request proto — which is the
// anti-forgery invariant this claim exists to hold: RunAgentSkillRequest
// and RunCrewRequest have no actor-ish field a caller could set, and this
// function doesn't accept the request as a parameter at all, so there is
// nothing for a caller to forge through.
//
// Nests rather than overwrites: if the caller's OWN token already carried
// an act (it is itself a derived/agent token — e.g. an agent box that
// itself holds agents:run calling RunAgentSkill again), the new token's act
// wraps {caller's subject, caller's own act}, so the chain always resolves
// back to the root human principal at whatever depth it's read.
// validateTrackerConnection checks that connName, when non-empty, names a
// tracker connection owned by the CALLER's own tenant (never a request
// field's claimed identity) — the anti-forgery check that makes minting it
// into the run's `tracker_conn` claim trustworthy. Empty connName is valid
// (no binding requested) and always passes without touching the store.
func (s *AgentSkillServer) validateTrackerConnection(ctx context.Context, connName string) error {
	if connName == "" {
		return nil
	}
	connections := s.loadTrackerConnections()
	if connections == nil {
		return status.Error(codes.FailedPrecondition, "tracker connections not configured on this daemon")
	}
	username, _, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok || username == "" {
		return status.Error(codes.Unauthenticated, "no authenticated subject")
	}
	if _, err := connections.Get(ctx, username, connName); err != nil {
		if errors.Is(err, tracker.ErrNotFound) {
			return status.Errorf(codes.InvalidArgument, "tracker_connection %q not found for tenant %q", connName, username)
		}
		return status.Errorf(codes.Internal, "check tracker_connection: %v", err)
	}
	return nil
}

func mintedAgentAct(ctx context.Context) *auth.Actor {
	username, _, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok || username == "" {
		return nil // unauthenticated/system context — nothing meaningful to record
	}
	callerAct, _ := auth.ActFromGRPCContext(ctx)
	return &auth.Actor{Subject: username, Act: callerAct}
}

// mintedRunTenant is the tenant a run token is minted for (#2268): the
// caller's own verified subject — the identity requireDispatchCaller
// demanded and validateTrackerConnection looked the connection up under —
// so the run_tenant claim can only ever name a tenant whose own token
// started the run. Like mintedAgentAct, derived ONLY from ctx, never from
// the request proto. "" (no claim) for an unauthenticated/system context.
func mintedRunTenant(ctx context.Context) string {
	username, _, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return ""
	}
	return username
}

// mintedAgentTokenScopes computes the scopes for a skill's in-box token: the
// intersection of the caller's own granted scopes and the skill manifest's
// allowed_scopes (#1676). auth.ScopesFromGRPCContext — not the plain
// ScopesFromContext — is required here: the primary API surface is REST via
// grpc-gateway, and the HTTP middleware propagates the caller's scopes claim
// through outgoing gRPC metadata (internal/auth/middleware.go), not a context
// value that would survive the HTTP→gateway→gRPC hop. RequireScope and
// AuthorizeTenant already read the caller this same way.
//
// runForbiddenScopes are then stripped unconditionally — caught in review
// of #1924 (CWE-862): tracker:admin gates tracker connection CRUD
// (repointing the broker at a different project or credential), an
// operator decision that must never reach a bounded skill run no matter
// how permissive the dispatching caller or the skill manifest's own
// allowed_scopes are. Without this, a caller with the admin role calling
// RunAgentSkill on a manifest that (mistakenly or not) lists tracker:admin
// in allowed_scopes would mint a run token that could redirect the
// broker's held credential — the exact thing a run-scoped token binding
// to one connection (#1922 step 6) exists to prevent.
func mintedAgentTokenScopes(ctx context.Context, skill *pb.AgentSkill) []string {
	callerScopes, _ := auth.ScopesFromGRPCContext(ctx)
	granted := auth.IntersectScopes(callerScopes, skill.AllowedScopes)
	return auth.ExcludeScopes(granted, runForbiddenScopes...)
}

// runTokenScopeClaim is the scope list actually written into a run token.
// The claim is omitted for zero scopes, and an absent claim reads as
// UNRESTRICTED, so an empty grant is written as auth.ScopeNone instead.
func runTokenScopeClaim(granted []string) []string {
	if len(granted) == 0 {
		return []string{auth.ScopeNone}
	}
	return granted
}

// runForbiddenScopes never reach a minted run token, regardless of what
// the dispatching caller or the skill manifest's allowed_scopes grant.
// A future admin-tier scope gets added here on the same reasoning, not by
// auditing every skill manifest for it.
//
//   - tracker:admin — see mintedAgentTokenScopes's doc comment.
//   - tokens:delegate (#2069) — ExchangeDelegatedToken mints a token with
//     no run_id, and every run-token guard (#2060's lineage binding,
//     #2112's taskRunID, the run_log claim check) applies only
//     `if runID != ""`. A run token holding it could delegate its way out
//     of its own run and shed all of them at once. No shipped skill grants
//     it; a custom skill via CONTAINARIUM_SKILLS_DIR could. The handler
//     also refuses any run-bound caller outright, so a run token minted
//     before this entry existed is covered too.
//   - code:answer (#3191) — answers a box run's permission requests. The
//     run token lives on the box with the agent, so holding it would let
//     the agent approve its own tool calls.
var runForbiddenScopes = []string{auth.ScopeTrackerAdmin, auth.ScopeTokensDelegate, auth.ScopeCodeAnswer}

// mintRunToken mints the run's platform JWT — the one credential every
// in-box call back to the daemon presents — and returns it with the lease
// credential record (jti + expiry) the run's exit revokes.
//
// The token is minted for the box's own subject (agent-<skill-id>, no
// roles), scoped to the intersection of the CALLER's own granted scopes
// and the skill's allowed_scopes (#1676: the manifest is a ceiling, never
// a floor — a caller with no scopes claim/wildcard gets the manifest
// unchanged, anyone else only receives scopes they already hold), carrying
// the dispatching caller as its `act` delegation claim (#1677) so an
// auditor asking "who authorized this?" doesn't get the name of a robot.
// Minted through the WithRun variant so the daemon keeps the jti + expiry
// of what it issued, with runID so the token itself says which run it
// belongs to (the `run_id` claim), and with trackerConnection — already
// validated against the caller's own tenant by validateTrackerConnection
// before this function was called — so the token also says which tracker
// connection the run is bound to (the `tracker_conn` claim, #1922 step 6).
// Empty trackerConnection mints no claim, unchanged pre-#1922 behavior.
//
// The token also carries the tenant the run was started for (the
// `run_tenant` claim, #2268) — the caller's own verified subject, the same
// identity validateTrackerConnection checked the connection under — so the
// tracker verbs can authorize the run for THAT tenant: its own subject is
// the box, which auth.AuthorizeTenant can never match to the tenant the
// in-box tracker_* tools name. See auth.AuthorizeTrackerTenant.
//
// This is the ONLY place a run token is minted: provisionSkillBoxWith
// calls it for every run (RunAgentSkill, RunCrew, the tracker dispatcher),
// and the tests that prove what a real run token can and cannot do call
// it directly (#2268) rather than hand-building a subject.
func (s *AgentSkillServer) mintRunToken(ctx context.Context, skill *pb.AgentSkill, runID, trackerConnection string) (token string, cred runlease.Credential, err error) {
	name := agentBoxPrefix + skill.Id
	run := auth.RunBinding{RunID: runID, TrackerConn: trackerConnection, Tenant: mintedRunTenant(ctx)}
	granted := mintedAgentTokenScopes(ctx, skill)
	if len(granted) == 0 && len(skill.AllowedScopes) > 0 {
		// Otherwise the run fails later with PermissionDenied and nothing says why.
		log.Printf("[agent] run %q of skill %q is granted no platform scopes: the caller holds none of the skill's allowed_scopes", runID, skill.Id)
	}
	token, minted, mintErr := s.tokens.GenerateDelegatedTokenWithRun(name, []string{}, agentTokenTTL, mintedAgentAct(ctx), run, runTokenScopeClaim(granted)...)
	if mintErr != nil {
		return "", runlease.Credential{}, status.Errorf(codes.Internal, "failed to mint scoped agent token: %v", mintErr)
	}
	return token, runlease.Credential{
		Kind: runlease.KindPlatformJWT, JTI: minted.JTI, ExpiresAt: minted.ExpiresAt,
	}, nil
}

// provisionSkillBox provisions (or reuses) the skill's box, mints its
// credentials, seeds the task, and — when gitSource is set (#1859) —
// shallow-fetches that repo into the box's workspace before the agent starts.
// The fetch runs AFTER the seed exec succeeds and BEFORE the allowed_peers
// policy is applied: seeding first means a failed fetch still leaves a
// consistent, end-able lease behind (same reasoning as the seed-failure path
// below); applying policy last means a fetch that needs the platform egress
// allowlist (git-installer package fetches) isn't fighting the skill's own
// restrictive policy while it runs.
//
// The workspace is box-level (not yet per-run — see #1860), so concurrent
// runs of the same skill overwrite each other's checkout exactly as they
// already overwrite each other's seed files; #1860 gives both their own
// per-run directory.
// The 7th return value, engineRes, is the engine this run actually resolved
// to (#2222, agentengine.Resolve) — the daemon's default when the skill names
// none, or the skill's own named engine, refused up front in gateway mode if
// its provider has no resolvable key. Callers thread it into whichever exec
// path launches the box (run/serve/poll) so the box gets the SAME engine
// readiness reported.
func (s *AgentSkillServer) provisionSkillBox(ctx context.Context, skill *pb.AgentSkill, backendID, pool, inputJSON, runID, gitSource, gitRef, gitCredential, trackerConnection string) (containerName string, box *pb.Container, lease runlease.Lease, gitCommit, workspacePath string, engineRes agentengine.Resolved, err error) {
	return s.provisionSkillBoxWith(ctx, skill, backendID, pool, inputJSON, runID, gitSource, gitRef, gitCredential, trackerConnection, provisionOptions{})
}

// provisionBoxOnly resolves a skill's deterministic box name — the shared
// agent-<skill-id> with no owner, the owner's own box otherwise
// (boxTenantFor) — and creates it if absent, or starts-and-reuses it if
// present — WITHOUT minting a run token, resolving an engine, seeding
// anything, or fetching git. This is the create-or-reuse half of
// provisionSkillBoxWith (everything up to its old `containerName = name +
// "-container"` line), factored out for #2272: ProvisionSkillBox calls this
// directly so a crew member's box can exist — and a human can sign in to its
// coding agent — before any inference credential does. No call on this path
// ever reaches a model.
func (s *AgentSkillServer) provisionBoxOnly(ctx context.Context, skill *pb.AgentSkill, backendID, pool, owner string) (containerName string, box *pb.Container, freshBox bool, err error) {
	// Phase 0 supports only the recipe_id box form (catalog skills). Inline
	// recipes are an API-only construct deferred to a later phase.
	recipeID := skill.GetRecipeId()
	if recipeID == "" {
		return "", nil, false, status.Error(codes.Unimplemented,
			"inline-recipe skills are not supported yet; use a skill that references a recipe_id")
	}

	// Deterministic box identity (concurrent same-skill runs collide — a later
	// per-run-box / warm-pool concern, see docs/EPHEMERAL-SANDBOX-DESIGN.md).
	// The caller is authorized for the skill's identity; the box itself is
	// named for the owner when there is one (agent_box_owner.go).
	if err := auth.AuthorizeTenant(ctx, boxTenantFor("", skill.Id)); err != nil {
		return "", nil, false, err
	}
	name := boxTenantFor(owner, skill.Id)

	// Provision the box, idempotently. The normal skill flow is run → (set a
	// secret / inspect) → run again, and a crew re-drives its members every
	// run, so the SAME box name recurs. The deploy path's CreateContainer
	// errors on an existing instance ("already exists"), which would make every
	// re-run fail. So if the box is already provisioned, reuse it: skip deploy
	// (and its one-time post_start assembly) and just re-mint the token,
	// re-seed, and re-apply policy below. A stopped box (idle-sleep, host
	// reboot) is started so the subsequent seed-exec / loop-exec lands.
	//
	// The skip holds only for a box whose post_start completed (#3546): deploy
	// marks the box before post_start and clears the mark on success, so a box
	// an earlier run left half-prepared (post_start failed, or the daemon
	// stopped mid-way) still carries it, and post_start runs again here. If it
	// fails again the run fails with FailedPrecondition and the box is kept.
	// rerunPendingPostStart is called even when this read saw no mark: it
	// waits for a deploy still preparing the box (#3555) and reads it again.
	//
	// Two first runs of one skill can both miss the lookup and both deploy.
	// The deploy that loses fails at once (boxBeingPreparedError); its run
	// waits for the winner's preparation and goes round again, now finding
	// the box (#3555). The bound only stops a loop if the box keeps
	// vanishing between attempts.
	const provisionAttempts = 3
	for attempt := 1; ; attempt++ {
		if info, gerr := s.recipes.boxOps().Get(name); gerr == nil && info != nil {
			// The box must be the one this run asked for (fail closed on a
			// mismatch). A box still being created may not carry its stamp
			// yet: wait for its preparation once and read it again.
			if cerr := checkBoxOwner(info, owner, skill.Id); cerr != nil {
				if err := s.recipes.postStartLocks.wait(ctx, name); err != nil {
					return "", nil, false, preparationWaitErr(name, err)
				}
				if again, gerr := s.recipes.boxOps().Get(name); gerr == nil && again != nil {
					info = again
				}
				if err := checkBoxOwner(info, owner, skill.Id); err != nil {
					return "", nil, false, err
				}
			}
			if info.State != "Running" {
				// A run is not an operator's start: a held box (#3721)
				// stays stopped and the run is refused.
				if info.Held {
					return "", nil, false, status.Errorf(codes.FailedPrecondition,
						"agent box %s is held by the operator and was not started; only an operator can release the hold by starting the box", name)
				}
				if err := s.recipes.containers.manager.Start(name); err != nil {
					return "", nil, false, status.Errorf(codes.Internal, "failed to start existing agent box %s: %v", name, err)
				}
			}
			after, err := s.recipes.rerunPendingPostStart(ctx, recipeID, name, agentBoxDeployParams())
			if err != nil {
				return "", nil, false, err
			}
			if after != nil {
				info = after
			}
			st := boxlxc.StatusFromInfo(info)
			return boxContainerFor(owner, skill.Id), toProtoContainer(&st), false, nil
		}

		// First provision. Pass the daemon's version as the agent-runtime
		// recipe's `release` param so the box's post_start pulls matching
		// agent-box + agent-runtime artifacts (box-image assembly). Recipes
		// that don't declare these params ignore the extras; assembly is
		// best-effort (a dev/unpublished version just skips it).
		var deployOpts recipeDeployOptions
		if owner != "" {
			deployOpts.agentBoxOwner = &agentBoxOwnerStamp{skillID: skill.Id, ownerDigest: ownerStamp(owner)}
		}
		dep, derr := s.recipes.deployWith(ctx, &pb.DeployRecipeRequest{
			RecipeId:   recipeID,
			Name:       name,
			BackendId:  backendID,
			Pool:       pool,
			Parameters: agentBoxDeployParams(),
		}, deployOpts)
		var preparing *boxBeingPreparedError
		if errors.As(derr, &preparing) && attempt < provisionAttempts {
			if err := s.recipes.postStartLocks.wait(ctx, name); err != nil {
				return "", nil, false, preparationWaitErr(name, err)
			}
			continue
		}
		if derr != nil {
			return "", nil, false, derr // already a gRPC status from deploy/CreateContainer
		}
		return boxContainerFor(owner, skill.Id), dep.Container, true, nil
	}
}

// agentBoxDeployParams are the recipe parameters a skill's box is deployed
// with, and post_start re-run with on a box left not prepared (#3546).
func agentBoxDeployParams() map[string]string {
	return map[string]string{"release": agentRuntimeReleaseTag()}
}

// skillBoxName is a skill's shared box: the one its crew members, and its
// runs with no owner, use. validateCrewRoles compares these, so a crew can
// never name two roles that would land in one box (#2799).
func skillBoxName(skillID string) string { return boxContainerFor("", skillID) }

func (s *AgentSkillServer) provisionSkillBoxWith(ctx context.Context, skill *pb.AgentSkill, backendID, pool, inputJSON, runID, gitSource, gitRef, gitCredential, trackerConnection string, opts provisionOptions) (containerName string, box *pb.Container, lease runlease.Lease, gitCommit, workspacePath string, engineRes agentengine.Resolved, err error) {
	var noLease runlease.Lease

	boxOwner := opts.boxOwner()
	containerName, box, freshBox, err := s.provisionBoxOnly(ctx, skill, backendID, pool, boxOwner)
	if err != nil {
		return "", nil, noLease, "", "", agentengine.Resolved{}, err
	}
	name := boxTenantFor(boxOwner, skill.Id)

	// The run's lease: every credential minted below is recorded here so the
	// run's exit can revoke exactly what the run was given (#1817). SeedDir is
	// per-run (#1860) so concurrent runs of the same skill — which share this
	// box — no longer collide on one shared seed directory.
	seedDir := seedDirFor(runID)
	lease = runlease.Lease{RunID: runID, Box: containerName, SeedDir: seedDir}

	// Resolve the run's engine BEFORE minting anything (#2222): a skill naming
	// an engine whose provider has no resolvable key is refused here, before
	// the platform JWT, the seed script, or any git fetch ever happen — not
	// minutes later inside the box with "Not logged in". box is already
	// resolved above (reused or freshly provisioned), so keyOwner resolves
	// exactly as it will for the gateway mint below. opts.engineOverride
	// (#2228) wins over the manifest's own choice when the caller set one —
	// agentengine.Override, not Resolve itself, decides which of the two wins,
	// so Resolve's own readiness/refusal logic is identical either way.
	var gwView *agentengine.Gateway
	if s.gateway != nil {
		gwView = &s.gateway.engines
	}
	keyOwner := runKeyOwner(ctx, box, opts.orgID)
	want := agentengine.Override(skill.GetEngine(), opts.engineOverride)
	engineRes, resolveErr := agentengine.Resolve(ctx, want, keyOwner, gwView)
	if resolveErr != nil {
		var notReady *agentengine.NotReadyError
		if errors.As(resolveErr, &notReady) {
			return "", nil, noLease, "", "", agentengine.Resolved{}, status.Errorf(codes.FailedPrecondition,
				"skill %s needs engine %s (provider %s) but %s; fix: %s",
				skill.Id, agentengine.EnvValue(notReady.Engine), notReady.Provider, notReady.Reason, notReady.Fix)
		}
		return "", nil, noLease, "", "", agentengine.Resolved{}, status.Errorf(codes.Internal, "resolving engine for skill %s: %v", skill.Id, resolveErr)
	}
	if engineRes.Default && skill.GetModel() != "" {
		log.Printf("[agent-skill] skill %q pins model %q but names no engine; CONTAINARIUM_AGENT_MODEL is not exported (only named-engine skills carry their pinned model to the box)", skill.Id, skill.GetModel())
	}

	// #2229: a named-engine skill's pinned model is validated against what the
	// resolved provider actually serves, WHEN we can check. Skipped entirely
	// for a Default resolution (above): the model is never exported there, so
	// checking it would refuse a run over a value that is already ignored.
	// "Can't check" (an unsupported provider shape, or no key to list with) is
	// NOT a refusal — proceeding without a check we have no way to perform
	// matches this function's own best-effort posture for the mint a few
	// lines below, and is strictly no worse than today's unchecked pass-
	// through. Only a CONFIRMED mismatch — the list call succeeded and the
	// model isn't in it — is a FailedPrecondition, naming the model, the
	// provider, and the models it does list, same shape as the engine refusal
	// above.
	// modelCeiling is "" exactly when the model is never exported/enforced —
	// no engine named (Default) or no model pinned — so the gateway token
	// minted below carries a ceiling only when one is actually meaningful.
	var modelCeiling string
	if !engineRes.Default && skill.GetModel() != "" {
		modelCeiling = skill.GetModel()
		if s.gateway != nil && s.gateway.models != nil {
			if models, lerr := s.gateway.models.ListModels(ctx, keyOwner, engineRes.Provider); lerr == nil {
				if !slices.Contains(models, modelCeiling) {
					return "", nil, noLease, "", "", agentengine.Resolved{}, status.Errorf(codes.FailedPrecondition,
						"skill %s pins model %q but provider %s does not list it; available: %s",
						skill.Id, modelCeiling, engineRes.Provider, strings.Join(models, ", "))
				}
			} else if !errors.Is(lerr, modelgateway.ErrModelListUnsupported) && !errors.Is(lerr, modelgateway.ErrNoKey) {
				log.Printf("[agent-skill] skill %q: model list check for provider %s failed, proceeding without it: %v", skill.Id, engineRes.Provider, lerr)
			}
		}
	}

	token, platformCred, mintErr := s.mintRunToken(ctx, skill, runID, trackerConnection)
	if mintErr != nil {
		return "", nil, noLease, "", "", agentengine.Resolved{}, mintErr
	}
	lease.Credentials = append(lease.Credentials, platformCred)

	// Seed the prompt/token/input/card into the box.
	cardJSON := ""
	if skill.AgentCard != nil {
		if b, err := protojson.Marshal(skill.AgentCard); err == nil {
			cardJSON = string(b)
		}
	}
	seedScript := buildAgentSeedScript(seedDir, skill.SystemPrompt, token, inputJSON, cardJSON)
	if freshBox {
		// A rebuilt box starts with no run journals (#2096): nothing an image
		// or an earlier incarnation left under the root belongs to a run this
		// daemon can resolve. A reused box keeps them — a co-resident run may
		// be writing one right now.
		seedScript = clearRunJournalsScript + "\n" + seedScript
	}
	// Model-gateway provisioning (#674): when the daemon serves a gateway, mint a
	// per-skill gateway token — bound to engineRes.Provider (#2222), the run's
	// RESOLVED provider, not necessarily the daemon's default — and append the
	// env-seeding to the same exec, so the box's engine routes model calls
	// through the gateway (real key never enters the box). The token carries
	// the run's key_owner (#2134), so the call spends the run owner's
	// registered key rather than the daemon-global one. Best-effort: a mint/
	// script error logs and falls back to direct mode rather than failing
	// provisioning — engineRes itself was already confirmed ready above, so
	// a failure here is an operational one (mint/script), not a readiness one.
	if s.gateway != nil {
		if gwTok, gwMinted, gerr := s.mintRunGatewayToken(ctx, name, skill.Id, runID, engineRes.Provider, modelCeiling, box, opts.orgID); gerr != nil {
			log.Printf("[agent-skill] gateway token mint failed for %q (box runs direct mode): %v", name, gerr)
		} else if envScript, eerr := gatewayEnvScript(engineRes.Provider, s.gateway.httpPort, gwTok, seedDir); eerr != nil {
			log.Printf("[agent-skill] gateway env script failed for %q (box runs direct mode): %v", name, eerr)
		} else {
			seedScript += "\n" + envScript
			lease.Credentials = append(lease.Credentials, runlease.Credential{
				Kind: runlease.KindGatewayToken, JTI: gwMinted.JTI, ExpiresAt: gwMinted.ExpiresAt,
			})
		}
	}
	// #1922 D4: a run bound to a tracker connection also gets the platform MCP
	// mounted in-box, restricted to the tracker tools. Appended to the SAME exec
	// as the rest of the seed so the box never has a token but no way to use it.
	// Fail-open by construction — see platformMCPSeedScript.
	if mcpScript, ok := platformMCPSeedScript(seedDir, s.platformMCPPort, trackerConnection); ok {
		seedScript += "\n" + mcpScript
	}
	if err := s.agentBox().Exec(containerName,
		[]string{"bash", "-c", seedScript}); err != nil {
		// Credentials exist but the box never received them (or received only
		// part of the seed). RunAgentSkill's defer isn't armed yet — it arms on
		// a successful provision — so this partial lease is ours to end.
		//
		// This path writes an agent.run_lease_end row with NO preceding
		// agent.run_lease_issue row, because the issue row is written below,
		// after the seed lands. That orphan end row is by construction, not a
		// lost write, and it lists the jtis it revoked — so an operator meeting
		// one can still answer "what was this run given".
		s.endRunLease(ctx, lease, s.boxWiper(), provisionFailedReason)
		return "", nil, noLease, "", "", agentengine.Resolved{}, status.Errorf(codes.Internal, "failed to seed agent box %s: %v", containerName, err)
	}

	// #1859/#1860: fetch the run's repo, if any, now that the box has
	// credentials and is ready to read them. The workspace is per-run
	// (workspaceDirFor), so two concurrent runs of this skill never share a
	// checkout. A fetch failure is treated exactly like a seed failure — the
	// partial lease (already-minted credentials) is ended here, before
	// RunAgentSkill's defer would have taken over.
	if gitSource != "" {
		workspacePath = workspaceDirFor(runID)
		// #1871: recorded on the lease BEFORE the fetch attempt, not after it
		// succeeds. buildGitFetchScript's `mkdir -p`/`git init` land on disk
		// before the `git fetch` that can fail, so a failed fetch still
		// leaves a (credential-free, empty) workspace dir behind. Ending the
		// lease below must target it for removal even on this failure path.
		lease.Workspace = workspacePath
		commit, ferr := s.agentBox().FetchGitSource(containerName, containerpkg.GitSourceSpec{
			Source:        gitSource,
			Ref:           gitRef,
			Credential:    gitCredential,
			WorkspacePath: workspacePath,
		})
		if ferr != nil && opts.gitSourceBestEffort {
			// The (empty) workspace dir stays on the lease for the wipe;
			// the run is registered with no git_commit, so
			// SubmitTrackerChange answers FAILED_PRECONDITION for it.
			log.Printf("[agent-skill] run %q: git fetch into %q failed; continuing without a workspace: %v", runID, containerName, ferr)
			workspacePath = ""
		} else if ferr != nil {
			s.endRunLease(ctx, lease, s.boxWiper(), provisionFailedReason)
			return "", nil, noLease, "", "", agentengine.Resolved{}, status.Errorf(codes.FailedPrecondition, "git fetch into agent box %s failed: %v", containerName, ferr)
		}
		gitCommit = commit

		// #1861: tell the in-box runtime what it's looking at. Best-effort —
		// a write failure here means a future runtime can't auto-bind
		// AGENTBOX_ROOT or cite the commit in its own words, not that the
		// fetch it describes was wrong (already durable in gitCommit/
		// workspacePath above, and reported in the RPC response either way).
		if ferr == nil {
			wsScript := buildWorkspaceSeedScript(seedDir, workspaceSeed{
				Path:      workspacePath,
				GitSource: gitSource,
				GitRef:    gitRef,
				GitCommit: gitCommit,
			})
			if werr := s.agentBox().Exec(containerName, []string{"bash", "-c", wsScript}); werr != nil {
				log.Printf("[agent-skill] workspace.json seed failed for %q (runtime won't see the workspace path via the contract file): %v", containerName, werr)
			}
		}
	}

	// Compile allowed_peers into the per-box egress policy (Phase 2).
	s.applyAllowedPeersPolicy(ctx, name, boxOwner, skill)

	s.auditRunLease(ctx, "agent.run_lease_issue", runID, runLeaseIssuePayload(lease, engineRes.Engine))
	s.runIndex.addInBox(runID, skill.Id, containerName, time.Now(), s.runJournalRetention())

	return containerName, box, lease, gitCommit, workspacePath, engineRes, nil
}

// runtimeEnvPrefix renders the `CONTAINARIUM_AGENT_ENGINE=... ` and
// `CONTAINARIUM_AGENT_MODEL=... ` exports for one run's resolved engine
// (#2222, replacing the old engineEnvPrefix — agentengine.Resolve now makes
// this decision, this function only renders it).
//
//   - res.Engine == UNSPECIFIED exports nothing: byte-identical to every box
//     that predates this field (direct mode with no engine named).
//   - Otherwise CONTAINARIUM_AGENT_ENGINE is always exported — in gateway mode
//     this is what #748 originally fixed (an unpinned box falls back to claude
//     and a gemini/openai gateway run fails "Not logged in"), now computed by
//     Resolve instead of a daemon-wide primary-provider lookup.
//   - CONTAINARIUM_AGENT_MODEL is exported only when res.Default is false —
//     i.e. only when the manifest named the engine itself, not when Resolve
//     filled one in from the gateway's default (Q1,
//     docs/product/agent-router.md: an unspecified-engine skill's pinned
//     model is never exported, so a skill written before this field can't
//     start failing on a daemon whose default engine doesn't match it).
func runtimeEnvPrefix(res agentengine.Resolved, model string) string {
	if res.Engine == pb.AgentEngine_AGENT_ENGINE_UNSPECIFIED {
		return ""
	}
	out := "CONTAINARIUM_AGENT_ENGINE=" + agentengine.EnvValue(res.Engine) + " "
	if !res.Default && model != "" {
		out += "CONTAINARIUM_AGENT_MODEL=" + shellSingleQuote(model) + " "
	}
	return out
}

// startServeMode launches the in-box agent-runtime in serve mode (the A2A
// server on :8674) as a background process, so peers/crews can delegate tasks
// to this box. Best-effort: until the box image ships agent-runtime this is a
// no-op failure (logged), unlike a one-shot run (runInBoxAgentResult), which reports failure. Used by RunCrew for members.
// skillID names the member's run journal (#2095); the run id comes with each
// A2A task, not with the launch.
func (s *AgentSkillServer) startServeMode(ctx context.Context, containerName, seedDir, skillID string, engineRes agentengine.Resolved, model string) error {
	box := s.inBox()
	if box == nil {
		return fmt.Errorf("no container manager to start %q's serve mode on %q", skillID, containerName)
	}
	// Stop any previous serve-mode instance before starting a new one
	// (cloud#1733). The box is reused across runs — provisionSkillBox
	// re-mints a fresh gateway token and reseeds it to disk on every call —
	// but this used to background a new agent-runtime unconditionally, with
	// nothing to stop an earlier instance first. The OSS image's A2A server
	// binds a fixed port, so every relaunch after the very first one crashed
	// on EADDRINUSE (confirmed live via the box's own agent-runtime.log),
	// silently, into a log file nothing here reads. The one surviving
	// process — the box's first-ever launch — kept serving whatever gateway
	// token IT read at boot, until that token's TTL passed, after which
	// every run against a box more than agentTokenTTL old failed "invalid
	// gateway token: expired" no matter how fresh the just-seeded token on
	// disk was.
	//
	// pkill exits 1 when nothing matched (the box's first-ever
	// startServeMode call) — a benign race, same convention
	// pkg/core/container/jump_server.go's collaborator teardown uses; the
	// error is intentionally not checked. ExecWithExitCode, not
	// ExecWithOutput, so this step exercises against the fake/mock backend
	// in tests — see TestStartServeMode_StopsPriorInstanceBeforeLaunching.
	_, _, _, _ = box.ExecWithExitCode(containerName,
		[]string{"bash", "-lc", "pkill -9 -f agent-runtime"})
	secret := s.boxA2ASecret(containerName, skillID)
	if secret == "" {
		// The box will serve /agent-card and refuse every task (#2125). Say so
		// here: in-box the only trace is one line in the box's own log.
		log.Printf("[agent-skill] no A2A credential derivable for %q: its serve mode will refuse every task", containerName)
	}
	cmd := serveModeCommandWith(seedDir, skillID, secret, engineRes, model)
	_, stderr, exitCode, err := box.ExecWithExitCode(containerName, []string{"bash", "-lc", cmd})
	if err != nil && !incusExecCommandMissing(err) {
		return fmt.Errorf("could not launch %q's serve mode on %q: %w", skillID, containerName, err)
	}
	if err != nil || exitCode == exitCommandNotFound {
		log.Printf("[agent-skill] agent-runtime not found on %q (image may not ship it); stderr=%q", containerName, scrubInBoxText(stderr))
		return fmt.Errorf("on %q: %w", containerName, errInBoxRuntimeMissing)
	}
	if exitCode != 0 {
		return fmt.Errorf("%q's serve-mode launch on %q exited %d; stderr=%s", skillID, containerName, exitCode, scrubInBoxText(stderr))
	}
	return s.waitForServeReady(ctx, box, containerName, skillID)
}

const (
	// serveReadyTimeoutDefault bounds the wait for a member's A2A endpoint
	// after its launch. The runtime is a Node process that binds :8674 within
	// a few seconds when it is healthy; a launch that has not answered by
	// then is not going to.
	serveReadyTimeoutDefault  = 30 * time.Second
	serveReadyIntervalDefault = time.Second
	// serveLogPath is the process log startServeMode redirects the runtime to.
	serveLogPath = "/var/log/agent-runtime.log"
	// serveLogTailBytes is how much of that log is read back on a failure.
	serveLogTailBytes = 2048
)

// serveReadyProbe asks the member's A2A server for its agent card from inside
// the box, over bash's /dev/tcp so it does not depend on curl being installed
// (#2936). Exit 0 only for an HTTP 200; the surrounding timeout keeps one
// probe from outliving its poll interval when the port accepts and stalls.
var serveReadyProbe = []string{"bash", "-lc", fmt.Sprintf(
	`timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/%d || exit 1; `+
		`printf "GET /agent-card HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; `+
		`read -r line <&3; case "$line" in *" 200 "*) exit 0;; esac; exit 1'`, a2aPort)}

// waitForServeReady polls the member's /agent-card until it answers, the
// bound passes or ctx is cancelled. On a timeout it reads the tail of the
// runtime's own log back, scrubbed and bounded like every other piece of
// in-box text (scrubInBoxText): the log is the only place the reason a
// backgrounded launch died is written (a bad engine credential, a port already
// bound, a missing binary), and nothing else reads it (#2936).
func (s *AgentSkillServer) waitForServeReady(ctx context.Context, box inBoxRunner, containerName, skillID string) error {
	timeout, interval := s.serveReadyTimeout, s.serveReadyInterval
	if timeout <= 0 {
		timeout = serveReadyTimeoutDefault
	}
	if interval <= 0 {
		interval = serveReadyIntervalDefault
	}
	deadline := time.Now().Add(timeout)
	for {
		if _, _, code, err := box.ExecWithExitCode(containerName, serveReadyProbe); err == nil && code == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %q's serve mode on %q: %w", skillID, containerName, ctx.Err())
		case <-time.After(interval):
		}
	}

	tail, _, _, _ := box.ExecWithExitCode(containerName,
		[]string{"bash", "-lc", fmt.Sprintf("tail -c %d %s 2>/dev/null", serveLogTailBytes, serveLogPath)})
	tail = scrubInBoxText(tail)
	if strings.Contains(tail, "command not found") {
		return fmt.Errorf("on %q: %w; %s: %s", containerName, errInBoxRuntimeMissing, serveLogPath, tail)
	}
	return fmt.Errorf("%q's serve mode on %q did not answer /agent-card within %s; the tail of %s: %s",
		skillID, containerName, timeout, serveLogPath, tail)
}

// serveModeCommand is the in-box command startServeMode backgrounds. It
// exports CONTAINARIUM_SKILL_ID so the runtime can name each task's journal
// (/var/log/agent-runtime/runs/<run_id>/<skill_id>.jsonl, #2095); the run id
// arrives per task on AgentTask.run_id. /var/log/agent-runtime.log stays the
// process log.
//
// It also exports CONTAINARIUM_A2A_TOKEN: this box's own A2A credential
// (#2125), the one the runtime demands on every POST /tasks so that only the
// daemon can deliver a task — and so a peer box that can reach :8674 cannot
// journal output into a run it is not part of. Each box gets a different value,
// so holding your own is no help against anyone else's. It is omitted when the
// daemon cannot derive one, which leaves the box refusing every task: a serve
// mode nobody can reach is a better failure than one anybody can.
func (s *AgentSkillServer) serveModeCommand(seedDir, skillID string, engineRes agentengine.Resolved, model string) string {
	return s.serveModeCommandFor(seedDir, skillID, skillID, engineRes, model)
}

// serveModeCommandFor separates journal/catalog identity from an isolated box.
func (s *AgentSkillServer) serveModeCommandFor(seedDir, skillID, boxSkillID string, engineRes agentengine.Resolved, model string) string {
	return serveModeCommandWith(seedDir, skillID, s.agentA2ASecret(boxSkillID), engineRes, model)
}

// serveModeCommandWith is the launch command holding the box's credential.
func serveModeCommandWith(seedDir, skillID, secret string, engineRes agentengine.Resolved, model string) string {
	a2a := ""
	if secret != "" {
		a2a = "CONTAINARIUM_A2A_TOKEN=" + shellSingleQuote(secret) + " "
	}
	return sourceGatewayEnvPrefix(seedDir) + runtimeEnvPrefix(engineRes, model) + a2a +
		"CONTAINARIUM_SKILL_ID=" + shellSingleQuote(skillID) + " " +
		"CONTAINARIUM_AGENT_MODE=serve AGENT_SEED_DIR=" + seedDir +
		" setsid agent-runtime >/var/log/agent-runtime.log 2>&1 &"
}

// runModeCommand is the in-box command a one-shot (run mode) execution runs.
// It exports CONTAINARIUM_RUN_ID and CONTAINARIUM_SKILL_ID after the gateway
// env is sourced, so the runtime journals the run under
// /var/log/agent-runtime/runs/<run_id>/<skill_id>.jsonl (#2095). The runtime
// refuses to run in run mode without CONTAINARIUM_RUN_ID.
func (s *AgentSkillServer) runModeCommand(seedDir, runID, skillID string, engineRes agentengine.Resolved, model string) string {
	return sourceGatewayEnvPrefix(seedDir) + runtimeEnvPrefix(engineRes, model) +
		"CONTAINARIUM_RUN_ID=" + shellSingleQuote(runID) + " " +
		"CONTAINARIUM_SKILL_ID=" + shellSingleQuote(skillID) + " " +
		"AGENT_SEED_DIR=" + seedDir + " agent-runtime"
}

// errInBoxRuntimeMissing marks a run whose box has no agent-runtime to exec
// (bash exit 127, "command not found"): the box image does not ship it. It
// is a precondition failure, not a failed run.
var errInBoxRuntimeMissing = errors.New("agent-runtime is not installed in the box (the image may not ship it)")

// exitCommandNotFound is bash's exit status for a command it cannot find.
const exitCommandNotFound = 127

// incusExecCommandMissing matches the op errors a real incus host returns in
// place of exit statuses 127 and 126: its exec driver converts them into
// ErrExecCommandNotFound ("Command not found") and
// ErrExecCommandNotExecutable ("Command not executable"), so the exit code
// never reaches the caller as data. Both mean the same thing here as a bare
// 127: agent-runtime is not there to run.
func incusExecCommandMissing(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "Command not found") || strings.Contains(msg, "Command not executable")
}

// maxInBoxErrorBytes caps how much of the in-box agent's own error text
// (artifact.json's `error`, stderr) is carried into a returned error or a
// log line. The text comes from inside the box and is untrusted.
const maxInBoxErrorBytes = 1024

// inBoxSecretPatterns scrub credential shapes audit.Redact does not cover:
// bare provider API keys and bearer tokens an engine might echo back in
// its error ("401 for key sk-..."). Over-redaction is fine here.
var inBoxSecretPatterns = []struct {
	pattern *regexp.Regexp
	replace string
}{
	{regexp.MustCompile(`(?i)\bbearer\s+\S+`), "Bearer [REDACTED]"},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`), "[REDACTED-KEY]"},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}`), "[REDACTED-KEY]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}`), "[REDACTED-KEY]"},
}

// scrubInBoxText redacts credential shapes from text produced inside the
// box, then caps it at maxInBoxErrorBytes without splitting a UTF-8 rune.
// Redaction runs first so a secret straddling the cut leaves no prefix.
func scrubInBoxText(s string) string {
	s = audit.Redact(strings.TrimSpace(s))
	for _, p := range inBoxSecretPatterns {
		s = p.pattern.ReplaceAllString(s, p.replace)
	}
	if len(s) <= maxInBoxErrorBytes {
		return s
	}
	const marker = "…"
	cut := maxInBoxErrorBytes - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// inBoxRunStatus maps runInBoxAgentResult's error to RunAgentSkill's gRPC
// status: a box with no runtime is FailedPrecondition, every other failure
// of the run (engine error, unreadable artifact, exec failure) is Internal.
// The message names the run so a caller can find its journal.
func inBoxRunStatus(runID string, err error) error {
	code := codes.Internal
	if errors.Is(err, errInBoxRuntimeMissing) {
		code = codes.FailedPrecondition
	}
	return status.Errorf(code, "agent run %s failed: %v", runID, err)
}

// runInBoxAgentResult executes the in-box agent-runtime over the seeded task
// and reads its artifact back. The agent-runtime + agent-box live in the
// agent-runtime box image; the model/engine/provider key come from the box
// env (secrets-injected). Every failure is returned as an error — the
// synchronous RunAgentSkill maps it to a gRPC status (inBoxRunStatus) and a
// dispatched run (#2023) records it as the dispatch row's failure_reason.
//
// On a non-zero exit, artifact.json is still read: agent-runtime writes the
// engine's own error there ({"error": ...}) before exiting 1 (2 for a launch
// without a run/skill id), and that is the reason the caller needs. Text
// from the box (that error, stderr) is redacted and capped by
// scrubInBoxText before it reaches an error or a log line. engineRes/model
// (#2222) are the run's already-resolved engine (provisionSkillBoxWith) —
// this function only renders them into the exec, it never resolves anything
// itself.
func (s *AgentSkillServer) runInBoxAgentResult(containerName, seedDir, runID, skillID string, engineRes agentengine.Resolved, model string) (string, error) {
	a, err := s.runInBoxAgentRun(containerName, seedDir, runID, skillID, engineRes, model)
	return a.output, err
}

// runInBoxAgentRun is runInBoxAgentResult keeping the artifact's token usage
// too (#3467).
func (s *AgentSkillServer) runInBoxAgentRun(containerName, seedDir, runID, skillID string, engineRes agentengine.Resolved, model string) (inBoxArtifact, error) {
	box := s.inBox()
	if box == nil {
		return inBoxArtifact{}, fmt.Errorf("no container manager to run the in-box agent on %q", containerName)
	}

	_, stderr, exitCode, err := box.ExecWithExitCode(containerName,
		[]string{"bash", "-lc", s.runModeCommand(seedDir, runID, skillID, engineRes, model)})
	if err != nil && !incusExecCommandMissing(err) {
		return inBoxArtifact{}, fmt.Errorf("could not exec the in-box agent on %q: %w", containerName, err)
	}
	if err != nil || exitCode == exitCommandNotFound {
		log.Printf("[agent-skill] agent-runtime not found on %q (image may not ship it yet); stderr=%q",
			containerName, scrubInBoxText(stderr))
		return inBoxArtifact{}, fmt.Errorf("on %q: %w", containerName, errInBoxRuntimeMissing)
	}
	if exitCode != 0 {
		log.Printf("[agent-skill] in-box agent on %q exited %d; stderr=%q", containerName, exitCode, scrubInBoxText(stderr))
		if reason := s.inBoxArtifactError(box, containerName, seedDir); reason != "" {
			return inBoxArtifact{}, fmt.Errorf("in-box agent on %q exited %d: %q", containerName, exitCode, reason)
		}
		return inBoxArtifact{}, fmt.Errorf("in-box agent on %q exited %d (no error recorded in artifact.json)", containerName, exitCode)
	}

	raw, err := box.ReadFile(containerName, seedDir+"/artifact.json")
	if err != nil {
		return inBoxArtifact{}, fmt.Errorf("could not read artifact from %q: %w", containerName, err)
	}
	a, err := parseArtifact(raw)
	if err != nil {
		return inBoxArtifact{}, fmt.Errorf("in-box agent on %q reported an error: %v", containerName, err)
	}
	return a, nil
}

// inBoxArtifactError is the scrubbed `error` artifact.json recorded for a
// run that exited non-zero, or "" when there is no artifact, it does not
// parse, or it records no error.
func (s *AgentSkillServer) inBoxArtifactError(box inBoxRunner, containerName, seedDir string) string {
	raw, err := box.ReadFile(containerName, seedDir+"/artifact.json")
	if err != nil {
		return ""
	}
	var a struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &a) != nil {
		return ""
	}
	return scrubInBoxText(a.Error)
}

// inBox returns the inBoxOps override, else the container manager, else nil.
func (s *AgentSkillServer) inBox() inBoxRunner {
	if s.inBoxOps != nil {
		return s.inBoxOps
	}
	if s.recipes == nil || s.recipes.containers == nil || s.recipes.containers.manager == nil {
		return nil
	}
	return s.recipes.containers.manager
}

// parseArtifactOutput extracts the agent's output JSON from artifact.json
// (written by agent-runtime). A non-empty `error` field is surfaced as an
// error so the run is reported failed. parseArtifact also keeps the usage.
func parseArtifactOutput(raw []byte) (string, error) {
	a, err := parseArtifact(raw)
	return a.output, err
}

// applyAllowedPeersPolicy compiles a skill's allowed_peers into a per-box
// egress NetworkPolicy and stores it (LOG_ONLY). The box's tenant is its name
// (the agent-<skill-id> / <tenant>-container convention the enforcer resolves).
// Best-effort: logs and returns on any error so a policy hiccup never blocks a
// run. No-op when no policy server is wired or the skill declares no peers.
//
// Phase 2 seam: the policy is observe-only here. Dropping non-allowed egress
// in-kernel needs the env-gated eBPF enforcer (CONTAINARIUM_NETWORK_POLICY_*)
// on a Linux backend and a flip to ENFORCE. Also, before ENFORCE is safe the
// allowlist must be broadened to the platform egress the agent legitimately
// needs (daemon API, DNS) — a peer-only allowlist would otherwise strand the
// agent. Tracked in #574.
func (s *AgentSkillServer) applyAllowedPeersPolicy(ctx context.Context, tenant, owner string, skill *pb.AgentSkill) {
	// Gateway pinning (#674 inc 4): when the model-gateway is enabled, every
	// skill box is pinned to it — even one with no allowed_peers — so model
	// calls can ONLY go through the gateway.
	gatewayCIDR := ""
	if s.gateway != nil {
		gatewayCIDR = s.gateway.egressCIDR
	}
	// Default-deny (#750): install a policy for EVERY skill box, not only ones
	// that declare allowed_peers or run under a gateway. A leaf skill
	// (allowed_peers: []) in direct mode still gets a policy whose egress is just
	// the provider domains (+ operator CIDRs), with metadata and intra-tenant
	// denied — so under ENFORCE the box is locked down rather than left with no
	// eBPF program (i.e. unrestricted egress). The empty-allowlist guard below
	// still skips the degenerate "nothing allowed" case.
	if s.netpolicy == nil {
		return
	}
	extraCIDRs, extraDomains, enforce := agentNetworkPolicyConfig()
	policy := compileAllowedPeersPolicy(tenant, skill.AllowedPeers, func(peer string) (string, bool) { return s.resolvePeerIP(owner, peer) }, extraCIDRs, extraDomains, gatewayCIDR, enforce)
	if len(policy.EgressCidrs) == 0 && len(policy.EgressDomains) == 0 {
		// Nothing to allow at all. Skip rather than install an empty allowlist
		// (which, under ENFORCE, denies everything).
		return
	}
	if enforce && len(policy.EgressDomains) == 0 && gatewayCIDR == "" {
		// #611: an armed agent with no model-provider egress is stranded — it
		// can reach its peers but not the Claude/OpenAI API. Default domains
		// prevent this; warn loudly if an operator cleared them. (In gateway
		// mode model egress is the gatewayCIDR, so this doesn't apply.)
		log.Printf("[agent-skill] WARNING: ENFORCE armed for %q with no model egress (CONTAINARIUM_AGENT_EGRESS_DOMAINS empty) — the agent loop may be unable to reach its provider API", tenant)
	}
	// Compile (validate + normalize) before storing — same path the
	// SetNetworkPolicy RPC uses — so a bad operator-supplied egress CIDR is
	// caught here instead of silently dropped by the enforcer's reconcile.
	compiled, err := netpolicy.Compile(policy)
	if err != nil {
		log.Printf("[agent-skill] invalid network policy for %q: %v", tenant, err)
		return
	}
	if err := storeAgentSkillPolicy(ctx, s.netpolicy.Store(), compiled.ToProto()); err != nil {
		log.Printf("[agent-skill] could not set network policy for %q: %v", tenant, err)
	}
}

// a2aDenyNote marks the deny rules compileAllowedPeersPolicy owns (#2140), the
// same way quarantineNote marks auto-quarantine's: a relaunch replaces exactly
// these and leaves every operator-authored rule alone.
const a2aDenyNote = "agent-skill: peer A2A port is daemon-only (#2140)"

// storeAgentSkillPolicy persists a compiled agent-skill policy. Set stores the
// allow-policy but deliberately never writes deny rules (they are owned by
// MutateDenyRules, #660), so the peer A2A-port denies are merged in through
// MutateDenyRules — otherwise they would be silently dropped and never reach
// the kernel.
func storeAgentSkillPolicy(ctx context.Context, store NetworkPolicyStore, p *pb.NetworkPolicy) error {
	if err := store.Set(ctx, p); err != nil {
		return err
	}
	desired := p.GetDenyRules()
	_, err := store.MutateDenyRules(ctx, p.GetTenant(), func(existing []*pb.NetworkPolicyDenyRule) ([]*pb.NetworkPolicyDenyRule, error) {
		return mergeA2ADenyRules(existing, desired), nil
	})
	return err
}

// mergeA2ADenyRules replaces the A2A-port denies in existing (identified by
// a2aDenyNote — stale ones from a previous launch go too) with desired. An
// operator rule already on a peer's CIDR keeps that slot: the kernel holds one
// deny per CIDR, and overwriting it would narrow the operator's block to one
// port. The in-box A2A credential (D1) still holds on that peer either way.
func mergeA2ADenyRules(existing, desired []*pb.NetworkPolicyDenyRule) []*pb.NetworkPolicyDenyRule {
	out := make([]*pb.NetworkPolicyDenyRule, 0, len(existing)+len(desired))
	taken := make(map[string]bool, len(existing))
	for _, r := range existing {
		if r.GetNote() == a2aDenyNote {
			continue
		}
		out = append(out, r)
		taken[strings.TrimSpace(r.GetCidr())] = true
	}
	for _, r := range desired {
		if !taken[r.GetCidr()] {
			out = append(out, r)
		}
	}
	return out
}

// agentNetworkPolicyConfig reads the operator opt-ins for arming enforcement:
//   - CONTAINARIUM_AGENT_NETWORK_POLICY_ENFORCE=1 → compile the policy in
//     ENFORCE mode (drop), instead of the default LOG_ONLY (observe).
//   - CONTAINARIUM_AGENT_EGRESS_CIDRS=cidr,cidr → platform egress the agent
//     legitimately needs (daemon API, DNS resolver) added to every agent box's
//     allowlist, so ENFORCE doesn't strand the agent.
//
// Both default off/empty, so the out-of-the-box behaviour stays observe-only.
// ENFORCE additionally requires the daemon-wide eBPF enforcer to be armed
// (CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT + CONTAINARIUM_NETWORK_POLICY_ENFORCE).
// defaultAgentEgressDomains is the model-provider egress every agent box needs
// so an armed (ENFORCE) policy doesn't strand the loop (#611). All supported
// providers are allowed since a box may run any engine (Claude, Codex, or
// Gemini); the Gemini engine reaches the Gemini API at generativelanguage.googleapis.com.
var defaultAgentEgressDomains = []string{"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com"}

func agentNetworkPolicyConfig() (extraCIDRs, extraDomains []string, enforce bool) {
	enforce = os.Getenv("CONTAINARIUM_AGENT_NETWORK_POLICY_ENFORCE") == "1"
	for _, c := range strings.Split(os.Getenv("CONTAINARIUM_AGENT_EGRESS_CIDRS"), ",") {
		if c = strings.TrimSpace(c); c != "" {
			extraCIDRs = append(extraCIDRs, c)
		}
	}
	// Model-provider egress: operator override, else the provider defaults.
	if raw, ok := os.LookupEnv("CONTAINARIUM_AGENT_EGRESS_DOMAINS"); ok {
		for _, d := range strings.Split(raw, ",") {
			if d = strings.TrimSpace(d); d != "" {
				extraDomains = append(extraDomains, d)
			}
		}
	} else {
		extraDomains = append(extraDomains, defaultAgentEgressDomains...)
	}
	return extraCIDRs, extraDomains, enforce
}

// callerSkillID recovers the skill id of the agent making an A2A call. The
// authenticated token subject wins (an agent box's JWT subject is
// agent-<skill-id>); otherwise it falls back to the caller-asserted value.
func (s *AgentSkillServer) callerSkillID(ctx context.Context, asserted string) string {
	// Use the same gRPC-metadata subject the rest of the server authenticates
	// on (RequireScope / AuthorizeTenant). The authenticated subject is the
	// real boundary; the caller-asserted from_skill_id is only a fallback for
	// non-agent callers (admin/operator), who aren't gated here anyway.
	if subj, _, ok := auth.SubjectFromGRPCContext(ctx); ok && strings.HasPrefix(subj, agentBoxPrefix) {
		return strings.TrimPrefix(subj, agentBoxPrefix)
	}
	return asserted
}

// peerAllowed reports whether the calling skill may send to toPeer per its
// declared allowed_peers. An unknown/empty caller (admin or operator direct
// call, not an agent box) is allowed — for box-originated traffic the eBPF
// egress policy is the hard boundary; this is the API-boundary courtesy check.
func (s *AgentSkillServer) peerAllowed(fromSkillID, toPeerID string) bool {
	if fromSkillID == "" {
		return true
	}
	skill, err := s.catalog.Get(fromSkillID)
	if err != nil {
		return true // unknown caller skill — not ours to gate here
	}
	for _, p := range skill.AllowedPeers {
		if p == toPeerID {
			return true
		}
	}
	return false
}

// resolvePeerIP returns a running peer box's IPv4 address, if any. Used to turn
// an allowed_peer skill id into an egress /32 at launch.
func (s *AgentSkillServer) resolvePeerIP(owner, peerID string) (string, bool) {
	info, err := s.recipes.containers.manager.Get(boxTenantFor(owner, peerID))
	if err != nil || info == nil || info.IPAddress == "" {
		return "", false
	}
	return info.IPAddress, true
}

// compileAllowedPeersPolicy builds a per-box egress NetworkPolicy from a skill's
// allowed_peers: each currently-running peer's box IP becomes an egress /32,
// paired with a deny rule for that peer's A2A port (tcp/a2aPort, #2140) — the
// peer box stays reachable for anything else a skill does, but a task can only
// reach its in-box A2A server through the daemon (D1 in
// docs/architecture/execution-scoped-authorization.md). The deny sits on the
// calling box's egress, so the daemon's own delivery to a box is unaffected.
// Pure (resolution is injected) so it is unit-testable without a daemon. The
// policy is LOG_ONLY — observe, never drop — until Phase 2 enforcement is armed.
//
// gatewayCIDR pins the box to the model-gateway (#674 inc 4): when set, the
// box's model egress is the gateway host (gatewayCIDR — also the daemon API +
// DNS) and the direct provider domains are DROPPED, so a box can't bypass the gateway to
// reach a provider with a key it doesn't hold. When empty (direct mode) the
// box gets the provider domains directly, as before.
func compileAllowedPeersPolicy(tenant string, allowedPeers []string, resolve func(peerID string) (string, bool), extraCIDRs, extraDomains []string, gatewayCIDR string, enforce bool) *pb.NetworkPolicy {
	var cidrs []string
	var deny []*pb.NetworkPolicyDenyRule
	for _, peer := range allowedPeers {
		if ip, ok := resolve(peer); ok {
			cidrs = append(cidrs, ip+"/32")
			deny = append(deny, &pb.NetworkPolicyDenyRule{
				Cidr:  ip + "/32",
				Port:  a2aPort,
				Proto: "tcp",
				Note:  a2aDenyNote,
			})
		}
	}
	// Platform egress the agent legitimately needs (daemon API, DNS) so an
	// armed ENFORCE policy doesn't strand the agent.
	cidrs = append(cidrs, extraCIDRs...)

	// Gateway pinning: allow the gateway host (model calls go here) and serve no
	// direct provider domains. Without a gateway, fall back to direct provider
	// egress.
	domains := extraDomains
	if gatewayCIDR != "" {
		cidrs = append(cidrs, gatewayCIDR)
		domains = nil
	}

	mode := pb.NetworkPolicyMode_NETWORK_POLICY_MODE_LOG_ONLY
	if enforce {
		mode = pb.NetworkPolicyMode_NETWORK_POLICY_MODE_ENFORCE
	}
	return &pb.NetworkPolicy{
		Tenant:           tenant,
		AllowIntraTenant: false,
		EgressCidrs:      cidrs,
		// Direct model-provider egress (resolved to IPs by the enforcer's domain
		// resolver) so the in-box loop can reach the Claude/OpenAI API (#611) —
		// EMPTY in gateway mode, where model calls go through gatewayCIDR instead.
		EgressDomains: domains,
		Mode:          mode,
		AllowMetadata: false,
		DenyRules:     deny,
		Source:        "agent-skill",
	}
}

// SendAgentTask delegates a task to a running peer agent over A2A and returns
// the peer's artifact (Phase 1 transport). Gated on agents:call.
//
// Phase 2 will enforce that to_peer_id is in the from-skill's allowed_peers and
// that network policy permits the hop (the eBPF "trust fabric"); in Phase 1 the
// send is best-effort. The peer's in-box A2A server (which receives the task)
// is the agent-runtime image's job — until it lands, a call to a real box
// reaches no listener and returns Unavailable. The transport itself is wired
// and unit-tested (see a2a_client_test.go).
func (s *AgentSkillServer) SendAgentTask(ctx context.Context, req *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsCall); err != nil {
		return nil, err
	}
	if req.ToPeerId == "" {
		return nil, status.Error(codes.InvalidArgument, "to_peer_id is required")
	}
	// A run-bound caller journals only into its own run (#2096): stamp an
	// absent run_id with the token's claim, refuse a different one.
	runID, err := taskRunID(ctx, req.GetRunId())
	if err != nil {
		return nil, err
	}
	req.RunId = runID
	// run_id names a directory of the peer's run journal (#2095), so it must
	// have the same shape RunAgentSkill/RunCrew accept. Empty is allowed: the
	// task is simply not journaled on the peer.
	if req.GetRunId() != "" {
		if _, err := resolveRunID(req.GetRunId()); err != nil {
			return nil, err
		}
	}

	if err := refuseOutsideSender(ctx); err != nil {
		s.auditHop(ctx, req.GetTraceId(), req.GetFromSkillId(), req.ToPeerId, "denied", "sender not authorized")
		return nil, err
	}

	// Enforce allowed_peers at the API boundary (Phase 2). The real caller is
	// the authenticated token subject when it's an agent box (agent-<skill-id>);
	// fall back to the caller-asserted from_skill_id otherwise. This is
	// defense-in-depth + fail-fast UX — the hard boundary for raw box-originated
	// traffic is the eBPF egress policy compiled from allowed_peers.
	caller := s.callerSkillID(ctx, req.FromSkillId)

	// Correlation id for the whole delegation: honor a caller-threaded id
	// (a crew, Phase 3), else generate one. Every audit record for this hop
	// shares it.
	trace := req.TraceId
	if trace == "" {
		trace = genTraceID()
	}

	target, scoped, routeErr := s.graphPeerTarget(runID, caller, req.ToPeerId)
	if routeErr != nil {
		return nil, routeErr
	}
	if err := s.authorizeBoxSender(ctx, runID, req.ToPeerId, scoped); err != nil {
		s.auditHop(ctx, trace, caller, req.ToPeerId, "denied", "sender not authorized")
		return nil, err
	}
	if !scoped && !s.peerAllowed(caller, req.ToPeerId) {
		s.auditHop(ctx, trace, caller, req.ToPeerId, "denied", "not in allowed_peers")
		return nil, status.Errorf(codes.PermissionDenied,
			"skill %q is not permitted to call peer %q (not in its allowed_peers)", caller, req.ToPeerId)
	}

	// The peer's in-box A2A server takes tasks only from the daemon (#2125) —
	// which is what stops a box from posting to a peer itself and walking
	// around the run_id check above. Resolved before the peer is contacted:
	// without the credential there is no deliverable task.
	// A crew run's boxes are named for its owner; a graph node's are
	// per-run instances with no owner.
	owner := ""
	if !scoped {
		owner = s.runOwner(runID)
	}
	secret := s.boxA2ASecret(boxContainerFor(owner, target), target)
	if secret == "" {
		s.auditHop(ctx, trace, caller, req.ToPeerId, "failed", "no A2A credential for peer")
		return nil, status.Errorf(codes.Internal,
			"cannot authenticate to peer %q: the daemon holds no A2A credential for it", req.ToPeerId)
	}

	baseURL, _, err := s.resolvePeerA2A(owner, target)
	if err != nil {
		s.auditHop(ctx, trace, caller, req.ToPeerId, "unreachable", err.Error())
		return nil, err
	}

	task := agentTaskFor(caller, req.ToPeerId, req)
	art, err := sendA2ATask(ctx, baseURL, task, secret)
	if err != nil {
		// A refused credential is not an unreachable peer: that box is serving,
		// it just does not recognize this daemon (seeded by another one, or
		// before a signing-key rotation). Reporting it as Unavailable would
		// send an operator hunting a network fault; Internal, carrying the
		// peer's own words, points at the box that needs reprovisioning.
		code, outcome := codes.Unavailable, "failed"
		if errors.Is(err, errA2AUnauthorized) {
			code, outcome = codes.Internal, "unauthorized"
		}
		s.auditHop(ctx, trace, caller, req.ToPeerId, outcome, err.Error())
		return nil, status.Errorf(code, "deliver task to peer %q: %v", req.ToPeerId, err)
	}
	s.auditHop(ctx, trace, caller, req.ToPeerId, "delivered", "")
	return &pb.SendAgentTaskResponse{Artifact: art, TraceId: trace}, nil
}

// agentTaskFor shapes the A2A task SendAgentTask delivers to a peer. run_id is
// forwarded so the peer's runtime journals the task under the caller's run
// (#2095).
func agentTaskFor(caller, toPeerID string, req *pb.SendAgentTaskRequest) *pb.AgentTask {
	return &pb.AgentTask{
		Id:        "task-" + caller + "-" + toPeerID,
		InputJson: req.GetInputJson(),
		RunId:     req.GetRunId(),
	}
}

// genTraceID returns a random 128-bit hex correlation id for an A2A run.
func genTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand failure is effectively impossible; fall back to a time nonce so
		// the trace is still non-empty rather than colliding on "".
		return fmt.Sprintf("t%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// auditHop records one A2A delegation under the shared trace id. Best-effort:
// audit must never fail the call. No-op until the audit store is wired.
//
// #1678 — an A2A call is agent-performed: username (from) is the agent's own
// synthetic subject, so this also resolves and records the dispatching
// human (auth.RootActor, walked from the caller's delegation chain) and the
// acting token's jti, per the AC that every agent-performed action records
// both.
func (s *AgentSkillServer) auditHop(ctx context.Context, trace, from, to, outcome, detail string) {
	if s.audit == nil {
		return
	}
	username := from
	if username == "" {
		username = "_unknown"
	}
	payload, _ := json.Marshal(map[string]string{
		"trace_id": trace,
		"from":     from,
		"to":       to,
		"outcome":  outcome,
		"detail":   detail,
	})

	actor, delegationChain, tokenID := auditAttributionFromContext(ctx)

	if err := s.audit.Log(ctx, &audit.AuditEntry{
		Username:        username,
		Action:          "agent.a2a_call",
		ResourceType:    "agent_skill",
		ResourceID:      to,
		Detail:          string(payload),
		Actor:           actor,
		DelegationChain: delegationChain,
		TokenID:         tokenID,
	}); err != nil {
		log.Printf("[agent-skill] audit A2A hop %q->%q: %v", from, to, err)
	}
}

// ---- run-lease audit rows (#1817, design §5) --------------------------------
//
// Two rows per run, both ResourceType "agent_skill_run" with the run id as
// ResourceID and RunID. Detail is marshalled from the named structs below
// rather than a map, so the shape an operator queries is declared in one place
// and a typo is a compile error.

// runLeaseCredential is one minted credential as it appears in an audit row.
// Exp is RFC3339 so a reader can tell when the credential dies on its own,
// independent of whether the revoke landed.
type runLeaseCredential struct {
	Kind string `json:"kind"`
	JTI  string `json:"jti"`
	Exp  string `json:"exp"`
}

// runLeaseIssueDetail is the Detail of agent.run_lease_issue: what this run was
// given, and where.
type runLeaseIssueDetail struct {
	RunID       string               `json:"run_id"`
	Box         string               `json:"box"`
	Credentials []runLeaseCredential `json:"credentials"`
	// Engine is the run's resolved engine (#2222), its EnvValue name — "" for
	// AGENT_ENGINE_UNSPECIFIED (direct mode, no engine named), matching what
	// an auditor reading the daemon's own CONTAINARIUM_AGENT_ENGINE export
	// would see rather than the proto enum's numeric value.
	Engine string `json:"engine,omitempty"`
}

// runLeaseEndDetail is the Detail of agent.run_lease_end: what actually
// happened when the run's authority was taken back.
type runLeaseEndDetail struct {
	RunID       string   `json:"run_id"`
	Reason      string   `json:"reason"`
	Revoked     []string `json:"revoked"`
	Unrevoked   []string `json:"unrevoked"`
	Wiped       bool     `json:"wiped"`
	DirsRemoved bool     `json:"dirs_removed"` // #1860: the seed dir + workspace are gone
	Errors      []string `json:"errors"`
}

func runLeaseIssuePayload(lease runlease.Lease, engine pb.AgentEngine) string {
	d := runLeaseIssueDetail{
		RunID:       lease.RunID,
		Box:         lease.Box,
		Credentials: make([]runLeaseCredential, 0, len(lease.Credentials)),
		Engine:      agentengine.EnvValue(engine),
	}
	for _, c := range lease.Credentials {
		d.Credentials = append(d.Credentials, runLeaseCredential{
			Kind: string(c.Kind), JTI: c.JTI, Exp: c.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}
	b, _ := json.Marshal(d)
	return string(b)
}

func runLeaseEndPayload(lease runlease.Lease, reason string, out runlease.Outcome) string {
	d := runLeaseEndDetail{
		RunID:  lease.RunID,
		Reason: reason,
		// Non-nil so the row reads "nothing here" rather than JSON null.
		Revoked:     append([]string{}, out.Revoked...),
		Unrevoked:   append([]string{}, out.Unrevoked...),
		Wiped:       out.Wiped,
		DirsRemoved: out.DirsRemoved,
		Errors:      make([]string, 0, len(out.Errs)),
	}
	for _, err := range out.Errs {
		d.Errors = append(d.Errors, err.Error())
	}
	b, _ := json.Marshal(d)
	return string(b)
}

// auditRunLease writes one run-lease row. Best-effort and a no-op until the
// audit store is wired, exactly like auditHop.
//
// TokenID stays the CALLER's jti (auditAttributionFromContext): "what did this
// credential do" must keep meaning the credential that made the call. The jtis
// this run was issued live in Detail.
//
// Both rows are written on a context detached from the caller's and bounded by
// auditWriteBudget — the detach and the deadline live HERE, in the one place
// both call sites go through, so neither can get one without the other:
//
//   - Detached, because a run lease exists precisely for the caller-cancel
//     path. On the RPC context the issue row would be the single write that
//     fails exactly when the cancellation happens, leaving a run with an end
//     row and no issue row.
//   - Bounded, because the write takes a global advisory lock with no timeout
//     of its own (see auditWriteBudget).
//
// Attribution still comes off the ORIGINAL ctx: WithoutCancel keeps the
// values (gRPC metadata, claims) and drops only the cancellation.
func (s *AgentSkillServer) auditRunLease(ctx context.Context, action, runID, detail string) {
	if s.audit == nil {
		return
	}
	username, _, _ := auth.SubjectFromGRPCContext(ctx)
	if username == "" {
		username = "_unknown"
	}
	actor, delegationChain, tokenID := auditAttributionFromContext(ctx)

	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteBudget)
	defer cancel()

	if err := s.audit.Log(wctx, &audit.AuditEntry{
		Username:        username,
		Action:          action,
		ResourceType:    "agent_skill_run",
		ResourceID:      runID,
		Detail:          detail,
		Actor:           actor,
		DelegationChain: delegationChain,
		TokenID:         tokenID,
		RunID:           runID,
	}); err != nil {
		log.Printf("[agent-skill] audit %s for run %q: %v", action, runID, err)
	}
}

// auditAttributionFromContext resolves the #1678 audit attribution fields
// from an authenticated request context: actor is the root human/service
// principal at the base of the caller's delegation chain (auth.RootActor),
// delegationChain is that chain's own JSON serialization (kept for full
// depth reconstruction beyond what the flat actor column shows), and
// tokenID is the acting token's jti. All three are "" when the context
// carries no delegation claim / no jti — the valid, backward-compatible
// case for a direct (non-delegated) or pre-#1677/#1678 caller.
//
// Extracted as a pure function (no audit.Store dependency) specifically so
// it's unit-testable without a live Postgres — auditHop's own Log() call
// only runs against a real *audit.Store, which the test suite can't fake.
func auditAttributionFromContext(ctx context.Context) (actor, delegationChain, tokenID string) {
	if act, ok := auth.ActFromGRPCContext(ctx); ok {
		actor = auth.RootActor(act)
		if encoded, err := json.Marshal(act); err == nil {
			delegationChain = string(encoded)
		}
	}
	tokenID, _ = auth.JTIFromGRPCContext(ctx)
	return actor, delegationChain, tokenID
}

// resolvePeerA2A finds a running peer's in-box A2A base URL and its agent card.
// The peer is addressed by skill id; its box is the one the run's owner has
// for that skill (boxTenantFor: agent-<skill-id> when the run has no owner).
// A peer is never looked up in another owner's box or the shared one on
// behalf of an owned run. Returns FailedPrecondition when
// the peer is not running.
func (s *AgentSkillServer) resolvePeerA2A(owner, peerID string) (string, *pb.AgentCard, error) {
	skill, err := s.catalog.Get(peerID)
	if err != nil {
		return "", nil, status.Error(codes.NotFound, err.Error())
	}
	name := boxTenantFor(owner, peerID)
	info, err := s.recipes.containers.manager.Get(name)
	if err != nil || info == nil || info.IPAddress == "" {
		return "", nil, status.Errorf(codes.FailedPrecondition,
			"peer %q is not running (no box %q with an IP); run it first with 'containarium agent run %s'",
			peerID, name+"-container", peerID)
	}
	baseURL := fmt.Sprintf("http://%s:%d", info.IPAddress, a2aPort)
	return baseURL, skill.AgentCard, nil
}

// buildAgentSeedScript writes the skill's system prompt, scoped token, task
// input, and agent card under agentSeedDir with restrictive permissions. The
// agent card lets the box's A2A server (Phase 1) serve it for peer discovery.
// Values are single-quote escaped (shellSingleQuote, from recipe_server.go) to
// prevent shell injection.
func buildAgentSeedScript(seedDir, systemPrompt, token, inputJSON, cardJSON string) string {
	if inputJSON == "" {
		inputJSON = "{}"
	}
	if cardJSON == "" {
		cardJSON = "{}"
	}
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString("umask 077\n")
	fmt.Fprintf(&b, "mkdir -p %s\n", seedDir)
	fmt.Fprintf(&b, "printf '%%s' %s > %s/system_prompt.txt\n", shellSingleQuote(systemPrompt), seedDir)
	fmt.Fprintf(&b, "printf '%%s' %s > %s/token\n", shellSingleQuote(token), seedDir)
	fmt.Fprintf(&b, "printf '%%s' %s > %s/input.json\n", shellSingleQuote(inputJSON), seedDir)
	fmt.Fprintf(&b, "printf '%%s' %s > %s/agent-card.json\n", shellSingleQuote(cardJSON), seedDir)
	fmt.Fprintf(&b, "chmod 600 %s/token\n", seedDir)
	return b.String()
}
