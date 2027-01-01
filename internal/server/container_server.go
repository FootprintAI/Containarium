package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/boxlifecycle"
	"github.com/footprintai/containarium/internal/capabilities"
	"github.com/footprintai/containarium/internal/capacity"
	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/controller"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/internal/guacamole"
	"github.com/footprintai/containarium/internal/integrity"
	"github.com/footprintai/containarium/internal/metrics/cloudexport"
	"github.com/footprintai/containarium/internal/metrics/platformstats"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/poolcapacity"
	"github.com/footprintai/containarium/internal/proofpack"
	"github.com/footprintai/containarium/internal/releasecheck"
	"github.com/footprintai/containarium/internal/releases"
	"github.com/footprintai/containarium/internal/runlease"
	"github.com/footprintai/containarium/internal/safecast"
	"github.com/footprintai/containarium/internal/secrets"
	"github.com/footprintai/containarium/internal/sshauthz"
	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/internal/tracker"
	"github.com/footprintai/containarium/internal/tracker/submit"
	"github.com/footprintai/containarium/pkg/core/backup"
	"github.com/footprintai/containarium/pkg/core/box"
	boxlxc "github.com/footprintai/containarium/pkg/core/box/lxc"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/network"
	"github.com/footprintai/containarium/pkg/core/ostype"
	"github.com/footprintai/containarium/pkg/core/stacks"
	"github.com/footprintai/containarium/pkg/core/zfskey"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/footprintai/containarium/pkg/version"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// PendingCreation tracks an async container creation
// ensureJumpServerAccount is the create path's host-side jump account step,
// a variable so tests can stand it in for useradd on the test host.
var ensureJumpServerAccount = container.EnsureJumpServerAccount

// deleteJumpServerAccount is its removal by the delete cascade, a seam too.
var deleteJumpServerAccount = container.DeleteJumpServerAccount

type PendingCreation struct {
	Username     string
	StartedAt    time.Time
	Error        error
	Done         bool
	Provisioning bool // container is running but installing stack/packages
	// Cancelled records that a DeleteContainer arrived while this creation
	// was still in flight (#1035). Provisioning runs for minutes; a delete
	// pulls the instance out from under the goroutine, which then fails with
	// "Instance not found" — indistinguishable, in the journal, from a
	// genuine create failure. Flagging the cancellation lets the goroutine
	// log what actually happened, and keeps the doomed creation out of the
	// CREATING/ERROR state that Get/List would otherwise report.
	Cancelled bool
	// cancelKept records that a delete which met this cancelled create
	// reported success, so a delete that fails no longer reverts the
	// cancellation (#4838).
	cancelKept bool
	// deletes counts the deletes that met this create before it finished and
	// are still undecided; deletesEnded is closed when none is. finished says
	// it waits for no further one, and lateCancel that Cancelled was set by
	// such a later delete (#4924). Guarded by pendingMu.
	deletes      int
	deletesEnded chan struct{}
	finished     bool
	lateCancel   bool
	// boxDeleted: a delete that met this create removed the box here, so the
	// cancellation stays although that delete returned an error.
	boxDeleted bool
	// seq orders this create among the daemon's creates, forwarded ones
	// included (nextForwardedCreationSeq).
	seq uint64
	// superseded records that a newer create was accepted while this one was
	// still in flight, so a failure of this one is not reported (#4556).
	superseded bool
	// newerPeer is the backend the latest of those creates was sent to, ""
	// when it ran here; newerSeq is its number (#4847). Guarded by pendingMu.
	newerPeer string
	newerSeq  uint64

	// forwardRunning counts the newer creates of the user being sent to a
	// peer. With localRunning it says whether a repeated delete can answer
	// (#4838). Guarded by pendingMu.
	forwardRunning int

	// The rest says whether the box this create finishes after a delete may
	// be removed (#4840). Guarded by pendingMu.
	localRunning int    // other creates of the user now running on this daemon
	localMadeSeq uint64 // when the latest of them to succeed did
	deletedSeq   uint64 // latest delete that succeeded on this daemon
	removing     bool   // the late box is being removed
}

// active reports whether this creation is still legitimately in flight —
// neither finished nor cancelled by a delete. Read/List overlays must use
// this rather than !Done, or a cancelled create keeps reporting CREATING
// for the rest of its (now pointless) provisioning run.
func (p *PendingCreation) active() bool { return p != nil && !p.Done && !p.Cancelled }

// endedByDelete reports whether the finished create is to act on its
// cancellation. Not on that of a delete which met it after it had finished and
// has not succeeded: that one finds the box and removes it itself, or is
// refused. Call with pendingMu held.
func (p *PendingCreation) endedByDelete() bool {
	return p.Cancelled && (!p.lateCancel || p.cancelKept || p.boxDeleted)
}

// ContainerServer implements the gRPC ContainerService
type ContainerServer struct {
	// accountRemovals are the host accounts of deleted boxes being removed.
	accountRemovals accountRemovals
	// grantRemovals are the same for the boxes' collaborators: until one has
	// ended the owner's grants count for nothing and none is added.
	grantRemovals accountRemovals
	// routeListings are, by container name, the cleanups that have not read
	// yet which routes and ports were the deleted box's.
	routeListings     accountRemovals
	nativeTenantReady func() bool
	// boxStarted, when set, runs after StartContainer starts a box (#3762).
	boxStarted func(username string)
	pb.UnimplementedContainerServiceServer
	// systemInfoFn overrides the local GetSystemInfo probe in ListBackends.
	// Nil in production; a test seam for a wedged local incusd (#2318).
	systemInfoFn func(context.Context, *pb.GetSystemInfoRequest) (*pb.GetSystemInfoResponse, error)
	// TrackerService is its own proto service (tracker.proto), not part
	// of ContainerService — embedding its Unimplemented server here lets
	// ContainerServer satisfy pb.TrackerServiceServer without a
	// second struct, since TrackerService's handlers already need
	// secretsStore for the broker-only credential cross-check.
	pb.UnimplementedTrackerServiceServer
	manager *container.Manager
	// boxBackend is the runtime-neutral seam over the box substrate. Today it
	// wraps the same *container.Manager (LXC/incus); a K8s backend slots in
	// here behind a build tag. Box-lifecycle operations (Create/Get/…) route
	// through it; the LXC-specific surface (Exec, config keys, security scans,
	// app hosting) still calls manager directly during the transition.
	boxBackend box.BoxBackend
	// boxWriter, when non-nil (k8s runtime + operator enabled), makes the
	// imperative create path write a Box CR instead of calling boxBackend
	// directly — the operator then reconciles it, so both the imperative and
	// declarative paths converge on one builder (#995, slice 4).
	boxWriter *controller.BoxWriter
	// keyProvider supplies per-tenant ZFS encryption keys. Nil on a
	// daemon with no key custody configured — which is every OSS daemon
	// today — in which case an encrypted create is refused rather than
	// silently producing plaintext (#1198). The lifecycle hooks that
	// consume it land in #1199/#1201.
	keyProvider zfskey.KeyProvider
	// encryption carries the per-tenant dataset hooks (#1199/#1201). A
	// nil value is a valid no-op receiver, so the lifecycle paths do not
	// branch on whether encryption is configured.
	encryption *encryptionHooks
	// snapshots is the container-snapshot surface (#1160). nil when the
	// storage backend is not ZFS, which the handlers report rather than
	// panic on.
	snapshots *snapshotOps
	// collaboratorManager is installed at startup or, after a degraded
	// start, by the late-install helper (#3330), so it is read through
	// loadCollaboratorManager. collaboratorsPending is set while that
	// install is pending: the collaborator RPCs answer UNAVAILABLE.
	collaboratorManager  atomic.Pointer[container.CollaboratorManager]
	collaboratorsPending atomic.Bool
	// collabSkipped remembers owners whose box was deleted while the
	// collaborator store was pending; their grants are removed when it
	// installs (#4565). removeGrantsFn is a test seam; nil means
	// cm.RemoveAllCollaborators.
	collabSkipped  collabSkippedDeletes
	removeGrantsFn func(cm *container.CollaboratorManager, owner string) error
	// sshKeys is the ssh_keys registry the key write paths record into
	// (#2517, ssh_key_registry.go), read through loadSSHKeyRegistry. Nil
	// when the daemon has no Postgres; installed late after a degraded
	// start (#3330).
	sshKeys atomic.Pointer[sshKeyRegistryRef]
	// collabAccess and hostSessionKill are test seams for
	// TerminateUserSessions (terminate_user_sessions.go); nil means the
	// collaborator store and container.TerminateJumpAccountSessions.
	collabAccess    collaboratorAccess
	hostSessionKill func(account string) bool
	// sshKeyNow and authorizedKeys are test seams for the key write paths;
	// zero values mean time.Now and the host's real authorized_keys files.
	sshKeyNow      func() time.Time
	authorizedKeys authorizedKeysOps
	// Box code-run reader (#2123, box_run_log.go). All four are test seams:
	// boxRunExec replaces the container manager's exec, boxRunCollaborator
	// the collaborator lookup, boxRunLogDir agent-box's log dir, and
	// boxRunPoll the follow poll interval. Zero values mean production.
	boxRunExec boxScriptFunc
	// agentBoxBaseURL overrides where RefreshBoxHook downloads releases from
	// (test seam; empty means $CONTAINARIUM_AGENT_BOX_BASE_URL, then the
	// project's GitHub releases).
	agentBoxBaseURL    string
	boxRunCollaborator collaboratorCheckFunc
	boxRunLogDir       string
	// boxRunAuditDir is the box path of the run audit directory the command
	// event feed is read from (#3582); empty means runhook.AuditDir.
	boxRunAuditDir string
	boxRunPoll     time.Duration
	// TailBoxLogs (#3643, box_logs.go) shares boxRunExec, boxRunCollaborator
	// and boxRunPoll above. boxLogsState reports whether the box is running
	// (nil: the container manager's state) and boxLogsRoot is the collection
	// script's filesystem root (empty in production); both are test seams.
	boxLogsState func(username string) (running bool, err error)
	boxLogsRoot  string
	// boxRunStartExec is StartBoxRun's own exec seam (#2193), separate from
	// boxRunExec: production needs to run AS the box's own Linux user (so the
	// spawned engine reads that user's credentials and the files it creates
	// are owned the same way an SSH-driven `code run` leaves them), which
	// means wrapping the script in `su - <username> -c`. That wrapping is a
	// production-exec-layer detail, not something boxRunStartScript's own
	// text should encode — a test target has no real multi-user box to su
	// into, so it sets this directly to a plain `sh -c` runner, exactly like
	// boxRunExec's existing tests do for List/Tail.
	boxRunStartExec boxRunStartFunc
	// boxRunTokenInstall is the run-token install seam (box_run_token_install.go).
	boxRunTokenInstall boxRunTokenInstallFunc
	// boxRunTokenPending holds the (box, name) keys whose start gave up waiting
	// for its token install while that install is still running (#3622). A new
	// start of such a name is refused until the install has finished and its
	// token is removed (box_run_token_install.go).
	boxRunTokenPending sync.Map // key: box+":"+name -> struct{}

	// WriteBoxFile (#3548, box_file_write.go). boxFileWrite is the file API
	// seam (nil: the container manager's WriteFile) and boxFileStageDir where
	// the root-made staging file goes (empty: /tmp); tests set both.
	boxFileWrite    boxFileWriteFunc
	boxFileStageDir string
	// boxFileWriteStream is the streaming file API seam of WriteBoxFileStream
	// (box_file_stream.go; nil: the container manager's WriteFileStream).
	boxFileWriteStream boxFileStreamWriteFunc

	// approvalSecret is what box approval keys are derived from (#2184,
	// box_run_inputs.go): the daemon's JWT secret, set by DualServer. Nil
	// leaves the approval RPCs Unavailable. runInputConfirmWait is a test
	// seam for how long AnswerRunInput waits for the box's response; zero
	// means the default.
	approvalSecret      []byte
	runInputConfirmWait time.Duration
	// runInputJournalCap is a test seam for maxRunInputJournal; zero means
	// the default.
	runInputJournalCap int64

	// Per-run checkout sweep (#3296, box_run_checkout_sweep.go).
	// runCheckoutMaxAge is --run-checkout-max-age (0 = off), meaningful only
	// once SetRunCheckoutMaxAge set runCheckoutMaxAgeSet; unset means the
	// default. The rest are test seams, nil in production: runCheckoutNow the
	// clock, runCheckoutHomes the box users' home lookup, runCheckoutBoxes the
	// box list (and per-box status), runCheckoutLog the logger.
	runCheckoutMaxAge    time.Duration
	runCheckoutMaxAgeSet bool
	runCheckoutNow       func() time.Time
	runCheckoutHomes     func(box string, users []string) (map[string]string, error)
	runCheckoutBoxes     func(ctx context.Context) ([]box.BoxStatus, error)
	runCheckoutLog       func(format string, args ...any)
	runCheckoutLocks     sync.Map // key: box name -> *sync.Mutex

	// Skill-set re-apply (#3374, box_run_skill_sets.go). boxSkillSetsInstall is
	// the install step's seam: production runs the shared installer script as
	// the box user through boxRunStartExec; tests run the real installer against
	// a temp home. boxSkillSetLocks is the per-box gate (boxSkillSetGate): an
	// apply holds it for writing, a run start for reading (#3510).
	boxSkillSetsInstall boxSkillSetsInstallFunc
	// sdlcSkillsBaseURL overrides where signed skills releases are read from
	// (tests); nil means the environment, then the built-in default.
	sdlcSkillsBaseURL *string
	// boxBootstrapExec is ApplyBoxBootstrap's exec seam (#3694,
	// box_bootstrap_apply.go): production is `su - <user>` through the
	// container manager, keeping the bundle script's exit code.
	boxBootstrapExec boxBootstrapExecFunc
	// boxBootstrapLocks: one ApplyBoxBootstrap per box at a time.
	boxBootstrapLocks sync.Map       // key: box name -> *sync.Mutex
	boxHookLocks      sync.Map       // key: box name -> *sync.Mutex; one agent-box refresh at a time
	boxSkillSetLocks  sync.Map       // key: box name -> *sync.RWMutex
	boxGateHolders    boxGateHolders // who holds each box's gate (run starts, an apply), for a refused apply's reason and message (#3530, #3537)
	// skillSetsApplyLease overrides the apply marker's lease
	// (sdlcskills.ApplyMarkerLease) for tests; 0 = the default (#3529).
	skillSetsApplyLease time.Duration

	// boxRunToolAccess overrides how StartBoxRun reads the tool-access level
	// recorded for a box (#2944): "" = none recorded, so the run keeps the
	// owner's identity. Tests set it; production reads the Incus config.
	boxRunToolAccess      func(ctx context.Context, username string) (string, error)
	boxRunEnsureToolchain func(username string) error // test seam; production uses manager
	// boxRunLocks serializes StartBoxRun's check-then-write span (collision
	// check through record write) per (box, name) (#2260 review: concurrent
	// calls for the same not-yet-existing name could both pass the collision
	// check, then race on the log truncate and the record write, corrupting
	// the log and orphaning a PID with no record naming it). sync.Map's zero
	// value is ready to use — no constructor needed, so test literals that
	// build a bare &ContainerServer{} still get correct serialization.
	boxRunLocks      sync.Map // key: box+":"+name -> *sync.Mutex
	boxRunBoxLocks   sync.Map // key: box -> *sync.RWMutex; exclusive starts take it for writing (#3805)
	emitter          *events.Emitter
	pendingCreations map[string]*PendingCreation
	pendingMu        sync.RWMutex
	// forwardedCreations: username -> the create forwarded to a peer and
	// still in flight there (#4250), guarded by forwardedMu. forwardedSeq
	// numbers creates so an older answer cannot replace a newer one (#4536).
	// See forwarded_creation.go.
	forwardedCreations map[string]*forwardedCreation
	forwardedMu        sync.Mutex
	// forwardedDeletes: username -> peer -> number of the last delete that
	// acted on it (#4558), guarded by forwardedMu.
	forwardedDeletes map[string]map[string]uint64
	// sentDeletes: username -> the deletes that named no backend (#4803),
	// guarded by forwardedMu.
	sentDeletes  map[string][]sentDelete
	forwardedSeq atomic.Uint64
	// Monitoring URLs (set by DualServer after setup)
	victoriaMetricsURL string
	grafanaURL         string
	// Alerting (set by DualServer after setup)
	// alerts is the alert rule, manager and delivery family; installed at
	// startup or late (#3334), read atomically on every call.
	alerts             alertFamilyState
	alertWebhookURL    string
	alertWebhookSecret string
	hostRelayURL       string                          // e.g. "http://10.100.0.1:8080/internal/alert-relay"
	hostRelayToken     string                          // bearer token for hostRelayURL
	alertRelayConfigFn func(webhookURL, secret string) // callback to update gateway relay config
	coreServices       *CoreServices
	hostAddr           HostAddressResolver // host-known box addresses for the source-IP map (#3774)
	daemonConfigStore  daemonConfigKV
	peerPool           *PeerPool
	// backupMgr is the backup core's read side, wired in for the metrics
	// export collector's backup-health series (set by DualServer after
	// setup, #2294) — nil-safe like peerPool/alertStore above. Not used
	// for anything but SetBackupManager's seam into serverPlatformSources.
	backupMgr *backup.Manager
	// Cloud-native metrics export (#1069). metricsExportMu guards the
	// in-memory config so SetMetricsExport/GetMetricsExport round-trip
	// without a daemon restart; daemonConfigStore (when present) makes
	// the toggle survive one. metricsExportSinks maps a provider enum
	// value to its Sink so the enable-time credential probe is
	// injectable in tests without touching real GCP ADC. Both are wired
	// once at startup (DualServer calls SetMetricsExportSinks with the
	// real gcpSink) and otherwise left nil, which GetMetricsExport
	// treats as "never configured" and SetMetricsExport treats as
	// Unimplemented for that provider.
	metricsExportMu           sync.RWMutex
	metricsExportConfig       cloudexport.Config
	metricsExportConfigLoaded bool
	metricsExportSinks        map[pb.CloudMetricsProvider]cloudexport.Sink
	// metricsExportCollector is the running host-series export pipeline
	// (#1070), non-nil only while export is enabled. SetMetricsExport
	// starts it on enable and stops it on disable; GetMetricsExport reads
	// its health. Guarded by metricsExportMu, same as the config/sinks it
	// lives beside — one lock for the whole export subsystem.
	metricsExportCollector *cloudexport.CloudExportCollector
	// metricsExportBuilder is a test seam over buildMetricsExportCollector:
	// the real builder dials Incus and needs a live Manager, so server-
	// level tests inject a fake that returns a collector over fake
	// sources/exporter. nil in production (the real builder runs).
	metricsExportBuilder func(ctx context.Context, cfg cloudexport.Config, sink cloudexport.Sink) (*cloudexport.CloudExportCollector, error)
	// platformStats accumulates platform-domain facts (#1082 API
	// request/error counts today; #1083/#1084 add more) for the platform
	// metric group to observe at export tick. Recorded on the gRPC
	// unary-interceptor hot path (DualServer wires
	// platformstats.UnaryInterceptor over this same instance), read
	// through cloudexport.PlatformSources by buildMetricsExportCollector.
	// Lock-free (atomic counters inside), so no mutex needed here.
	platformStats *platformstats.Stats
	// localHealthCheckFn overrides localBackendHealthy's real Incus liveness
	// probe (#920) — set by tests to simulate a wedged/unresponsive local
	// backend without a live Incus daemon. nil in production; the real probe
	// runs.
	localHealthCheckFn func() bool
	// localHealthOnce / localHealthState: the debounced, single-flight local
	// liveness verdict behind localBackendHealthy (#2317). Built lazily on first
	// use so the env override is read once.
	localHealthOnce  sync.Once
	localHealthState *localHealth
	// CPU overcommit admission (#1029 direction 2). cpuOvercommitFactor is the
	// ceiling multiple of physical cores a host may commit; <= 0 disables the
	// gate (the default). cpuOvercommitEnforce=false makes an enabled gate
	// advisory (log-only). hostCoresFn is a test seam for the host's physical
	// core count (mirrors localHealthCheckFn); nil reads Incus in production.
	// See cpu_admission.go.
	cpuOvercommitFactor  float64
	cpuOvercommitEnforce bool
	hostCoresFn          func() (float64, error)
	// cpuReservations closes the #1588 check-then-act race: admitCPUCapacity
	// reads a snapshot of committed cores with no lock held across the
	// caller's subsequent mutation, so two concurrent admits against the
	// same host can each pass against a stale snapshot and jointly exceed
	// the ceiling. Every admitted (or advisory-logged) request reserves its
	// cores here for the duration of the caller's mutation; a later admit
	// checks committed cores plus every other tenant's live reservation, not
	// just the real (possibly stale) committed total. The caller releases
	// its reservation once the mutation concludes, success or failure — see
	// admitCPUCapacity's returned release func. cpuReservationTTL is a
	// safety net, not the primary mechanism: a caller whose completion this
	// package can't observe (the k8s Box-CR reconciliation path) never
	// calls release, and would otherwise hold a reservation forever.
	cpuReservationsMu sync.Mutex
	cpuReservations   map[string]cpuReservation
	// nowFn overrides cpuNow's real time.Now() (mirrors hostCoresFn /
	// localHealthCheckFn above) so a test can exercise reservation TTL
	// expiry without an actual 10-minute wait. nil in production.
	nowFn             func() time.Time
	cpuReservationSeq uint64
	// capacityStore holds this backend's spare-capacity advertise/withdraw
	// state + local policy (#680). Lazily initialized so an unwired server
	// (tests) still answers GetCapacityHeadroom with "not advertised".
	capacityStore     *capacity.Store
	capacityStoreOnce sync.Once
	// capabilityStore holds this backend's last-recorded hardware capability
	// profile (#681). Lazily initialized like capacityStore so an unwired
	// server (tests) answers GetCapabilityProfile with "not profiled yet".
	capabilityStore     *capabilities.Store
	capabilityStoreOnce sync.Once
	// drainer performs the bounded graceful reclaim of guest workloads when a
	// backend withdraws headroom (#682). Lazily initialized; a single in-flight
	// drain at a time guards against repeated advertise/withdraw cycles wedging
	// the host.
	drainer     *capacity.Drainer
	drainerOnce sync.Once
	// profileMu serializes ProfileBackend: each profile spins a throwaway
	// GPU-probe LXC + a benchmark on the host, so concurrent/repeated calls
	// must coalesce rather than stack a probe storm that can wedge the runtime.
	profileMu sync.Mutex
	// Hardware operations default to the bounded benchmark and the manager's
	// passthrough probe; injectable so failures can be exercised without Incus.
	capabilityBenchmark func() (container.BenchmarkResult, error)
	capabilityGPUProbe  func() container.GPUValidationResult
	capabilityResources func() (*incus.SystemResources, error)
	// region is the region this backend serves, wired from --region (falling
	// back to the pool name). Recorded into the capability profile. Empty when
	// unset.
	region string
	// integrityConfigState is the integrity-relevant policy/config posture this
	// backend folds into its signed self-measurement (#683): base domain,
	// network-policy enforcement posture, and any other config the control plane
	// verifies hasn't been tampered with. Wired once via SetIntegrityConfig;
	// nil/empty on an unwired server still yields a (config-empty) measurement.
	integrityConfigState map[string]string
	// integrityExecWatch reports, per measurement, whether the exec watcher
	// actually loaded and attached its object (#3120). Nil means no watcher.
	integrityExecWatch func() bool
	// integrityOpenWatch is the same probe for the file-open (openwatch)
	// object (#3923). Nil means no watcher.
	integrityOpenWatch func() bool
	// reportedClass is the self-reported hardware class the operator assigned
	// this backend (defaults to the pool name). Reconciled against the measured
	// class in the capability profile. Empty when unset.
	reportedClass string
	// startTime is when this daemon process started; ListBackends reports
	// the local backend's uptime from it. Set by DualServer wiring
	// (SetStartTime); zero on a server that was never wired, in which case
	// uptime is reported as 0.
	startTime time.Time
	// Route / Caddy cleanup deps (set by DualServer wiring, may be nil if
	// the daemon was started without --app-hosting). Used by DeleteContainer
	// to cascade-remove the routes / TLS-automation subjects a container
	// owned, so deleting an LXC actually deletes the public hostname too.
	routeStore   routeLister
	proxyManager *app.ProxyManager
	// passthroughStore, when set, lets DeleteContainer also cascade-remove
	// any TCP/UDP passthrough routes the container owned (#1462) — the
	// passthrough analog of routeStore above. nil on a daemon with no
	// Postgres-backed passthrough store configured, in which case this
	// cascade step is skipped (matching routeStore's own nil handling).
	// Read through loadPassthroughStore: it can be installed while serving
	// (#3333).
	passthroughStore storeSlot[network.PassthroughStore]
	// passthroughSkipped remembers the boxes deleted while the store was
	// required but absent, so their routes are removed when it installs
	// (#3407).
	passthroughSkipped passthroughSkippedDeletes

	// moveRunner shells out to `incus snapshot/copy/stop/start` for the
	// MoveContainer migration flow. Nil on daemons that don't support
	// migration (MoveContainer returns "not configured" then).
	moveRunner incus.MigrationRunner

	// secretsStoreRef is the tenant-secrets backend, read through
	// loadSecretsStore and written through SetSecretsStore. Nil on
	// daemons that don't have Postgres wired up (--standalone), and
	// after a degraded start until the late-install helper installs it
	// (#3327) — atomic because that install lands while RPCs are
	// served. While nil the SecretsService RPCs return Unavailable.
	// CreateContainer / StartContainer call LoadAllForUser to
	// stamp environment.<NAME>=<value> at LXC start time.
	secretsStoreRef atomic.Pointer[secrets.Store]

	// trackerStoreRef holds tracker connections (#1921), read through
	// loadTrackerStore and written through SetTrackerStore. Nil on
	// daemons that don't have Postgres wired up, and after a degraded
	// start until the late-install helper installs it (#3329) — atomic
	// because that install lands while RPCs are served. While nil the
	// TrackerService RPCs return Unavailable, same convention as the
	// secrets store.
	trackerStoreRef atomic.Pointer[tracker.Store]

	// trackerDescribers overrides provider -> ReaderProvider resolution
	// (tests only — see SetTrackerDescribers). Nil in production;
	// trackerProviderFor constructs the real adapters. Named for its
	// #1921 origin (DescribeCredential only); widened to the full
	// ReaderProvider in #1922 rather than renamed, since every existing
	// caller already only needs DescribeCredential and the field itself
	// is package-private.
	trackerDescribers map[pb.TrackerProvider]tracker.ReaderProvider

	// runRegistry resolves a run id to the skill/model it belongs to,
	// and answers "is this run still live" — the RunResolver seam
	// #1922's tracker write verbs need (identity stamp, ClaimTrackerIssue).
	// Wired from dual_server.go with the SAME *runlease.Registry
	// instance AgentSkillServer populates; nil on daemons where that
	// wiring hasn't happened (tests construct ContainerServer directly).
	runRegistry *runlease.Registry

	// claimLocks serializes ClaimTrackerIssue calls per (username,
	// connection, issue) within this daemon process — see
	// tracker.ClaimLocks' own doc comment for what the lock does and
	// doesn't cover. Constructed once in dual_server.go; tests that
	// don't exercise ClaimTrackerIssue can leave it nil, in which case
	// the RPC returns Unavailable rather than racing unlocked.
	claimLocks *tracker.ClaimLocks

	// trackerRunStarterRef is how DispatchTrackerIssues (#2022) starts a
	// run — the RunAgentSkill path, wired in dual_server.go with the
	// tracker store, or by its late install (#3329). Read through
	// loadTrackerRunStarter. Nil keeps the RPC returning Unavailable.
	trackerRunStarterRef liveValue[tracker.RunStarter]

	// trackerEgress limits where tracker requests may go; the zero value is
	// public addresses only.
	trackerEgress        tracker.EgressPolicy
	trackerTransportOnce sync.Once
	trackerTransport     http.RoundTripper

	// submitBoxRunner overrides the box-exec/file-read backend
	// SubmitTrackerChange uses to extract a bundle (#1923). Nil in
	// production, where the real handler falls back to s.manager —
	// *container.Manager already satisfies submit.BoxRunner (same
	// ExecWithOutput/ReadFile shape FetchGitSource uses). Tests
	// substitute a fake here so a unit test never needs a real box.
	submitBoxRunner submit.BoxRunner

	// submitPusher overrides the git-push backend SubmitTrackerChange
	// uses (#1923). Nil in production, where the real handler falls
	// back to submit.NewGitPusher(). Tests substitute a fake so a unit
	// test never shells out to real git or touches the network.
	submitPusher submit.GitPusher
	// proofPackExecer overrides the backend SubmitTrackerChange generates
	// the run's Proof Pack through (#2798); nil means s.manager. Tests only.
	proofPackExecer proofpack.Execer

	// submitFilePusher overrides SubmitTrackerChangeFiles' commit-and-push
	// backend (#3005). Nil in production (submit.NewGitPusher()).
	submitFilePusher submit.FilePusher

	// KMS status snapshot for the KmsService GetKMSStatus RPC.
	// Set in dual_server.go alongside the secrets store: at startup,
	// or by the secrets store's late install after a degraded start
	// (#3327), so kmsMu guards it. Reflects CONTAINARIUM_KMS_BACKEND
	// + CONTAINARIUM_REQUIRE_ENVELOPE as resolved by the last attempt.
	kmsMu           sync.RWMutex
	kmsBackend      string
	kmsDescription  string
	kmsConfigured   bool
	requireEnvelope bool

	// wakeRouter applies the Caddy route swap when a container is
	// auto-slept (SwapToWake) and woken back up (SwapToDirect).
	// Nil on daemons without app hosting or with auto-sleep disabled;
	// the StopForAutoSleep / StartContainer hooks are nil-safe.
	wakeRouter WakeRouter

	// otelCollectorEndpoint is the OTLP/HTTP URL of this daemon's
	// core OTel collector LXC (e.g. "http://10.0.3.142:4318").
	// Stamped into containers created with monitoring=true so the
	// SDK inside ships telemetry without app-side config. Empty
	// means the daemon was started without OTel app-monitoring
	// support; create_container with monitoring=true will log a
	// warning and skip the env-var injection.
	otelCollectorEndpoint string
	// Guacamole integration for Windows VM RDP access
	guacamoleClient *guacamole.Client
	guacamoleUser   string // Guacamole admin username
	guacamolePass   string // Guacamole admin password

	// sshHost is the public host clients dial to SSH into containers this
	// daemon fronts — the sentinel's SSH endpoint (e.g. "region-a.example.com"),
	// set by DualServer wiring from --ssh-host. Stamped onto Container.ssh_host
	// in the read path (alongside Pool) so a client builds its connect target
	// `username@ssh_host` without inferring the host from the IP / config.
	// Empty (direct mode / no sentinel) leaves ssh_host empty and clients fall
	// back to network.ip_address.
	sshHost string

	// managedBackupKey is true when the backup service built a managed-key
	// wrapper (CONTAINARIUM_BACKUP_KMS_KEY_NAME); GetSystemInfo reports it so
	// `backup status` knows unregistered tenants are still encrypted (#3213).
	managedBackupKey bool

	// auditStore records admin-initiated operations (TriggerUpgrade, etc.).
	// Nil on daemons without a Postgres pool; nil is safe (ops are logged but
	// not persisted). #354.
	auditStore *audit.Store

	// autoUpdater drives on-demand daemon upgrades (TriggerUpgrade). Nil on
	// daemons started without an auto-update source (e.g. no sentinel), in
	// which case TriggerUpgrade for the local backend returns Unavailable.
	// upgradeJobs tracks in-flight/terminal upgrade jobs by upgrade_id, and
	// upgradeBusy guards against concurrent upgrades per backend. A successful
	// LOCAL upgrade restarts the daemon, so its job state does not survive —
	// callers confirm via the backend version in ListBackends. #354 Phase B.
	autoUpdater *AutoUpdater
	upgradeMu   sync.Mutex
	upgradeJobs map[string]*upgradeJob
	upgradeBusy map[string]bool

	// binaryPath is this daemon's own executable path, used by the
	// GitHub-direct TriggerUpgrade path (req.GithubTag, #1028) to swap its
	// binary in place. Wired unconditionally by DualServer — independent of
	// autoUpdater, which stays nil until a sentinel URL is configured — so a
	// GitHub-direct upgrade works even on a daemon with no sentinel. Empty
	// (e.g. in unit tests that never call SetBinaryPath) makes the
	// github_tag path return Unavailable, same as an unconfigured autoUpdater
	// does for the sentinel path.
	binaryPath string
	// healthURL is where this daemon serves /health, for the watchdog of a
	// GitHub-direct upgrade. "" if it does not, or not wired (#4768).
	healthURL string

	// storagePools returns the pool capacity monitor's last snapshot (#2823).
	// Nil until SetStoragePoolSource; GetSystemInfo then reports no pools.
	storagePools func() poolcapacity.Snapshot
	// headroom refuses creates and snapshots on a pool past its floor
	// (#3128). Nil admits everything.
	headroom *poolcapacity.Guard
}

// upgradeJob is the in-memory record of a daemon upgrade triggered via
// TriggerUpgrade, polled by GetUpgradeStatus. #354.
type upgradeJob struct {
	id             string
	backendID      string
	status         string // in_progress | completed | failed | noop
	currentVersion string
	targetVersion  string // best-effort, "" when unknown (#2171)
	errMsg         string
	completedAt    string
}

// NewContainerServer creates a new container server. runtime selects the box
// backend: "lxc" (default, empty) or "k8s". See RuntimeLXC / RuntimeK8s.
func NewContainerServer(runtime string) (*ContainerServer, error) {
	mgr, err := newManager(runtime)
	if err != nil {
		return nil, fmt.Errorf("failed to create container manager: %w", err)
	}
	bb, err := newBoxBackend(runtime, mgr)
	if err != nil {
		return nil, fmt.Errorf("failed to select box backend: %w", err)
	}
	// Start the declarative Box controller alongside the imperative API when
	// enabled (k8s runtime + CONTAINARIUM_K8S_OPERATOR). No-op otherwise.
	maybeStartBoxOperator(runtime, bb)
	s := &ContainerServer{
		trackerEgress:    trackerEgressFromEnv(),
		boxBackend:       bb,
		boxWriter:        newBoxWriterIfEnabled(runtime),
		emitter:          events.NewEmitter(events.GetBus()),
		pendingCreations: make(map[string]*PendingCreation),
		platformStats:    platformstats.New(),
	}
	s.useManager(mgr)
	return s, nil
}

// useManager sets the Incus manager. Its creates leave the host account alone
// while a deleted box's is being removed; publishCreatedBox makes it then.
func (s *ContainerServer) useManager(mgr *container.Manager) {
	s.manager = mgr
	if mgr != nil {
		mgr.SetHostAccountBusy(s.accountRemovals.busy)
	}
}

// boxes returns the box-lifecycle backend. Production wires boxBackend in
// NewContainerServer; this lazily wraps the Manager when it's unset so a
// server constructed directly (legacy tests that set only `manager`) still
// routes lifecycle calls through the same LXC seam. The wrapper is a cheap
// struct over the Manager, so constructing it per call is fine.
func (s *ContainerServer) boxes() box.BoxBackend {
	if s.boxBackend != nil {
		return s.boxBackend
	}
	return boxlxc.New(s.manager)
}

// Boxes exposes the box backend so daemon wiring (dual_server) can
// type-assert runtime-specific capabilities — e.g. the K8s backend's
// ClientKeyLister for the /authorized-keys handler.
func (s *ContainerServer) Boxes() box.BoxBackend { return s.boxes() }

// k8sBoxes returns the box backend when the daemon runs the k8s runtime.
// Lifecycle handlers use it to route their action through the backend seam:
// s.manager is the LXC/incus surface, which is wired to an unavailable stub
// on the k8s runtime — so without this branch Start/Stop/Delete/Resize would
// error on every call there. The incus-config side effects those handlers
// stamp (autosleep timestamps, stopped_at, secrets re-stamping) are
// LXC-runtime features and are skipped on k8s.
func (s *ContainerServer) k8sBoxes() (box.BoxBackend, bool) {
	if bb := s.boxes(); bb.Kind() == box.KindK8s {
		return bb, true
	}
	return nil, false
}

// createTargetsPeer reports whether the create is bound for a remote backend,
// by the same rule as the forwarding block in createContainerAuthorized. It is
// evaluated AFTER pool placement has set req.BackendId, so a --pool create that
// placement routes to a peer is a peer-bound create too (#2952).
func (s *ContainerServer) createTargetsPeer(req *pb.CreateContainerRequest) bool {
	return req.BackendId != "" && s.peerPool != nil && req.BackendId != s.peerPool.LocalBackendID()
}

// validateStackOnPeer checks req.Stack against the catalog of the peer the
// create is bound for (#2952). It rejects only when it has read a non-empty
// catalog that lacks the stack. Anything it cannot conclude (no stack asked
// for, the peer unknown or unhealthy, the catalog unreadable or empty) is
// let through: the forwarding block reports an unreachable peer with its own
// error, and a peer validates every create it receives for itself, so this
// check exists to fail early, before storage is allocated, not to be the only
// line of defence.
func (s *ContainerServer) validateStackOnPeer(ctx context.Context, req *pb.CreateContainerRequest) error {
	if req.Stack == "" || s.peerPool == nil {
		return nil
	}
	peer := s.peerPool.Get(req.BackendId)
	if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
		return nil
	}
	ids, err := peer.ForwardListStacks(ctx, extractAuthToken(ctx))
	if err != nil {
		log.Printf("[create] could not read backend %q's stack catalog (%v); leaving the stack check to the backend", req.BackendId, err)
		return nil
	}
	if len(ids) == 0 {
		return nil
	}
	for _, id := range ids {
		if id == req.Stack {
			return nil
		}
	}
	sort.Strings(ids)
	return status.Errorf(codes.InvalidArgument, "unknown stack %q on backend %q; valid stacks there: %s",
		req.Stack, req.BackendId, strings.Join(ids, ", "))
}

// CreateContainer creates a new container
func (s *ContainerServer) CreateContainer(ctx context.Context, req *pb.CreateContainerRequest) (*pb.CreateContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	// Validate request
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}
	return s.createContainerAuthorized(ctx, req)
}

// createContainerAuthorized is CreateContainer after its scope and tenant
// checks: the validation and provisioning body, for a caller that has
// already been authorised for req.Username at its own entry point. Today
// that is only the recipe deploy path (#2504): DeployRecipe checks
// containers:write, and a skill or crew run checks agents:run / crews:run,
// each with AuthorizeTenant on the very box name they then hand here. That
// is what lets an agents:run token provision the skill's own box — the
// contract scopes.go states for it — without also holding containers:write.
// Not a gRPC method: nothing on the wire reaches it.
func (s *ContainerServer) createContainerAuthorized(ctx context.Context, req *pb.CreateContainerRequest) (resp *pb.CreateContainerResponse, err error) {
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	// Namespace normalization must not turn a caller's reused dry-run request
	// into an apparently explicit assignment on the next call.
	if req.NetworkTenant == "" && auth.RequireRole(ctx, auth.RoleAdmin) != nil && s.nativeTenantLocalLXC() {
		req = proto.Clone(req).(*pb.CreateContainerRequest)
	}
	// Audit B-MED-1 / B-MED-2 / B-LOW-1: cap the unbounded
	// repeated-string / map fields before any allocation-heavy
	// work runs. Done after the tenant check (don't enumerate
	// resource caps to unauthenticated callers) but before pool
	// resolution and peer routing.
	if err := validateCreateContainerBounds(req); err != nil {
		return nil, err
	}
	// Pool resolution — if a pool is requested, either validate that
	// the explicit backend_id belongs to that pool, or pick any
	// healthy backend in the pool when backend_id is empty.
	//
	// This runs BEFORE the stack check and before any storage is allocated
	// (#2952): it only chooses a backend (it sets req.BackendId), it provisions
	// nothing, and the stack has to be checked against the catalog of the
	// backend that will actually create the box.
	if req.Pool != "" {
		if err := s.resolvePoolPlacement(req); err != nil {
			return nil, err
		}
	}
	if err := authorizeNetworkTenantCreate(ctx, req, s.nativeTenantLocalLXC() && !s.createTargetsPeer(req), accountTenancyArmed()); err != nil {
		return nil, err
	}
	if req.NetworkTenant != "" && (s.nativeTenantReady == nil || !s.nativeTenantReady()) {
		return nil, status.Error(codes.FailedPrecondition, "native network Tenant requires ready enforced local LXC Guard")
	}
	// Unknown stack (#2860, #2952): refuse before any allocation. The catalog
	// that counts is the one of the backend that will create the box: this
	// daemon's, or the peer's, which may define stacks this daemon does not.
	if s.createTargetsPeer(req) {
		if err := s.validateStackOnPeer(ctx, req); err != nil {
			return nil, err
		}
	} else if err := validateStackID(req.Stack); err != nil {
		return nil, err
	}
	// #1294's unconditional refusal used to sit here, on the grounds that the
	// create path did not provision an encrypted dataset. It now does
	// (#1341), so that statement is no longer true and the blanket refusal is
	// gone.
	//
	// What has NOT changed is the promise: validateEncryption below still
	// refuses an encrypted create on a daemon with no KeyProvider, which is
	// every OSS daemon until an operator configures one (#1342). That refusal
	// is the load-bearing one — it is what stops the flag being accepted and
	// silently ignored — and it is the last thing to go.
	// Birth TTL (#523): reject an out-of-range TTL before we provision
	// anything — fail fast rather than create a box and then reject its
	// death date. Same bound (7 days) as SetContainerTTL; 0 = no TTL.
	if err := validateTTLSeconds(req.TtlSeconds); err != nil {
		return nil, err
	}
	// Birth idle-stop (#524): a negative threshold is nonsense; reject early.
	// 0 = no auto-sleep; > 0 enables it with that idle threshold (minutes).
	if req.IdleStopMinutes < 0 {
		return nil, status.Errorf(codes.InvalidArgument, "idle_stop_minutes must be >= 0, got %d", req.IdleStopMinutes)
	}
	// disable_auto_sleep (#2759) means "no idle-stop timer"; asking for one in
	// the same breath is a contradiction, not something to resolve by guessing.
	// A standalone daemon otherwise ignores the flag: it never enables
	// auto-sleep unless idle_stop_minutes > 0.
	if req.DisableAutoSleep && req.IdleStopMinutes > 0 {
		return nil, status.Error(codes.InvalidArgument, "disable_auto_sleep and idle_stop_minutes > 0 are contradictory: set one")
	}
	// Birth stopped→delete (#525): same — reject a negative window early.
	// 0 = never delete on stop; > 0 reaps a box left stopped that long.
	if req.DeleteAfterStoppedSeconds < 0 {
		return nil, status.Errorf(codes.InvalidArgument, "delete_after_stopped_seconds must be >= 0, got %d", req.DeleteAfterStoppedSeconds)
	}
	// Per-tenant dataset encryption (#1198): refuse before provisioning
	// anything. A create that accepts encrypted=true and then produces a
	// plaintext dataset is worse than a rejected one — the caller would
	// believe they had encryption at rest.
	if err := validateTenantID(req.TenantId); err != nil {
		return nil, err
	}
	if err := validateEncryption(req, s.keyProvider); err != nil {
		return nil, err
	}

	// Per-tenant encrypted storage (#1341). Resolved BEFORE anything is
	// provisioned: EnsureTenantStorage resolves the key first, so a key
	// custody outage fails here having created nothing.
	//
	// A tenant's containers share one Incus storage pool, sourced at that
	// tenant's encrypted dataset. Everything Incus creates inside it — images
	// and instances alike — inherits that tenant's key, which is the only way
	// an instance can be encrypted at all: Incus builds one by cloning the
	// image, and a ZFS clone takes its key from where it is made (#1335).
	var encPool string
	var encRef zfskey.KeyRef
	if req.GetEncrypted() && req.GetDryRun() {
		// Validate only (#2925): EnsureTenantStorage creates the tenant's
		// encrypted dataset and pool, which a dry run must not do. What it
		// would have refused for lack of wiring it is still refused for here,
		// with the same error as the real path below.
		if !s.encryption.enabled() {
			return nil, errEncryptionNotWired
		}
	} else if req.GetEncrypted() {
		encPool, encRef, err = s.encryption.EnsureTenantStorage(ctx, encryptionTenantFor(req))
		if err != nil {
			return nil, status.Error(codes.Unavailable, err.Error())
		}
		// A resolved-empty pool means encryption is half-wired: a KeyProvider
		// is configured but the hooks are not. Falling through would create
		// the container on the daemon's default pool — unencrypted, reported
		// as encrypted, which is precisely what #1294 refused to ship.
		if encPool == "" {
			return nil, errEncryptionNotWired
		}
	}

	// Route to peer if backend_id specifies a remote backend
	if req.BackendId != "" && s.peerPool != nil {
		localID := s.peerPool.LocalBackendID()
		if req.BackendId != localID && req.BackendId != "" {
			peer := s.peerPool.Get(req.BackendId)
			if peer == nil {
				return nil, fmt.Errorf("backend %q not found", req.BackendId)
			}
			if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
				return nil, fmt.Errorf("backend %q is not healthy", req.BackendId)
			}
			if req.GetDryRun() {
				// #2925: not forwarded. A peer that predates dry_run would
				// ignore it and really create the box. The stack was checked
				// against the peer's catalog above (#2952); the peer's other
				// checks are not run.
				return &pb.CreateContainerResponse{
					DryRun: true,
					Message: fmt.Sprintf("Validated by this daemon, and the stack against backend %q's catalog; that backend's "+
						"other checks (image policy, capacity) were not run.", req.BackendId),
				}, nil
			}
			defer s.beginForwardedCreate(req.Username)()
			// Forward to peer — extract auth token from context
			authToken := extractAuthToken(ctx)
			// Listed before the create is sent: a box that appears after
			// that is not older than it (#4790). Every forwarded create
			// lists, as a Box CR peer answers CREATING without async.
			listedBefore := s.otherPeersListing(authToken, req.Username, peer.ID)
			// Numbered before the call: a create of this user sent while
			// this one is in flight is newer, whichever answers first.
			seq := s.nextForwardedCreationSeq()
			sentAt := time.Now()
			respBody, err := peer.ForwardCreateContainer(authToken, req)
			if err != nil {
				return nil, fmt.Errorf("failed to create container on backend %q: %w", req.BackendId, err)
			}
			// The peer provisions an async create in the background; remember
			// where, so GetContainer can report how it ends (#4250).
			// A settled answer clears the record an earlier create left.
			switch respBody.GetContainer().GetState() {
			case pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING:
				s.applyForwardedCreation(req.Username, seq, peer.ID, sentAt, listedBefore...)
			default:
				// Beside an older box it still says which one is the
				// newer (#4803).
				backendID := ""
				if len(listedBefore) > 0 {
					backendID = peer.ID
				}
				s.applyForwardedCreation(req.Username, seq, backendID, sentAt, listedBefore...)
			}
			s.supersedePendingCreation(req.Username, seq, peer.ID)
			return respBody, nil
		}
	}

	// Validate SSH keys at the API boundary to reject placeholder strings early
	for i, key := range req.SshKeys {
		if err := container.ValidateSSHPublicKey(key); err != nil {
			return nil, fmt.Errorf("ssh_keys[%d]: %w", i, err)
		}
	}

	// Audit B-HIGH-1: validate the image against the registry
	// allowlist before any runtime call. Empty allowlist accepts
	// everything (with a startup WARNING); a configured allowlist
	// rejects unknown registries.
	if err := validateImageRegistry(req.Image); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Phase 3.1 follow-up: when CONTAINARIUM_REQUIRE_IMAGE_DIGEST
	// is on, every image reference must carry an `@sha256:<64hex>`
	// suffix so the operator pins the exact image bytes. Disabled
	// by default — opt-in for supply-chain-paranoid deployments.
	if err := validateImageDigest(req.Image); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Phase 3.1 Phase-B: when CONTAINARIUM_VERIFY_IMAGE_DIGEST
	// is on, additionally verify the declared digest matches the
	// registry's published index for that alias. Catches
	// allowlisted-registry MITM and bytes-vs-declared-digest
	// divergence. Pre-pull → fail fast, no bandwidth wasted, no
	// state to clean up. See docs/security/IMAGE-DIGEST-VERIFY-DESIGN.md.
	if err := verifyImageDigestAgainstRegistry(ctx, req.Image); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}

	// Audit A-HIGH-3: enable_podman=true implies privileged + apparmor=unconfined.
	// Gate that elevation behind CONTAINARIUM_PRIVILEGED_PODMAN_POLICY so
	// non-admin tenants don't auto-escalate just by setting the flag.
	enablePodmanPrivileged := false
	if req.EnablePodman {
		allowed, err := AuthorizePrivilegedPodman(ctx)
		if err != nil {
			return nil, err
		}
		enablePodmanPrivileged = allowed
	}

	// Build the runtime-neutral box spec
	spec := box.BoxSpec{
		Ref:                    box.BoxRef{Tenant: req.Username},
		NetworkTenant:          req.NetworkTenant,
		Image:                  req.Image,
		SSHKeys:                req.SshKeys,
		Labels:                 req.Labels,
		EnablePodman:           req.EnablePodman,
		EnablePodmanPrivileged: enablePodmanPrivileged,
		AutoStart:              true,
		Stack:                  req.Stack,
		StackParams:            req.StackParameters,
		OSType:                 req.OsType,
		Isolation:              req.Isolation,
		GPUs:                   req.Gpus, // legacy singular `gpu` no longer honored (#673)
		StaticIP:               req.StaticIp,
		// OTel app-monitoring opt-in. The daemon-level collector
		// endpoint is configured at startup via --otel-collector-
		// endpoint (or auto-discovered from the core OTel collector
		// LXC; configured by DualServer). OTelBackendID lets the
		// collector tag emissions with the originating VM for
		// cross-VM Grafana queries. Both are no-ops when
		// req.Monitoring is false.
		Monitoring:            req.Monitoring,
		OTelCollectorEndpoint: s.otelCollectorEndpoint,
		OTelBackendID:         s.localBackendID(),
		// Git source provisioning (optional) — the daemon fetches the
		// repo into the box at create time, no caller→box SSH.
		GitSource:     req.GitSource,
		GitRef:        req.GitRef,
		GitCredential: req.GitCredential,
		WorkspacePath: req.WorkspacePath,
		// Empty for an unencrypted create, which leaves placement exactly as
		// it was: the daemon-wide pool, or the default profile (#1339).
		StoragePool: encPool,
	}
	// An agent skill's owner box (recipe deploy only): its stamp is part of
	// the create itself.
	if st, ok := agentBoxStampFrom(ctx); ok {
		spec.AgentBoxSkill, spec.AgentBoxOwner = st.skillID, st.ownerDigest
	}
	// Phase 2.5 follow-up — load the OTel bearer for
	// monitoring=true containers. Best-effort: an error
	// loading the bearer leaves OTelBearer empty, which
	// makes the env-stamping path skip the header (pre-2.5
	// behavior). Operators see the WARNING in the daemon log.
	if req.Monitoring {
		bearer, err := LoadOrCreateOTelBearer()
		if err != nil {
			log.Printf("[create] OTel bearer load failed: %v (header omitted; collector remains open)", err)
		}
		spec.OTelBearer = bearer
	}

	// Set resource limits
	if req.Resources != nil {
		spec.Resources.CPU = req.Resources.Cpu
		spec.Resources.Memory = req.Resources.Memory
		spec.Resources.Disk = req.Resources.Disk
		spec.Resources.StorageClass = req.Resources.StorageClass
		spec.Resources.MemoryRequest = req.Resources.MemoryRequest
		spec.Resources.CPURequest = req.Resources.CpuRequest
	}

	// Use defaults if not specified (os_type takes precedence in manager.go)
	if spec.Image == "" && spec.OSType == 0 {
		spec.Image = "images:ubuntu/24.04"
	}
	if spec.Resources.CPU == "" {
		spec.Resources.CPU = "4"
	}
	if spec.Resources.Memory == "" {
		spec.Resources.Memory = "4GB"
	}
	if spec.Resources.Disk == "" {
		spec.Resources.Disk = "50GB"
	}

	// CPU capacity admission (#1029 direction 2). Runs once the effective CPU
	// request is known and before any create sink (Box CR / async / sync), so
	// all three paths are gated uniformly. No-op unless an operator enabled the
	// gate; peer-routed creates already returned above and are gated by the
	// target peer's own daemon. See cpu_admission.go.
	//
	// #1588: an admitted request reserves its cores until cpuRelease runs, so
	// a concurrent admit against this host sees them as committed even
	// before this container actually exists. Released below — inline for
	// the Box-CR/sync paths (the top-level defer), inside the goroutine for
	// async, matching exactly how asyncHandledInline already splits
	// platformStats reporting between those two completion shapes.
	// Pool headroom floor (#3128): refuse before anything is allocated on a
	// pool past its floor. encPool is the tenant's pool for an encrypted
	// create and "" (the daemon's default pool) otherwise. An encrypted dry
	// run has not resolved its tenant pool, so there is no pool to check.
	if !req.GetEncrypted() || encPool != "" {
		if err := s.admitPoolHeadroom(encPool, poolcapacity.OperationCreate); err != nil {
			return nil, err
		}
	}

	cpuRelease, admitErr := s.admitCPUCapacity(req.Username, spec.Resources.CPU)
	if admitErr != nil {
		return nil, admitErr
	}

	// Validate only (#2925): every check above has passed and nothing has been
	// provisioned. Release the cores admission just reserved, or a dry run
	// would block real creates for the reservation TTL. Not counted as a
	// provisioning attempt (#1083), which starts below.
	if req.GetDryRun() {
		cpuRelease()
		return &pb.CreateContainerResponse{
			DryRun:  true,
			Message: fmt.Sprintf("Dry run: a create for %s would be accepted. Nothing was created.", req.Username),
		}, nil
	}

	// #1083: everything past this point is a genuine attempt to provision
	// a container — Box CR, async, or sync. Everything before it (auth,
	// request validation, pool/peer routing, admission) is a client-side
	// or routing rejection, not a provisioning attempt, and is
	// deliberately not counted.
	//
	// The defer covers the Box CR and sync paths uniformly via the named
	// return values (any of their many `return nil, err` statements below
	// sets `err` before this runs, exactly as if written by hand at each
	// site). The async path is different: its own synchronous return is
	// always "accepted" (CREATING, no error), not the real outcome — that
	// resolves later inside its background goroutine, which records its
	// own attempt via the same provisionStart. asyncHandledInline, set
	// once that goroutine is actually spawned, tells this defer to stand
	// down so the async case isn't double-counted.
	provisionStart := time.Now()
	asyncHandledInline := false
	defer func() {
		if asyncHandledInline {
			return
		}
		cpuRelease()
		s.platformStats.RecordProvisionAttempt(platformstats.OperationCreate, err == nil, time.Since(provisionStart))
	}()

	// Convergence (#995): when the Box operator is running, the imperative
	// create writes a Box CR and the reconciler builds the box — one builder
	// for both the imperative and declarative (kubectl apply / GitOps) paths.
	// Returns CREATING regardless of req.Async; the caller polls GET to track it.
	//
	// #1083: the top-level defer's success determination for this path means
	// "the Box CR was accepted by the k8s operator for reconciliation," not
	// "the box actually finished being built." The real reconciliation
	// outcome lives in the k8s Box operator's own status/events and is out
	// of scope for this PR — a future issue could feed that back into
	// platformStats once the operator exposes it.
	if s.boxWriter != nil {
		seq := s.nextForwardedCreationSeq()
		if err := s.boxWriter.Upsert(ctx, spec); err != nil {
			return nil, fmt.Errorf("create Box CR for %q: %w", req.Username, err)
		}
		s.supersedeEarlierCreates(req.Username, seq)
		return &pb.CreateContainerResponse{
			Container: &pb.Container{
				Name:     fmt.Sprintf("%s-container", req.Username),
				Username: req.Username,
				State:    pb.ContainerState_CONTAINER_STATE_CREATING,
				Resources: &pb.ResourceLimits{
					Cpu:           spec.Resources.CPU,
					Memory:        spec.Resources.Memory,
					Disk:          spec.Resources.Disk,
					StorageClass:  spec.Resources.StorageClass,
					MemoryRequest: spec.Resources.MemoryRequest,
					CpuRequest:    spec.Resources.CPURequest,
				},
			},
			Message: fmt.Sprintf("Box CR created for user %s; the operator is reconciling it. Poll GET /v1/containers/%s to check status.", req.Username, req.Username),
		}, nil
	}

	// Async mode - return immediately and create in background
	if req.Async {
		// On LXC a box that already exists is refused now, as the LXC
		// backend's create refuses it (#4236). Answering CREATING instead
		// would fail the create in the background and leave GetContainer
		// reporting ERROR for the healthy box this user already has. Only
		// LXC: the K8s backend's Create is idempotent (#669) and a re-run
		// create reuses the box, so it must go ahead there.
		if bb := s.boxes(); bb.Kind() == box.KindLXC {
			if existing, gerr := bb.Get(ctx, box.BoxRef{Tenant: req.Username}); gerr == nil && existing != nil {
				return nil, status.Errorf(codes.AlreadyExists, "a container for user %q already exists", req.Username)
			}
		}

		// Check if already creating
		s.pendingMu.Lock()
		if pending, exists := s.pendingCreations[req.Username]; exists && !pending.Done {
			s.pendingMu.Unlock()
			return nil, fmt.Errorf("container creation already in progress for user %q", req.Username)
		}

		// Track pending creation
		seq := s.nextForwardedCreationSeq()
		s.pendingCreations[req.Username] = &PendingCreation{
			Username:  req.Username,
			StartedAt: time.Now(),
			seq:       seq,
		}
		s.pendingMu.Unlock()
		// The user's create now runs here, so one forwarded earlier no longer
		// decides what GetContainer or DeleteContainer answers (#4535).
		s.applyForwardedCreation(req.Username, seq, "", time.Now())

		// Set provisioning callback
		spec.OnProvisioning = func() {
			s.pendingMu.Lock()
			if pending, exists := s.pendingCreations[req.Username]; exists {
				pending.Provisioning = true
			}
			s.pendingMu.Unlock()
		}

		// Start async creation. Use a background context — the request ctx is
		// cancelled once this handler returns the CREATING response.
		//
		// #1083: from here on the goroutine owns recording this attempt's
		// outcome (its real completion, not this handler's synchronous
		// "accepted" return) — stand the top-level defer down so it isn't
		// double-counted.
		asyncHandledInline = true
		go func() {
			// #1588: the top-level defer stood down for async (above), so
			// this goroutine owns releasing the CPU reservation too — on
			// every exit path, including the early "cancelled by delete"
			// return below, which is exactly why this is its own defer
			// rather than a call at the bottom of the function.
			defer cpuRelease()
			// The provisioning runs under a context of its own, never the
			// request's: the caller has its CREATING response and may hang
			// up, time out or lose its link at any point from here on, and
			// none of that may abort or delete the box (#4236).
			bg := context.Background()
			info, err := s.boxes().Create(bg, spec)
			// The same keep-or-remove steps as the sync path. The caller
			// already has its CREATING response, so a failure here surfaces
			// through the pending state (Done=true, Error=...), which the
			// caller polling GetContainer sees as ERROR.
			if err == nil {
				if serr := s.settleCreatedBox(bg, req, info, encRef, encPool); serr != nil {
					err, info = serr, nil
				}
			}

			// A delete that landed mid-provisioning owns this outcome, not
			// the creation (#1035): drop the tracking entry and log the one
			// line that describes what happened. Reporting it as a failure
			// is what let cleanup deletes masquerade as independent
			// confirmations of a create bug during cloud#920.
			//
			// A failure is recorded now. A success is not: the entry stays
			// in flight until the publish steps below have run, so
			// GetContainer/ListContainers keep answering CREATING or
			// PROVISIONING until the box is as usable as a sync create's
			// answer says it is (#4251).
			s.lockPendingAfterDeletes(req.Username)
			pending, exists := s.pendingCreations[req.Username]
			cancelled := exists && pending.endedByDelete()
			// Only a create that succeeded made the box of this name, and
			// not if another create on this daemon is making one, or has
			// made one that no delete has followed (#4840).
			reap := cancelled && err == nil && info != nil &&
				pending.localRunning == 0 && pending.localMadeSeq <= pending.deletedSeq
			switch {
			case reap:
				// The entry stays until the removal has returned, so that no
				// new create of the user is accepted meanwhile.
				pending.removing = true
			case cancelled:
				delete(s.pendingCreations, req.Username)
			case exists && (err != nil || info == nil) && pending.superseded:
				delete(s.pendingCreations, req.Username)
			case exists && (err != nil || info == nil):
				pending.Done = true
				pending.Error = err
			}
			s.pendingMu.Unlock()

			if cancelled {
				log.Printf("Async container creation for %q cancelled by delete request (provisioning aborted; any error above is a consequence of the delete, not a creation failure)", req.Username)
				// The delete can land in the narrow window before the
				// instance exists, in which case it deleted nothing and
				// this goroutine went on to finish the box. Reap it —
				// otherwise the caller's delete silently leaves behind the
				// container it asked to remove. After a failure, or beside a
				// newer create, the box of this name may be a replacement
				// created since the delete, so it is left.
				if reap {
					if delErr := s.boxes().Delete(bg, box.BoxRef{Tenant: req.Username}, true); delErr != nil {
						log.Printf("Async container creation for %q completed after its delete; removing it failed: %v", req.Username, delErr)
					} else {
						log.Printf("Async container creation for %q completed after its delete; removed the late box", req.Username)
					}
					s.retirePendingCreation(req.Username, pending)
				}
				return
			}

			// #1083: this is the REAL outcome of an async create — the
			// synchronous return below is only "accepted", not "succeeded"
			// (see asyncHandledInline above, which stood the top-level
			// defer down so this is the only place an async attempt gets
			// recorded). A cancelled-by-delete run already returned above
			// without reaching here, matching the existing #1035 rule that
			// a delete-cancelled create isn't a creation failure.
			s.platformStats.RecordProvisionAttempt(platformstats.OperationCreate, err == nil, time.Since(provisionStart))

			if err != nil {
				log.Printf("Async container creation failed for %q: %v", req.Username, err)
				return
			}
			if info == nil {
				return
			}
			// The caller already has its CREATING response; it reads the
			// warnings from GetContainer, which reports the bounded copy the
			// box kept (Container.provisioning_warnings, #4200). They are not
			// logged here: the backend already logged each failed step when it
			// ran (#4217), and repeating it doubled the daemon log.
			// Everything the sync path does to make a finished box usable —
			// secrets, events, the sentinel push, host-side SSH access — so
			// an async box is the same box a sync create returns (#4236).
			s.publishCreatedBox(bg, req, info)
			s.finishPublishedCreation(req.Username, pending)
		}()

		// Return immediately with CREATING state
		return &pb.CreateContainerResponse{
			Container: &pb.Container{
				Name:     fmt.Sprintf("%s-container", req.Username),
				Username: req.Username,
				State:    pb.ContainerState_CONTAINER_STATE_CREATING,
				Resources: &pb.ResourceLimits{
					Cpu:           spec.Resources.CPU,
					Memory:        spec.Resources.Memory,
					Disk:          spec.Resources.Disk,
					StorageClass:  spec.Resources.StorageClass,
					MemoryRequest: spec.Resources.MemoryRequest,
					CpuRequest:    spec.Resources.CPURequest,
				},
			},
			Message: fmt.Sprintf("Container creation started for user %s. Poll GET /v1/containers/%s to check status.", req.Username, req.Username),
		}, nil
	}

	// Sync mode - wait for completion. The seq is taken before the create, so
	// one started while it runs stays the newer of the two.
	seq := s.nextForwardedCreationSeq()
	createEnded, err := s.beginLocalCreate(req.Username)
	if err != nil {
		return nil, err
	}
	info, err := s.boxes().Create(ctx, spec)
	if err != nil {
		createEnded(false)
		if errors.Is(err, container.ErrNICGuard) {
			// Fail closed (tenant network guard): the box was removed
			// rather than started reachable by co-tenants.
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, fmt.Errorf("failed to create container: %w", err)
	}

	if err := s.settleCreatedBox(ctx, req, info, encRef, encPool); err != nil {
		createEnded(false)
		return nil, err
	}
	createEnded(true)
	s.supersedeEarlierCreates(req.Username, seq)
	return s.publishCreatedBox(ctx, req, info), nil
}

// settleCreatedBox runs the steps that decide whether a just-provisioned box
// is kept: its encryption placement, the post-pull digest check and the birth
// TTL each remove the box and return an error when they cannot be honoured;
// the other lifecycle stamps are best-effort. Shared by the sync and async
// create paths (#4236), so both keep exactly the same boxes.
func (s *ContainerServer) settleCreatedBox(ctx context.Context, req *pb.CreateContainerRequest, info *box.BoxStatus, encRef zfskey.KeyRef, encPool string) error {
	// Record which key unlocks this container and which pool it lives on,
	// before anything else touches it. See recordEncryptedPlacement: a
	// container whose placement cannot be recorded is deleted, because it is
	// encrypted and nothing can name its encryptionroot.
	if err := s.recordEncryptedPlacement(req, info.Ref.Name, encRef, encPool); err != nil {
		return err
	}

	// Phase 3.1 Phase-C: post-pull defense-in-depth.
	// Confirm the image landed on disk matches the digest
	// the operator declared. Mismatch means cache tampering
	// or an index race — delete the just-created container
	// rather than leave the attacker's payload running.
	if err := verifyImageDigestPostPull(ctx, req.Image, info.Ref.Name, s.manager); err != nil {
		// Best-effort cleanup; the error we surface is the
		// digest mismatch, which is the load-bearing
		// signal. A failed delete is logged but doesn't
		// shadow the security event.
		if delErr := s.manager.Delete(req.Username, true); delErr != nil {
			log.Printf("[image-digest] failed to delete container %q after post-pull mismatch: %v", info.Ref.Name, delErr)
		}
		return status.Error(codes.FailedPrecondition, err.Error())
	}

	// Birth TTL (#523): stamp the death date now that the box exists, before
	// any best-effort setup, so the ttlsweeper reaps it even if the client
	// dies the instant create returns. stampBirthTTL deletes the box and
	// errors if it can't honor the requested TTL — an ephemeral box that
	// would leak is worse than no box.
	if req.TtlSeconds > 0 {
		if err := s.stampBirthTTL(ctx, info.Ref.Name, req.Username, req.TtlSeconds); err != nil {
			return err
		}
	}

	// Birth idle-stop (#524): enable auto-sleep at create with the requested
	// idle threshold, so the box is born with the stop timer and the
	// autosleep loop reclaims its CPU/RAM if a job crashes/cancels without
	// anyone calling toggle_auto_sleep. Best-effort: unlike the TTL (a leak
	// contract), auto-sleep is an optimization — a failed stamp logs and the
	// box keeps running (it can be toggled later), it never fails the create.
	if req.IdleStopMinutes > 0 {
		s.stampBirthAutoSleep(info.Ref.Name, req.IdleStopMinutes)
	}

	// Birth stopped→delete (#525): record the window so the ttlsweeper reaps
	// the box once it's been stopped that long. Best-effort like the other
	// lifecycle stamps. The clock only starts when the box actually stops
	// (StopContainer stamps stopped_at), so just persisting the window here
	// is enough.
	if req.DeleteAfterStoppedSeconds > 0 {
		s.stampBirthDeleteAfterStopped(info.Ref.Name, req.DeleteAfterStoppedSeconds)
	}
	return nil
}

// publishCreatedBox makes a settled box usable and announces it: secrets,
// the collector IP map, the created event, the sentinel key push, and the
// host-side SSH (or RDP) access. Shared by the sync and async create paths
// (#4236); before that the async path skipped secrets and host-side SSH
// access, so an async box was not the box a sync create returned. Returns the
// sync path's response; the async path has already answered CREATING and
// drops it.
func (s *ContainerServer) publishCreatedBox(ctx context.Context, req *pb.CreateContainerRequest, info *box.BoxStatus) *pb.CreateContainerResponse {
	// Deliver tenant secrets to the new box — env config on LXC, the
	// mounted Secret on K8s (best-effort; a failure here doesn't fail the
	// create, and RefreshSecrets is the retry). Runs after the box exists,
	// which on K8s matters: the Secret lands in the tenant namespace, and
	// that namespace is created with the box.
	if s.loadSecretsStore() != nil {
		if res, err := s.stampSecrets(ctx, req.Username); err != nil {
			log.Printf("[secrets] failed to stamp on %q: %v (continuing)", info.Ref.Name, err)
		} else if res.Delivered > 0 {
			log.Printf("[secrets] stamped %d secret(s) on %q at create time", res.Delivered, info.Ref.Name)
		}
	}

	// Refresh the collector's IP map so the new container's
	// app-emitted OTLP is attributed correctly. Best-effort.
	s.refreshContainerIPMap()

	// Convert to protobuf
	protoContainer := toProtoContainer(info)
	protoContainer.Pool = s.resolvePool(protoContainer.BackendId)
	protoContainer.SshHost = s.sshHost

	// Emit container created event
	s.emitter.EmitContainerCreated(protoContainer)

	// Push the new box's SSH key into the sentinel's sshpiper routing table
	// before returning, so RUNNING actually means SSH-reachable (cloud
	// #971). Without this the caller races a 2-minute keysync tick and its
	// first connections get `Permission denied (publickey)`.
	s.notifySentinelKeyChange(ctx, "create_container "+req.Username)

	resp := &pb.CreateContainerResponse{
		Container: protoContainer,
		Message:   fmt.Sprintf("Container %s created successfully", info.Ref.Name),
		Warnings:  info.Warnings,
	}

	if ostype.IsWindows(req.OsType) {
		// Windows VM: return RDP address, skip jump server account
		resp.RdpAddress = protoContainer.RdpAddress

		// Register RDP connection in Guacamole (best-effort, runs in background)
		go func() {
			rdpPassword := info.Labels["rdp-password"]
			connID := s.registerGuacamoleConnection(info.Ref.Name, info.IPAddress, "Administrator", rdpPassword)
			if connID != "" {
				// Store connection ID as a label for cleanup on delete
				_ = s.manager.AddLabel(req.Username, container.GuacamoleConnectionIDLabelKey, connID)
			}
		}()
	} else {
		// Linux container: return SSH command and ensure jump server account.
		resp.SshCommand = sshCommandFor(req.Username, protoContainer.SshHost, info.IPAddress)
		// The account of a deleted box of this name may still be being
		// removed: this box's is made after that (#4924).
		removals := s.accountRemovals.underWay(req.Username)
		go func() {
			if !removals.wait() {
				log.Printf("Host account for %q not made: its box was deleted meanwhile", req.Username)
				return
			}
			if err := ensureJumpServerAccount(req.Username); err != nil {
				log.Printf("Warning: failed to create jump server account for %q: %v", req.Username, err)
				return
			}
			log.Printf("Jump server account ensured for %q", req.Username)

			// Write the create-request ssh_keys to the HOST-SIDE
			// authorized_keys (the jump-server account's file), the same
			// file AddSSHKey writes and ServeAuthorizedKeys serves to the
			// sentinel keysync. EnsureJumpServerAccount only creates the
			// account with an empty .ssh; the request keys were applied to
			// the LXC-internal authorized_keys (via Container.SSHKeys) but
			// NOT here — so a box created with ssh_keys was reachable on the
			// box itself yet REJECTED at the sentinel (publickey), because
			// sshpiper validates the client against the host-side file. Mirror
			// the request keys here so the sentinel authorizes exactly the
			// keys the box does. Keys are already validated above. (#470)
			// Each key written is also registered in ssh_keys (#2517).
			s.syncCreateRequestKeys(context.Background(), req.Username, req.SshKeys)
		}()
	}

	return resp
}

// ListContainers lists all containers
func (s *ContainerServer) ListContainers(ctx context.Context, req *pb.ListContainersRequest) (*pb.ListContainersResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	// Tenant isolation: non-admin callers may only see their own
	// containers. Empty req.Username for a non-admin is rewritten to
	// the authenticated subject (was "list everyone's"); an explicit
	// different username is denied.
	subject, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject")
	}
	if !auth.HasRole(roles, auth.RoleAdmin) {
		if req.Username != "" && req.Username != subject {
			return nil, status.Error(codes.PermissionDenied, "not authorized for this tenant")
		}
		req.Username = subject
	}

	// Snapshot in-flight async creations so list state is provisioning-aware
	// (#1036). GetContainer has reported CREATING/PROVISIONING from this map
	// since #837; list bypassed it, so a box ~30s into a multi-minute
	// provisioning run showed raw incus RUNNING to every list consumer
	// (control-plane state sync, CLI list) — inviting SSH long before the
	// box was actually ready. Failed creates (Done + Error) stay out of the
	// list on purpose: their instance is gone, and GetContainer owns
	// surfacing the ERROR until its cleanup.
	pendingStates := map[string]pb.ContainerState{}
	s.pendingMu.RLock()
	for u, p := range s.pendingCreations {
		if !p.active() {
			continue
		}
		st := pb.ContainerState_CONTAINER_STATE_CREATING
		if p.Provisioning {
			st = pb.ContainerState_CONTAINER_STATE_PROVISIONING
		}
		pendingStates[u] = st
	}
	s.pendingMu.RUnlock()

	// #1525: a K8s-backed daemon's manager wraps incus.UnavailableBackend,
	// which fails every call with "incus backend not available on this
	// host" — list has to dispatch through the runtime-neutral
	// box.BoxBackend seam the same way create/delete/get already do,
	// rather than assume Incus. box.BoxStatus already carries the
	// runtime-neutral IsCore flag in place of Role.IsCoreRole(), so
	// filtering mirrors the Incus path's logic exactly, just off the
	// neutral type.
	var protoContainers []*pb.Container
	if bb, isK8s := s.k8sBoxes(); isK8s {
		statuses, err := bb.List(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to list containers: %w", err)
		}
		for i := range statuses {
			st := &statuses[i]
			if st.IsCore {
				continue
			}
			if req.Username != "" && st.Ref.Tenant != req.Username {
				continue
			}
			if len(req.LabelFilter) > 0 && !incus.MatchLabels(st.Labels, req.LabelFilter) {
				continue
			}
			pc := toProtoContainer(st)
			pc.Pool = s.resolvePool(pc.BackendId)
			pc.SshHost = s.sshHost
			s.withEncryptionState(ctx, pc)
			pc.DeletePolicyReported = true
			protoContainers = append(protoContainers, pc)
		}
	} else {
		containers, err := s.manager.List()
		if err != nil {
			return nil, fmt.Errorf("failed to list containers: %w", err)
		}

		// Filter containers. The state filter is NOT applied here: it must
		// match the provisioning-aware state the response reports (overlaid
		// below), not the raw incus state — otherwise state=RUNNING would
		// wrongly include a mid-provisioning box. applyProvisioningOverlay
		// re-applies it post-overlay for these local entries (peer entries
		// never went through the state filter — unchanged).
		var filtered []incus.ContainerInfo
		for _, c := range containers {
			// Exclude core containers (postgres, caddy) from user-facing listings
			if c.Role.IsCoreRole() {
				continue
			}

			// Filter by username if specified
			if req.Username != "" {
				// Extract username from container name (format: username-container)
				username := c.Name
				if len(c.Name) > 10 && c.Name[len(c.Name)-10:] == "-container" {
					username = c.Name[:len(c.Name)-10]
				}
				if username != req.Username {
					continue
				}
			}

			// Filter by labels if specified
			if len(req.LabelFilter) > 0 {
				if !incus.MatchLabels(c.Labels, req.LabelFilter) {
					continue
				}
			}

			filtered = append(filtered, c)
		}

		// Tag local containers with this daemon's backend ID
		if s.peerPool != nil && s.peerPool.LocalBackendID() != "" {
			for i := range filtered {
				filtered[i].BackendID = s.peerPool.LocalBackendID()
			}
		}

		// Convert to protobuf.
		for i := range filtered {
			st := boxlxc.StatusFromInfo(&filtered[i])
			pc := toProtoContainer(&st)
			pc.Pool = s.resolvePool(pc.BackendId)
			pc.SshHost = s.sshHost
			// Local boxes only. A peer's containers are described by the peer —
			// asking THIS daemon's hooks about them would answer from the wrong
			// key custody and report every remote container as unencrypted.
			s.withEncryptionState(ctx, pc)
			pc.DeletePolicyReported = true
			protoContainers = append(protoContainers, pc)
		}
	}

	protoContainers = applyProvisioningOverlay(protoContainers, pendingStates,
		req.Username, req.State, len(req.LabelFilter) > 0, s.sshHost)

	// Add containers from peer backends. A peer that couldn't be reached
	// contributes zero entries here — reported separately in
	// unreachable_backends so callers can tell "unreachable" from "this
	// backend genuinely has no containers" instead of both looking like a
	// bare absence (#1902, sibling of #1901's GetMetrics fix).
	var unreachableBackends []*pb.UnreachableBackend
	if s.peerPool != nil {
		authToken := extractAuthToken(ctx)
		peerContainers, unreachable := s.peerPool.ListContainers(authToken)
		for i := range peerContainers {
			st := boxlxc.StatusFromInfo(&peerContainers[i])
			pc := toProtoContainer(&st)
			pc.Pool = s.resolvePool(pc.BackendId)
			pc.SshHost = s.sshHost
			pc.DeletePolicyReported = peerContainers[i].DeletePolicyReported
			protoContainers = append(protoContainers, pc)
		}
		for _, u := range unreachable {
			unreachableBackends = append(unreachableBackends, &pb.UnreachableBackend{
				BackendId: u.BackendID,
				Reason:    u.Reason,
			})
		}
	}

	return &pb.ListContainersResponse{
		Containers:          protoContainers,
		TotalCount:          safecast.I32(len(protoContainers)),
		UnreachableBackends: unreachableBackends,
	}, nil
}

// applyProvisioningOverlay makes a list response honest about in-flight async
// creations (#1036), in three steps:
//
//  1. A local entry whose username has a pending creation reports that
//     pending state (CREATING/PROVISIONING) instead of the raw incus state —
//     incus says "Running" the moment the instance boots, minutes before
//     provisioning (package install, key setup) finishes and SSH works.
//  2. A pending creation with no incus instance yet gets a synthetic entry
//     (same shape GetContainer synthesizes), so a just-accepted create is
//     visible in list at all. Synthetics are skipped when a label filter is
//     in effect: a provisioning box's labels aren't stamped yet, so it can't
//     genuinely match any label filter.
//  3. The request's state filter is applied here, against the final overlaid
//     state (the caller removed it from the raw-incus filtering pass).
//
// Pure function over the already-converted local entries so the overlay is
// unit-testable without an incus-backed Manager.
func applyProvisioningOverlay(local []*pb.Container, pending map[string]pb.ContainerState,
	usernameFilter string, stateFilter pb.ContainerState, hasLabelFilter bool, sshHost string) []*pb.Container {

	out := make([]*pb.Container, 0, len(local)+len(pending))
	seen := make(map[string]bool, len(pending))
	for _, pc := range local {
		if st, ok := pending[pc.Username]; ok {
			pc.State = st
			seen[pc.Username] = true
		}
		if stateFilter != pb.ContainerState_CONTAINER_STATE_UNSPECIFIED && pc.State != stateFilter {
			continue
		}
		out = append(out, pc)
	}

	if hasLabelFilter {
		return out
	}
	for u, st := range pending {
		if seen[u] {
			continue
		}
		if usernameFilter != "" && u != usernameFilter {
			continue
		}
		if stateFilter != pb.ContainerState_CONTAINER_STATE_UNSPECIFIED && st != stateFilter {
			continue
		}
		out = append(out, &pb.Container{
			Name:     u + "-container",
			Username: u,
			State:    st,
			SshHost:  sshHost,
		})
	}
	return out
}

// boxCRMayRemain reports whether, in Box CR mode, username has a Box CR or the
// lookup could not tell. A create is accepted once the CR is written, so the
// box can be missing only because the operator has not built it yet (#4791).
func (s *ContainerServer) boxCRMayRemain(ctx context.Context, username string) bool {
	if s.boxWriter == nil {
		return false
	}
	exists, err := s.boxWriter.Exists(ctx, username)
	if err != nil {
		log.Printf("Looking up the Box CR of %q: %v", username, err)
		return true
	}
	return exists
}

// GetContainer gets information about a specific container
func (s *ContainerServer) GetContainer(ctx context.Context, req *pb.GetContainerRequest) (*pb.GetContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	// Check if there's a pending async creation
	// The creating goroutine writes the entry's fields under pendingMu, so
	// they are read from a copy taken under the lock; the pointer is kept
	// only for retirePendingCreation's identity check (#4251).
	s.pendingMu.RLock()
	pending, hasPending := s.pendingCreations[req.Username]
	var snap PendingCreation
	if hasPending {
		snap = *pending
	}
	s.pendingMu.RUnlock()

	if hasPending && snap.active() {
		// Determine if creating or provisioning
		state := pb.ContainerState_CONTAINER_STATE_CREATING
		if snap.Provisioning {
			state = pb.ContainerState_CONTAINER_STATE_PROVISIONING
		}
		return &pb.GetContainerResponse{
			Container: &pb.Container{
				Name:     fmt.Sprintf("%s-container", req.Username),
				Username: req.Username,
				State:    state,
			},
		}, nil
	}

	if hasPending && snap.Done && snap.Error != nil {
		// Creation failed - return ERROR state with error details
		log.Printf("Async creation failed for %q: %v", req.Username, snap.Error)
		return &pb.GetContainerResponse{
			Container: &pb.Container{
				Name:     fmt.Sprintf("%s-container", req.Username),
				Username: req.Username,
				State:    pb.ContainerState_CONTAINER_STATE_ERROR,
				// The caller polling an async create learns why it failed,
				// as a synchronous create's caller does (#4250).
				ProvisioningError: provisioningErrorFor(ctx, snap.Error.Error()),
			},
		}, nil
	}

	// Try to get from Incus
	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil || info == nil {
		// Not found locally — try peers. The forwarded-create record is read
		// before the lists, so one stored during the call is kept (#4250).
		fwdRec := s.loadForwardedCreation(req.Username)
		// Also read before the lists: a delete applied while they are
		// fetched forgets the older create, but a list may still name its box.
		olderBoxes := s.olderBoxBackends(fwdRec)
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			ch := s.choosePeerBox(authToken, req.Username, fwdRec, olderBoxes)
			if ch.box != nil {
				switch ch.order {
				case boxOlder:
					// The listed box predates the create, which is still
					// the last thing that happened (#4615).
					c, unanswered := s.forwardedCreationState(ctx, req.Username, true)
					if c != nil {
						return &pb.GetContainerResponse{Container: c}, nil
					}
					// The older box is not a stand-in: its RUNNING reads
					// as the create finished (#4791).
					if unanswered != "" {
						return nil, status.Errorf(codes.Unavailable, "cannot read the box of user %q: backend %q, which its create was sent to, cannot be reached; try again", req.Username, unanswered)
					}
				case boxUnclear:
					// It may be older: the create stays what is reported
					// (#4825). Its record is kept even once it has settled,
					// so that a delete still knows there are two boxes.
					c, gone := s.askForwardedCreation(ctx, req.Username, fwdRec)
					switch {
					case c != nil:
						return &pb.GetContainerResponse{Container: c}, nil
					case !gone:
						return nil, status.Errorf(codes.Unavailable, "cannot read the box of user %q: backend %q, which its create was sent to, cannot be reached; try again", req.Username, fwdRec.backendID)
					}
					s.forgetForwardedCreation(req.Username, fwdRec)
				case boxNewer:
					// The box listed on another backend is the current one;
					// a create remembered elsewhere is past (#4250). Beside
					// a further box the record still tells them apart.
					if len(ch.listing) == 1 {
						s.forgetForwardedCreation(req.Username, fwdRec)
					}
				case boxOfCreate:
					if fwdRec == nil {
						break
					}
					// A failed create can leave a box that its peer, a
					// Kubernetes one, lists as RUNNING: only that peer's own
					// answer has the ERROR and its cause (#4879). So the list
					// entry is used only when that peer has no box, and the
					// read is an error while that peer cannot answer. The
					// record stays while another box may exist, for a delete.
					c, unanswered := s.forwardedCreationState(ctx, req.Username, len(ch.relayed) > 0 || len(ch.unchecked) > 0)
					if c != nil {
						return &pb.GetContainerResponse{Container: c}, nil
					}
					if unanswered != "" {
						return nil, status.Errorf(codes.Unavailable, "cannot read the box of user %q: backend %q, which its create was sent to, cannot be reached; try again", req.Username, unanswered)
					}
					if ch.box.RelayedFrom != "" {
						// The create's peer has no box, so this is the one
						// the relaying peer lists, where a delete now goes.
						ch.box.BackendID = ch.listing[0]
					}
				}
				st := boxlxc.StatusFromInfo(ch.box)
				proto := toProtoContainer(&st)
				proto.Pool = s.resolvePool(proto.BackendId)
				proto.SshHost = s.sshHost
				return &pb.GetContainerResponse{
					Container: proto,
				}, nil
			}
		}
		// No peer lists it. A create this daemon forwarded is read from the
		// peer it went to, which alone still reports it once it has failed
		// (#4250).
		c, unanswered := s.forwardedCreationState(ctx, req.Username, false)
		if c != nil {
			return &pb.GetContainerResponse{Container: c}, nil
		}

		// If we had a pending creation that completed, clean it up
		if hasPending && snap.Done {
			s.retirePendingCreation(req.Username, pending)
		}
		// A box this daemon can say it does not have is NotFound (404 over
		// REST), which a daemon that forwarded its create reads as gone
		// (#4791). Not while a create it forwarded may still have one.
		missing := err == nil || incus.IsNotFound(err)
		if err == nil {
			err = fmt.Errorf("container not found")
		}
		err = fmt.Errorf("failed to get container: %w", err)
		if missing && unanswered == "" && !s.boxCRMayRemain(ctx, req.Username) {
			return nil, status.Error(codes.NotFound, err.Error())
		}
		return nil, err
	}

	// Clean up a finished pending creation. A cancelled one that is still
	// in flight stays: the creating goroutine drops it once it returns, and
	// if the delete that cancelled it fails, uncancelPendingCreation needs
	// it back, or the box reads RUNNING before it is published (#4251).
	if hasPending && snap.Done {
		s.retirePendingCreation(req.Username, pending)
	}

	protoInfo := toProtoContainer(info)
	protoInfo.Pool = s.resolvePool(protoInfo.BackendId)
	protoInfo.SshHost = s.sshHost
	// #1202: surface KEY_UNAVAILABLE before someone trips over it. ZFS lets
	// snapshots be taken with the key unloaded and refuses only to read them
	// back, so without this a tenant accumulates unrestorable snapshots and
	// nothing says so until a restore is attempted.
	s.withEncryptionState(ctx, protoInfo)
	return &pb.GetContainerResponse{
		Container: protoInfo,
		// TODO: Add metrics
	}, nil
}

// DeleteContainer deletes a container
func (s *ContainerServer) DeleteContainer(ctx context.Context, req *pb.DeleteContainerRequest) (resp *pb.DeleteContainerResponse, err error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}
	return s.deleteContainerAuthorized(ctx, req, deleteOnAnyBackend)
}

// deleteReach says where deleteContainerAuthorized may look for the box.
type deleteReach int

const (
	// deleteLocalOnly removes this daemon's own box and nothing else: a
	// local delete error is returned as it is. The zero value, so a caller
	// that does not choose never reaches a peer.
	deleteLocalOnly deleteReach = iota
	// deleteOnAnyBackend is the delete RPC's reach: this daemon's box, else
	// the peer that holds it.
	deleteOnAnyBackend
)

// deleteContainerAuthorized is DeleteContainer past its scope and tenant
// checks: the instance delete and every step after it (cascade cleanup, the
// deleted event, the sentinel notification, the IP map refresh). Callers
// authorise first; the daemon's own recipe deploy uses it, local only, to
// remove an agent owner box it just created that came up without its stamp.
func (s *ContainerServer) deleteContainerAuthorized(ctx context.Context, req *pb.DeleteContainerRequest, reach deleteReach) (resp *pb.DeleteContainerResponse, err error) {
	// #1083: everything past this point is a genuine attempt to delete a
	// container — k8s, peer-forwarded, or local-manager. Auth/validation
	// above is a client-side rejection, not a provisioning attempt, and is
	// deliberately not counted. Unlike CreateContainer, delete has no async
	// path — every branch below resolves synchronously, so one defer over
	// the named returns covers all three uniformly.
	provisionStart := time.Now()
	defer func() {
		s.platformStats.RecordProvisionAttempt(platformstats.OperationDelete, err == nil, time.Since(provisionStart))
	}()

	// The cleanup has no time limit, so it runs when the delete is decided and
	// recorded and nothing waits for it any more (#4924).
	resp, gone, err := s.deleteBox(ctx, req, reach)
	if gone != nil {
		s.cleanUpAfterDelete(ctx, gone)
	}
	return resp, err
}

// cleanUpAfterDelete removes what a deleted box leaves behind and tells the
// sentinel and the collector. All best-effort: a failure is logged and the
// delete stays a success, for the box is gone. A new box of the same user may
// already exist: nothing here may touch what belongs to that one.
func (s *ContainerServer) cleanUpAfterDelete(ctx context.Context, gone *goneBox) {
	// Without the cascade the public hostname returns 502 (the Caddy route
	// still points at a deleted upstream IP) and Caddy keeps trying to
	// ACME-renew an orphaned cert. The collaborators' grants go beside the
	// routes: a new box must not be open to them because a route hangs.
	gone.accountGone = func() { s.removeCollaboratorGrants(gone.username, gone.grantsRemoved) }
	s.cascadeGoneBox(ctx, gone)

	// Drop the box's pipe from the sentinel's routing table now rather than
	// leaving it live until the next tick (cloud #971 is the same clock,
	// read from the other end: a deleted box's key stays routable for up to
	// two minutes). Apply()'s stale-dir prune (#835) does the removal; this
	// just stops it waiting on the timer.
	s.notifySentinelKeyChange(ctx, "delete_container "+gone.username)

	// Refresh the collector's IP map so the deleted container's IP
	// is no longer claimed in source-IP attribution. Its boxes are the Incus
	// manager's, so there is nothing to refresh on Kubernetes.
	if _, isK8s := s.k8sBoxes(); !isK8s {
		s.refreshContainerIPMap()
	}
}

// deleteBox is deleteContainerAuthorized without the cleanup: it returns once
// the result is certain, with the box it deleted here, if any. That box is also
// returned with an error, when a second one, on a peer, was not deleted.
func (s *ContainerServer) deleteBox(ctx context.Context, req *pb.DeleteContainerRequest, reach deleteReach) (resp *pb.DeleteContainerResponse, gone *goneBox, err error) {
	containerName := fmt.Sprintf("%s-container", req.Username)
	// A deleted box has no forwarded create left to report (#4250), and the
	// reply of one still in flight where the delete acts must not record it
	// again (#4558). deletedOn is the peer it acted on, "" for this daemon.
	deleteSeq := s.nextForwardedCreationSeq()
	fwdRec := s.loadForwardedCreation(req.Username)
	// Read before any peer is listed, as GetContainer does.
	olderBoxes := s.olderBoxBackends(fwdRec)
	deletedOn := ""
	defer func() {
		if err == nil {
			s.applyForwardedDelete(req.Username, deleteSeq, deletedOn)
		}
	}()

	// A named backend is the whole reach of the delete (#4803).
	if req.BackendId != "" && reach == deleteOnAnyBackend {
		own, err := s.namesThisDaemon(req.BackendId)
		if err != nil {
			return nil, nil, err
		}
		if !own {
			if err := s.deleteOnNamedPeer(ctx, req); err != nil {
				return nil, nil, err
			}
			deletedOn = req.BackendId
			return &pb.DeleteContainerResponse{
				Message:       peerDelete{backendID: deletedOn}.message(req.Username),
				ContainerName: containerName,
			}, nil, nil
		}
		reach = deleteLocalOnly
	}

	// A newer create was sent to a peer: what is to go there is settled before
	// the older create here is cancelled or its box deleted, so that a refusal
	// leaves both (#4847).
	var newer newerPeerDelete
	checkedPeer := ""
	_, onK8s := s.k8sBoxes()
	asksPeers := !onK8s && s.peerPool != nil && reach == deleteOnAnyBackend
	if asksPeers {
		if checkedPeer = s.newerCreatePeer(req.Username); checkedPeer != "" {
			if newer, err = s.chooseNewerPeerDelete(ctx, req, fwdRec, olderBoxes, checkedPeer); err != nil {
				return nil, nil, err
			}
		}
	}

	// Claim any in-flight async creation before touching the instance (#1035).
	// Provisioning takes minutes, so a delete very often lands mid-run; without
	// this the goroutine reports the resulting "Instance not found" as
	// "Async container creation failed", which reads in the journal exactly
	// like a genuine create bug. Marking first (not after) matters: the
	// misleading exec errors are produced by the delete itself.
	claim := s.claimCreation(req.Username)
	defer func() {
		deletedHere := gone != nil || err == nil && deletedOn == ""
		s.endClaim(claim, req.Username, deleteSeq, deletedHere, err == nil)
	}()
	cancelledCreate := claim.now
	if cancelledCreate {
		log.Printf("Delete for %q arrived while its creation was still provisioning; cancelling the create", req.Username)
	}

	// A delete sent again before a cancelled create has ended cancels nothing
	// new, and is still a delete of that create (#4838), unless a newer create
	// was accepted: then newerPeer, if that one was sent to a peer, is where
	// the box meant is (#4847).
	cancelling, newerPeer := claim.entry, claim.newerPeer
	if claim.superseded {
		cancelling = nil
	}
	defer func() {
		// The newer create left nothing, so nothing is left to tell apart.
		if err == nil && newer.onlyOlder {
			s.forgetForwardedCreation(req.Username, fwdRec)
		}
	}()
	createInFlight := cancelledCreate || cancelling != nil
	switch {
	case newerPeer == checkedPeer:
	case claim.entry == nil:
		// The older create ended meanwhile: the newer box is still meant.
		newerPeer = checkedPeer
	case newerPeer == "":
		// A create newer than both was accepted here: an ordinary delete.
		newer = newerPeerDelete{}
	case asksPeers:
		s.uncancelPendingCreation(req.Username, cancelledCreate)
		return nil, nil, status.Errorf(codes.Unavailable, "nothing was deleted for %q: a newer create was accepted on backend %q meanwhile; try again", req.Username, newerPeer)
	}

	// A failed create's ERROR ends with the box (#4535). Read after the cancel
	// above, so a create that failed just before it is seen here.
	failedCreate := s.loadFailedCreation(req.Username)
	instanceMayRemain := false
	defer func() {
		if err == nil && failedCreate != nil && !instanceMayRemain {
			s.retirePendingCreation(req.Username, failedCreate)
		}
	}()

	// Before deleting, deregister Guacamole connection if this is a Windows VM
	s.deregisterGuacamoleConnection(req.Username)

	if bb, isK8s := s.k8sBoxes(); isK8s {
		// The backend's delete does not say that there was no box, which a
		// caller that names a backend is told (#4803), unless an earlier
		// delete is still to be finished (#4878).
		finished := false
		if req.BackendId != "" && failedCreate == nil && !createInFlight && !s.boxCRMayRemain(ctx, req.Username) {
			if st, gerr := bb.Get(ctx, box.BoxRef{Tenant: req.Username}); gerr == nil && st == nil {
				if f, ok := bb.(box.DeleteFinisher); ok {
					if finished, err = f.FinishDelete(ctx, box.BoxRef{Tenant: req.Username}); err != nil {
						return nil, nil, fmt.Errorf("failed to delete container: %w", err)
					}
				}
				if !finished {
					return nil, nil, status.Errorf(codes.NotFound, "this backend has no box of user %q; nothing was deleted", req.Username)
				}
			}
		}
		// K8s runtime: deleting the Sandbox cascades to its pod + Service via
		// owner refs; the backend keeps the namespace + data PVC (its
		// delete-retains-data contract) and removes the gateway Pipe + Secrets.
		if !finished {
			if err := bb.Delete(ctx, box.BoxRef{Tenant: req.Username}, req.Force); err != nil {
				s.uncancelPendingCreation(req.Username, cancelledCreate)
				return nil, nil, fmt.Errorf("failed to delete container: %w", err)
			}
		}
		gone = s.boxGone(containerName, req.Username) // before a subscriber acts on the event
		s.emitter.EmitContainerDeleted(containerName)
		return &pb.DeleteContainerResponse{
			Message:       fmt.Sprintf("Container for user %s deleted successfully", req.Username),
			ContainerName: containerName,
		}, gone, nil
	}

	// Recorded before the box is deleted, so that a repeat sent meanwhile does
	// not go on to another one. Only a caller's delete that names no backend is
	// one that a later one can repeat (#4803).
	removedNothing := false
	if reach == deleteOnAnyBackend {
		if err := s.reserveDelete(req.Username, deleteSeq, newer.backendID); err != nil {
			s.uncancelPendingCreation(req.Username, cancelledCreate)
			return nil, nil, err
		}
		defer func() { s.settleDelete(req.Username, deleteSeq, err != nil && removedNothing) }()
	}

	err = s.manager.Delete(req.Username, req.Force)
	if err != nil {
		noInstance := incus.IsNotFound(err)
		instanceMayRemain = !noInstance
		removedNothing = noInstance
		leftNothing := noInstance && failedCreate != nil
		endsOlder := false // the older create is all that the delete is about
		// Not found locally — try peers, unless the caller asked for this
		// daemon's box only. A create that failed on this daemon is what a
		// read reports, so its delete stays here too: a box of the user that
		// a peer lists is not the one meant (#4793). The same holds for a
		// create still in flight here, which reads CREATING (#4806), and for
		// one already cancelled that has not ended (#4838). A newer create sent
		// to a peer since lets it go on (#4847).
		// Nor does it go on when this daemon could not delete its own box or
		// could not tell whether it has one: that error is the answer (#4803).
		if s.peerPool != nil && reach == deleteOnAnyBackend && noInstance && failedCreate == nil && (!createInFlight || newerPeer != "") {
			d, refused := newer.withoutBoxHere, newer.withoutBoxErr
			switch {
			case newerPeer == "":
				// Nothing was deleted here, so a delete that overlaps this one
				// while the peers are asked is not held up by it.
				s.settleDelete(req.Username, deleteSeq, true)
				if d, refused = s.choosePeerDelete(ctx, req, fwdRec, olderBoxes); d.dropRecord {
					s.forgetForwardedCreation(req.Username, fwdRec)
				}
			case newer.onlyOlder && !claim.kept:
				// Cancelling the older create is the delete, also when another
				// delete that has not ended did it. Once one has succeeded,
				// reads report the peers' boxes and the usual rules apply.
				d, refused = peerDelete{unchecked: d.unchecked}, nil
				endsOlder = claim.entry != nil
			}
			if refused != nil {
				s.uncancelPendingCreation(req.Username, cancelledCreate)
				return nil, nil, refused
			}
			if d.backendID != "" {
				s.settleDelete(req.Username, deleteSeq, true)
				if err := s.reserveDelete(req.Username, deleteSeq, d.backendID); err != nil {
					s.uncancelPendingCreation(req.Username, cancelledCreate)
					return nil, nil, err
				}
				var fwdErr error
				if removedNothing, fwdErr = s.forwardDeleteTo(d.backendID, req, d.peerReach, extractAuthToken(ctx)); fwdErr != nil {
					s.uncancelPendingCreation(req.Username, cancelledCreate)
					return nil, nil, fwdErr
				}
				if d.createGone {
					s.forgetForwardedCreation(req.Username, fwdRec)
				}
				deletedOn = d.backendID
				return &pb.DeleteContainerResponse{
					Message:                    d.message(req.Username),
					ContainerName:              containerName,
					UnconfirmedCreateBackendId: d.unansweredCreate,
				}, nil, nil
			}
			// #1905: the container may genuinely be nowhere, or it may be
			// sitting on one of these unreachable backends — reporting
			// "deleted"/"not found" here would be a false positive/negative
			// on a real container.
			if len(d.unchecked) > 0 {
				s.uncancelPendingCreation(req.Username, cancelledCreate)
				endsHere := ""
				if endsOlder {
					endsHere = s.localBackendID()
				}
				return nil, nil, cannotConfirmDelete(req.Username, d.unchecked, endsHere)
			}
		}
		// The create failed and left no instance: clearing its ERROR is all
		// there is to delete (#4535). No cascade: the create's rollback removes
		// the host account it made, and one that existed before is not this
		// box's to remove.
		if leftNothing {
			return &pb.DeleteContainerResponse{
				Message:       fmt.Sprintf("Failed create for user %s cleared; it left no container", req.Username),
				ContainerName: containerName,
			}, nil, nil
		}
		// The create has no instance yet: cancelling it is the delete, and
		// its goroutine removes the box it goes on to finish.
		if noInstance && (createInFlight || endsOlder) {
			// A repeat cancels nothing: it cannot answer for a newer create,
			// whose box is still to come (#4838).
			if !cancelledCreate && !endsOlder && s.newerCreateUnderWay(cancelling) {
				return nil, nil, status.Errorf(codes.Unavailable, "cannot delete the box of user %q: a newer create for that user is in progress; try again once it has ended", req.Username)
			}
			return &pb.DeleteContainerResponse{
				Message:       fmt.Sprintf("Creation for user %s cancelled; a box it goes on to finish is removed", req.Username),
				ContainerName: containerName,
			}, nil, nil
		}
		s.uncancelPendingCreation(req.Username, cancelledCreate)
		if noInstance && req.BackendId != "" {
			return nil, nil, status.Errorf(codes.NotFound, "this backend has no box of user %q; nothing was deleted", req.Username)
		}
		return nil, nil, fmt.Errorf("failed to delete container: %w", err)
	}

	gone = s.boxGone(containerName, req.Username)
	// Before any new box of the user is announced.
	s.emitter.EmitContainerDeleted(containerName)
	// The older create's fate is settled, whatever a peer answers below.
	s.endClaim(claim, req.Username, deleteSeq, true, false)
	claim.counted = false
	msg := fmt.Sprintf("Container for user %s deleted successfully", req.Username)
	// The box deleted here was an older, unfinished create's. The one meant is
	// the newer create's, on its peer (#4847).
	var peerErr error
	if newer.backendID != "" || newer.err != nil {
		if peerErr = newer.err; peerErr == nil {
			_, peerErr = s.forwardDeleteTo(newer.backendID, req, ownBackendOnly, extractAuthToken(ctx))
		}
		if peerErr == nil {
			deletedOn = newer.backendID
			msg += fmt.Sprintf(", here and on backend %s%s", deletedOn, peerDelete{backendID: deletedOn, unchecked: newer.unchecked}.uncheckedNote())
		}
	}

	if peerErr != nil {
		return nil, gone, fmt.Errorf("the box of user %q on this backend was deleted, but the newer one on backend %q was not: %w", req.Username, newerPeer, peerErr)
	}
	return &pb.DeleteContainerResponse{
		Message:       msg,
		ContainerName: containerName,
	}, gone, nil
}

// supersedeEarlierCreates is called once a synchronous or Box CR create
// numbered seq is accepted, so that earlier creates no longer decide what
// GetContainer or DeleteContainer answers (#4556). A create that is refused or
// fails must not reach it: their state stays as it was.
func (s *ContainerServer) supersedeEarlierCreates(username string, seq uint64) {
	s.applyForwardedCreation(username, seq, "", time.Now())
	s.supersedePendingCreation(username, seq, "")
}

// supersedePendingCreation ends the reporting of a create older than the
// accepted create numbered seq (#4556): a finished entry is dropped, and one
// still in flight is marked so that its failure is not recorded. backendID is
// the peer that create was sent to, "" when it ran here.
func (s *ContainerServer) supersedePendingCreation(username string, seq uint64, backendID string) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	p, ok := s.pendingCreations[username]
	if !ok || p.seq > seq {
		return
	}
	if p.Done {
		delete(s.pendingCreations, username)
		return
	}
	p.superseded = true
	if seq > p.newerSeq {
		p.newerPeer, p.newerSeq = backendID, seq
	}
}

// beginLocalCreate records, on the user's unfinished async create, that
// another create is running on this daemon; call the result when it ends,
// with whether it made the box. It refuses while that async create's late box
// is being removed, which would take the new box with it (#4840).
func (s *ContainerServer) beginLocalCreate(username string) (func(made bool), error) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	p := s.pendingCreations[username]
	if p == nil || p.Done {
		return func(bool) {}, nil
	}
	if p.removing {
		return nil, status.Errorf(codes.Unavailable, "the box of a cancelled create for user %q is still being removed; try again", username)
	}
	p.localRunning++
	return func(made bool) {
		s.pendingMu.Lock()
		defer s.pendingMu.Unlock()
		p.localRunning--
		if made {
			p.localMadeSeq = s.nextForwardedCreationSeq()
		}
	}, nil
}

// loadFailedCreation returns the user's pending entry if its create failed, or
// nil (#4535).
func (s *ContainerServer) loadFailedCreation(username string) *PendingCreation {
	s.pendingMu.RLock()
	defer s.pendingMu.RUnlock()
	if p := s.pendingCreations[username]; p != nil && p.Done && p.Error != nil {
		return p
	}
	return nil
}

// retirePendingCreation drops the user's pending-creation entry, but only if it
// is still the one the caller read: a new create for the same user may have
// replaced it since (#4271).
func (s *ContainerServer) retirePendingCreation(username string, read *PendingCreation) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if cur, ok := s.pendingCreations[username]; ok && cur == read {
		delete(s.pendingCreations, username)
	}
}

// finishPublishedCreation ends an async creation whose box is published, so
// GetContainer and ListContainers report the box itself from now on (#4251).
// It acts only on the entry the creation recorded. A delete that landed
// during the publish steps cancelled it; the delete removed the box, which
// existed by then, so the entry is dropped and nothing is left to reap.
func (s *ContainerServer) finishPublishedCreation(username string, read *PendingCreation) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	cur, ok := s.pendingCreations[username]
	if !ok || cur != read {
		return
	}
	if cur.Cancelled {
		delete(s.pendingCreations, username)
		log.Printf("Async container creation for %q cancelled by delete request while it was being published", username)
		return
	}
	cur.Done = true
}

// cancelPendingCreation flags an in-flight async creation for this user as
// cancelled-by-delete and reports whether it found one (#1035). The creating
// goroutine can't be aborted mid-step — it's deep inside an image launch or a
// package install — so cancellation is about attribution, not interruption:
// the goroutine reads the flag on completion and logs a cancellation instead
// of a failure, and Get/List stop reporting CREATING for a box that is being
// torn down.
func (s *ContainerServer) cancelPendingCreation(username string) bool {
	claim := s.claimCreation(username)
	s.releaseClaim(claim)
	return claim.now
}

// creationClaim is what a delete finds of the user's unfinished async create.
type creationClaim struct {
	now bool // this call cancelled it
	// entry is the create if it is cancelled, by this call or an earlier one,
	// and has not ended; otherwise nil.
	entry *PendingCreation
	// superseded says a create accepted since takes over from it, so a delete
	// means the newer box. newerPeer is the backend that create was sent to,
	// "" when it ran here.
	superseded bool
	newerPeer  string
	// kept: an earlier delete that met the create has succeeded.
	kept bool
	// counted: the create waits for this delete.
	counted bool
}

// newerCreatePeer returns the backend that a create newer than the user's
// unfinished one here was sent to, or "". claimCreation reads it again.
func (s *ContainerServer) newerCreatePeer(username string) string {
	s.pendingMu.RLock()
	defer s.pendingMu.RUnlock()
	if p := s.pendingCreations[username]; p != nil && !p.Done {
		return p.newerPeer
	}
	return ""
}

// claimCreation cancels the user's in-flight create and reads it in one locked
// step: the creating goroutine may drop a cancelled entry at any moment. Until
// endClaim, that goroutine waits for the delete once it has finished; a create
// that has finished already does not.
func (s *ContainerServer) claimCreation(username string) creationClaim {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	p := s.pendingCreations[username]
	if p == nil || p.Done {
		return creationClaim{}
	}
	claim := creationClaim{now: !p.Cancelled, entry: p, superseded: p.superseded, newerPeer: p.newerPeer, kept: p.cancelKept}
	p.Cancelled = true
	if p.finished {
		p.lateCancel = p.lateCancel || claim.now
		return claim
	}
	claim.counted = true
	if p.deletes == 0 {
		p.deletesEnded = make(chan struct{})
	}
	p.deletes++
	return claim
}

// endClaim ends what claimCreation began, for the delete numbered seq. In one
// locked step it records the result and lets the create go on, so that the
// create decides on what this delete did (#4924). deletedHere says that a box
// made here before is gone, and ok that the delete reports success. Either
// makes the cancellation final: no other delete's refusal reverts it.
func (s *ContainerServer) endClaim(claim creationClaim, username string, seq uint64, deletedHere, ok bool) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if p := s.pendingCreations[username]; deletedHere && p != nil && seq > p.deletedSeq {
		p.deletedSeq = seq
	}
	p := claim.entry
	if p == nil {
		return
	}
	if deletedHere || ok {
		// Set again: the delete that set it may have failed and reverted it.
		p.Cancelled = true
		p.boxDeleted = p.boxDeleted || deletedHere
		p.cancelKept = p.cancelKept || ok
		// It failed while this delete ran: its ERROR ends with the delete.
		if p.Done && p.Error != nil && s.pendingCreations[username] == p {
			delete(s.pendingCreations, username)
		}
	}
	if claim.counted {
		if p.deletes--; p.deletes == 0 {
			close(p.deletesEnded)
		}
	}
}

// releaseClaim is endClaim for a delete that did nothing.
func (s *ContainerServer) releaseClaim(claim creationClaim) {
	s.endClaim(claim, "", 0, false, false)
}

// lockPendingAfterDeletes marks the user's async create as finished and locks
// pendingMu once every delete that met it before is decided. The create is
// about to act on its cancellation, which a delete that is refused takes back:
// acting on it earlier would remove the box although nothing was deleted
// (#4894). The lock is kept from the check on, so that no delete comes in
// between. A delete that comes later is not waited for, so the wait ends with
// the longest of those deletes, however many follow (#4924).
func (s *ContainerServer) lockPendingAfterDeletes(username string) {
	for {
		s.pendingMu.Lock()
		p := s.pendingCreations[username]
		if p != nil {
			p.finished = true
		}
		if p == nil || p.deletes == 0 {
			return
		}
		ended := p.deletesEnded
		s.pendingMu.Unlock()
		<-ended
	}
}

// beginForwardedCreate counts, on the user's unfinished async create, a newer
// create being sent to a peer. Call the result when it ends. Unlike
// beginLocalCreate it refuses nothing: the late box removed here is not the
// peer's.
func (s *ContainerServer) beginForwardedCreate(username string) func() {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	p := s.pendingCreations[username]
	if p == nil || p.Done {
		return func() {}
	}
	p.forwardRunning++
	return func() {
		s.pendingMu.Lock()
		defer s.pendingMu.Unlock()
		p.forwardRunning--
	}
}

// newerCreateUnderWay reports whether a create newer than p is running, has
// made a box here that no delete has followed, or was accepted after a delete
// read p as not superseded. A synchronous create stops being counted before it
// supersedes p, so the box it made is checked too.
func (s *ContainerServer) newerCreateUnderWay(p *PendingCreation) bool {
	s.pendingMu.RLock()
	defer s.pendingMu.RUnlock()
	return p.localRunning > 0 || p.forwardRunning > 0 || p.localMadeSeq > p.deletedSeq || p.superseded
}

// uncancelPendingCreation reverts a cancellation whose delete then failed, so
// a creation that is still genuinely running keeps reporting its real state.
// It acts only for the delete that set the flag, and only while no delete that
// met the cancelled create has reported success or removed its box.
func (s *ContainerServer) uncancelPendingCreation(username string, cancelled bool) {
	if !cancelled {
		return
	}
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if pending, exists := s.pendingCreations[username]; exists && !pending.cancelKept && !pending.boxDeleted {
		pending.Cancelled = false
	}
}

// cascadeContainerCleanup removes the resources that DeleteContainer's
// LXC-delete leaves behind. Documented as #69 / verified live against
// the demo cluster on 2026-05-14.
//
// Order is deliberate:
//  1. Route store first — kills the source of truth so RouteSyncJob
//     will reap the Caddy srv0 route on its next tick (5s). Deleting
//     directly from Caddy without this step lets the sync job
//     resurrect the route within seconds, producing the 502-after-
//     delete trap.
//  2. TLS subject removal — stops Caddy's ACME renewal loop for the
//     dead hostname. Harmless to keep (no upstream to challenge) but
//     wastes rate-limit budget over time.
//  3. Host user (jump-server account) — removes the Linux user, home,
//     and the containarium-shell wrapper. sshpiper auto-reaps the
//     user from its own config on the next keysync (2 min).
//
// On-disk Caddy cert at /data/caddy/certificates/... is intentionally
// left in place — it's harmless after step 2 (no renewal attempts) and
// avoids a "force" mode that the caller probably doesn't want.
func (s *ContainerServer) cascadeContainerCleanup(ctx context.Context, containerName, username string) {
	gone := s.boxGone(containerName, username)
	gone.grantsRemoved() // a box that moved away keeps its grants
	s.cascadeGoneBox(ctx, gone)
}

// goneBox is a box that this daemon has deleted and still has to clean up after.
// Its name may be a new box's by now.
type goneBox struct {
	containerName, username string
	accountRemoved          func() // call once its host account is removed
	accountGone             func() // if set, runs after that, beside the stores
	grantsRemoved           func() // call once its collaborators are removed
	routesListed            func() // call once its routes and ports are read
}

// boxGone records that the box is deleted. Call it before anything that waits
// for the delete goes on: until the cleanup has removed the box's host account,
// a new box of the user does not get one, and until it has removed the box's
// collaborators a new box has none and gets none.
func (s *ContainerServer) boxGone(containerName, username string) *goneBox {
	return &goneBox{
		containerName: containerName, username: username,
		accountRemoved: s.accountRemovals.begin(username), grantsRemoved: s.grantRemovals.begin(username),
		routesListed: s.routeListings.begin(containerName),
	}
}

// cascadeGoneBox is cascadeContainerCleanup for a box recorded before. The host
// account is removed beside the other steps, so that a new box's account does
// not wait for a store that hangs.
func (s *ContainerServer) cascadeGoneBox(ctx context.Context, gone *goneBox) {
	containerName, username := gone.containerName, gone.username
	accountDone := make(chan struct{})
	go func() {
		defer close(accountDone)
		// 3. Host user. DeleteJumpServerAccount is idempotent (no-op if the
		//    user doesn't exist), so calling it when there isn't one is fine.
		if err := deleteJumpServerAccount(username, false); err != nil {
			log.Printf("[delete-cascade] delete host user %q failed: %v (manual cleanup: run userdel -r for the account named above)", username, err)
		} else {
			log.Printf("[delete-cascade] removed host user %q", username)
		}
		gone.accountRemoved()
		if gone.accountGone != nil {
			gone.accountGone()
		}
	}()
	defer func() { <-accountDone }()

	// What is the old box's is read first, and what is removed is that, unless
	// it was saved again since. Until it is read, this daemon saves no route
	// or port for a new box of the name (waitOldRoutesListed).
	//
	// 1. Route store: enumerate this container's routes and drop each.
	//    Skip if routeStore was never wired (daemon without app-hosting).
	var routes []*app.RouteRecord
	if s.routeStore != nil {
		var err error
		if routes, err = s.routeStore.ListByContainer(ctx, containerName); err != nil {
			log.Printf("[delete-cascade] list routes for %q failed: %v", containerName, err)
		}
	}
	//     While the passthrough store is required but absent (degraded start,
	//     #3333) the box is remembered and 2b runs when it installs (#3407).
	pt := s.passthroughStoreForCascade(containerName)
	var ports []*network.PassthroughRecord
	if pt != nil {
		var err error
		if ports, err = pt.ListByContainer(ctx, containerName); err != nil {
			log.Printf("[delete-cascade] list passthrough routes for %q failed: %v", containerName, err)
		}
	}
	gone.routesListed()

	for _, r := range routes {
		if err := s.routeStore.DeleteUnlessSavedAgain(ctx, r); err != nil {
			log.Printf("[delete-cascade] delete route %q failed: %v", r.FullDomain, err)
			continue
		}
		log.Printf("[delete-cascade] removed route %q (RouteSyncJob will reap Caddy entry)", r.FullDomain)

		// 2. TLS subject: only if we also have a proxy manager.
		if s.proxyManager != nil {
			if err := s.proxyManager.RemoveTLSSubject(r.FullDomain); err != nil {
				log.Printf("[delete-cascade] remove TLS subject %q failed: %v", r.FullDomain, err)
			} else {
				log.Printf("[delete-cascade] removed TLS automation subject %q", r.FullDomain)
			}
		}
	}

	// 2b. Passthrough store: same cascade, for TCP/UDP passthrough routes
	//     (#1462). Without this a deleted box's external_port stays claimed
	//     forever — a later recipe deploy wanting that same port fails with
	//     a stale "already claimed" conflict against a container that no
	//     longer exists.
	if err := removeListedPassthroughRoutes(ctx, pt, ports); err != nil {
		log.Printf("[delete-cascade] passthrough routes for %q: %v", containerName, err)
	}
}

// collabSkippedDeletes is the collaborator half of the delete cascade's
// remember-and-replay (the passthrough half is passthroughSkippedDeletes,
// #3407): a box deleted while the collaborator store is pending keeps its
// grant rows, and a box later created under the same name would inherit
// them. The cascade remembers the owner instead and SetCollaboratorManager
// removes the grants when the store installs. The check and the remembering
// share mu with the install. In memory only: a daemon restarted inside the
// window loses the list.
type collabSkippedDeletes struct {
	mu    sync.Mutex
	boxes []skippedGrants
}

// skippedGrants is an owner whose deleted box still has its grants; removed is
// called once they are gone.
type skippedGrants struct {
	owner   string
	removed func()
}

// removeCollaboratorGrants drops every collaborator grant on a deleted box,
// with their host accounts, so a box later created under the same name does
// not inherit the old box's collaborators. It runs on delete only: a move
// keeps its grants. While the collaborator store is pending it remembers the
// owner for the install to replay. Best-effort like the rest of the cascade;
// a failure is logged with what to clean up by hand.
//
// A new box of that name may exist by now. It has no grants of its own yet:
// this daemon adds none until removed is called, which is when the removal has
// ended, by the replay if it is left to that (#4924).
func (s *ContainerServer) removeCollaboratorGrants(owner string, removed func()) {
	s.collabSkipped.mu.Lock()
	cm := s.loadCollaboratorManager()
	if cm == nil {
		if s.collaboratorsPending.Load() {
			s.collabSkipped.boxes = append(s.collabSkipped.boxes, skippedGrants{owner: owner, removed: removed})
			log.Printf("[delete-cascade] collaborator store not installed yet; collaborator grants for %q are removed when it installs", owner)
		} else {
			log.Printf("[delete-cascade] no collaborator store on this daemon; no collaborator grants to remove for %q", owner)
			removed()
		}
		s.collabSkipped.mu.Unlock()
		return
	}
	s.collabSkipped.mu.Unlock()
	defer removed()
	s.dropCollaboratorGrants(cm, owner, "[delete-cascade]")
}

// dropCollaboratorGrants removes owner's box's grants through cm.
func (s *ContainerServer) dropCollaboratorGrants(cm *container.CollaboratorManager, owner, tag string) {
	remove := s.removeGrantsFn
	if remove == nil {
		remove = (*container.CollaboratorManager).RemoveAllCollaborators
	}
	if err := remove(cm, owner); err != nil {
		log.Printf("Warning: %s remove collaborator grants for %q failed: %v (rows for box %q remain; remove them with `containarium collaborator remove` before a box of that name is created again)", tag, owner, err, owner+"-container")
		return
	}
	log.Printf("%s removed collaborator grants for %q", tag, owner)
}

// lifecycleError wraps a start/stop failure with a gRPC code so the gateway
// stops reporting every failure as Unknown (#3242): a missing instance is
// NotFound, anything else gets fallback. The message keeps the original text.
func lifecycleError(fallback codes.Code, msg string, cause error) error {
	if incus.IsNotFound(cause) {
		return status.Error(codes.NotFound, msg)
	}
	return status.Error(fallback, msg)
}

// StartContainer starts a stopped container
func (s *ContainerServer) StartContainer(ctx context.Context, req *pb.StartContainerRequest) (*pb.StartContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	// Operator hold (#3721). An explicit start by an operator-level caller
	// (admin role) lifts the hold; a tenant-level start is refused, and a
	// start made on someone else's behalf (respect_hold: wake-on-HTTP) is
	// refused and leaves it. Checked before the dataset is unlocked or
	// anything starts. A box that is not on this backend is left to its own
	// backend: the flag and the caller's token travel with the forwarded
	// request.
	if _, isK8s := s.k8sBoxes(); !isK8s {
		if cur, gerr := s.manager.Get(req.Username); gerr == nil && cur != nil && cur.Held {
			if req.RespectHold {
				return nil, status.Errorf(codes.FailedPrecondition,
					"box %s is held by the operator and was not started; an explicit start lifts the hold", req.Username)
			}
			if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
				if status.Code(err) != codes.PermissionDenied {
					return nil, err
				}
				return nil, status.Errorf(codes.PermissionDenied,
					"box %s is held by the operator and was not started; only an operator can release the hold", req.Username)
			}
			if _, err := s.manager.Release(req.Username); err != nil {
				return nil, status.Errorf(codes.Internal, "failed to lift the hold on %s, box not started: %v", req.Username, err)
			}
			log.Printf("[hold] released box=%q reason=explicit-start", req.Username)
		}
	}

	alreadyRunning := false
	if bb, isK8s := s.k8sBoxes(); isK8s {
		// K8s runtime: resume the Sandbox (operatingMode=Running); the
		// agent-sandbox controller recreates the pod with the retained PVC.
		if err := bb.Start(ctx, box.BoxRef{Tenant: req.Username}); err != nil {
			return nil, fmt.Errorf("failed to start container: %w", err)
		}
	} else {
		// Pre-start hook (#1199): unlock the dataset before the LXC
		// boots. A failure stops the start — a container whose storage
		// is unreadable is worse than one that refused to come up.
		if err := s.encryption.PreStart(ctx, req.Username+"-container"); err != nil {
			// The box stays stopped. If a hold was just released its
			// boot.autostart is back on: turn it off as a stop would (#4311).
			s.autostartOffStoppedBox(req.Username, container.AutostartOffStartFailed)
			return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		if c, err := s.manager.StartIfStopped(req.Username); err == nil {
			alreadyRunning = !c
		} else {
			// Try peer
			if s.peerPool != nil {
				authToken := extractAuthToken(ctx)
				peer, unreachablePeers := s.peerPool.FindContainerPeer(req.Username, authToken)
				if peer == nil && len(unreachablePeers) > 0 {
					// #1905: don't report "failed to start" (which reads as
					// "no such container") when the container may actually
					// be sitting on a backend we just couldn't reach.
					return nil, status.Errorf(codes.Unavailable, "cannot start %s: %d backend(s) unreachable (%s)",
						req.Username, len(unreachablePeers), unreachablePeers[0].Reason)
				}
				if peer != nil {
					body, _ := json.Marshal(map[string]interface{}{
						"wait_for_ready":        req.WaitForReady,
						"ready_timeout_seconds": req.ReadyTimeoutSeconds,
						"respect_hold":          req.RespectHold,
					})
					respBody, statusCode, fwdErr := peer.ForwardRequest("POST", fmt.Sprintf("/v1/containers/%s/start", req.Username), authToken, body)
					if err := peerCallError(peer.ID, "start "+req.Username, statusCode, respBody, fwdErr); err != nil {
						return nil, err
					}
					// #1411: a peer-forwarded start reached the local
					// stamp below only when Start succeeded on THIS
					// daemon — never on this branch, so a container
					// woken on a peer got none of the anti-thrash
					// grace a locally-woken one does, and the very
					// next autosleep tick could put it straight back
					// to sleep. Best-effort, same as the local-success
					// stamp: a failure here just means one extra
					// wake→sleep flap, not a broken start.
					if err := s.manager.SetConfig(req.Username+"-container", incus.LastStartedAtKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
						log.Printf("[autosleep] failed to stamp %s on %q after peer-forward: %v (continuing)", incus.LastStartedAtKey, req.Username, err)
					}
					return &pb.StartContainerResponse{
						Message: fmt.Sprintf("Container for user %s started on backend %s", req.Username, peer.ID),
					}, nil
				}
			}
			return nil, lifecycleError(codes.Internal, fmt.Sprintf("failed to start container: %v", err), err)
		}

		// #3242: the end state already held; nothing changed, so skip the
		// start-time stamps, secret re-delivery and the started event.
		if alreadyRunning {
			info, gerr := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
			if gerr != nil {
				return nil, fmt.Errorf("container already running but failed to get info: %w", gerr)
			}
			resp := &pb.StartContainerResponse{
				Message: fmt.Sprintf("Container for user %s was already running", req.Username),
			}
			if info != nil {
				resp.Container = toProtoContainer(info)
			}
			return resp, nil
		}

		// Stamp last-start timestamp so the Phase 2 auto-sleep ticker can
		// enforce its anti-thrash window (don't sleep within 2× threshold
		// of the most recent start). Best-effort — if the SetConfig fails
		// the container is already running, and the worst case is one
		// extra wake → sleep flap.
		if err := s.manager.SetConfig(req.Username+"-container", incus.LastStartedAtKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
			log.Printf("[autosleep] failed to stamp %s on %q: %v (continuing)", incus.LastStartedAtKey, req.Username, err)
		}

		// Two-phase reaping (#525): the box is running again, so clear stopped_at.
		// This resets the stopped→delete timer — a box someone keeps waking to
		// investigate never gets reaped; only a box left continuously stopped past
		// its window does. Best-effort + idempotent (UnsetConfig of an absent key
		// is a no-op).
		if err := s.manager.UnsetConfig(req.Username+"-container", incus.StoppedAtKey); err != nil {
			log.Printf("[ttl] failed to clear %s on %q: %v (continuing)", incus.StoppedAtKey, req.Username, err)
		}
		// The stop reason goes with stopped_at (#3977): a running box has no
		// stop to explain.
		if err := s.manager.UnsetConfig(req.Username+"-container", incus.StopReasonKey); err != nil {
			log.Printf("[stop] failed to clear %s on %q: %v (continuing)", incus.StopReasonKey, req.Username, err)
		}

		// Guardrail hook drop-in (#3762): a box started while its switch is
		// on gets the drop-in now, not at the next periodic check. Off the
		// request path: it pushes a binary and execs in the box.
		if s.boxStarted != nil {
			go s.boxStarted(req.Username)
		}

		// Re-deliver tenant secrets from the current DB state. Picks up
		// any rotations that happened while the box was stopped; existing
		// processes won't see the change (POSIX inherit-at-fork), but new
		// execs and new sessions will.
		if s.loadSecretsStore() != nil {
			if res, err := s.stampSecrets(ctx, req.Username); err != nil {
				log.Printf("[secrets] failed to re-deliver on start of %q's box: %v (continuing)", req.Username, err)
			} else if res.Delivered > 0 {
				log.Printf("[secrets] re-delivered %d secret(s) to %q's box at start time", res.Delivered, req.Username)
			}
		}
	}

	// A start the daemon made on its own is logged with its reason (#3721),
	// so a start the operator did not ask for is visible in the daemon log.
	if _, isWake := ctx.Value(wakeTargetPortKey{}).(int); isWake && !alreadyRunning {
		log.Printf("[wake] started box=%q reason=wake-on-http", req.Username)
	}

	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, fmt.Errorf("container started but failed to get info: %w", err)
	}
	if info == nil {
		return nil, fmt.Errorf("container started but not found on read-back")
	}

	timedOut := false
	if req.WaitForReady {
		timeoutSec := req.ReadyTimeoutSeconds
		if timeoutSec <= 0 {
			timeoutSec = 30
		}
		timedOut = s.waitForContainerReady(ctx, req.Username, info.IPAddress, time.Duration(timeoutSec)*time.Second)
	}

	s.emitter.EmitContainerStarted(toProtoContainer(info))

	// Post-start: point this container's Caddy routes back at the
	// container's direct IP/port (undo the wake-mode swap that
	// StopForAutoSleep applied when the container went to sleep).
	// Only fires for containers with auto-sleep enabled — that's the
	// only path that could have left them in wake mode in the first
	// place. Best-effort; RouteSyncJob re-converges if this fails.
	if s.wakeRouter != nil && s.routeStore != nil && info != nil && info.AutoSleepEnabled {
		containerName := req.Username + "-container"
		routes, err := s.routeStore.ListByContainer(ctx, containerName)
		if err != nil {
			log.Printf("[wake] list routes for %q: %v (skipping swap-to-direct)", containerName, err)
		} else if len(routes) > 0 {
			if err := s.wakeRouter.SwapToDirect(ctx, containerName, routes); err != nil {
				log.Printf("[wake] swap-to-direct %q: %v", containerName, err)
			}
		}
	}

	msg := fmt.Sprintf("Container for user %s started successfully", req.Username)
	if req.WaitForReady && timedOut {
		msg = fmt.Sprintf("Container for user %s started but readiness probe timed out", req.Username)
	}

	return &pb.StartContainerResponse{
		Message:       msg,
		Container:     toProtoContainer(info),
		ReadyTimedOut: timedOut,
	}, nil
}

// waitForContainerReady polls the first routed TCP port using the Box's
// current IP, rather than the possibly stale IP captured just after start.
// No configured route means there is no application port to wait for.
func (s *ContainerServer) waitForContainerReady(ctx context.Context, username, containerIP string, total time.Duration) bool {
	if s.routeStore == nil {
		return false
	}
	containerName := username + "-container"
	routes, err := s.routeStore.ListByContainer(ctx, containerName)
	if err != nil || len(routes) == 0 {
		return false
	}
	port := routes[0].TargetPort
	// Only an internal HTTP wake may select the already-authorized
	// triggering route, rather than the first route in the store.
	if wakePort, ok := ctx.Value(wakeTargetPortKey{}).(int); ok && wakePort > 0 {
		port = wakePort
	}
	if port <= 0 {
		return false
	}

	// Test-only servers without a Box backend retain the supplied IP.
	// Real backends always re-read it, including the K8s implementation.
	readIP := func() string {
		if s.manager == nil && s.boxBackend == nil {
			return containerIP
		}
		info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: username})
		if err != nil || info == nil {
			return ""
		}
		return info.IPAddress
	}
	_, ready := awaitWakeEndpoint(ctx, total, port, readIP)
	return !ready
}

// StopContainer stops a running container
func (s *ContainerServer) StopContainer(ctx context.Context, req *pb.StopContainerRequest) (*pb.StopContainerResponse, error) {
	// #3977: the call does not say who sent it, so a user's stop and a
	// control plane's policy stop are both API_REQUEST.
	reason := pb.StopReason_STOP_REASON_API_REQUEST
	if req.Hold {
		reason = pb.StopReason_STOP_REASON_HOLD
	}
	return s.stopContainer(ctx, req, reason)
}

// stopContainer is StopContainer with the reason it records next to
// stopped_at (#3977). StopForAutoSleep passes AUTO_SLEEP.
func (s *ContainerServer) stopContainer(ctx context.Context, req *pb.StopContainerRequest, reason pb.StopReason) (*pb.StopContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	// Operator hold (#3721): store the hold BEFORE stopping, and fail the
	// call if it cannot be stored, so a box is never reported held when it
	// is not. A held box that is still running for a moment is safe (wake
	// and skill runs already refuse it); a stopped box that silently is not
	// held is the failure this field exists to remove. A box that is not on
	// this backend gets its hold from its own backend via the forwarded stop.
	if req.Hold {
		if _, isK8s := s.k8sBoxes(); isK8s {
			return nil, status.Error(codes.Unimplemented, "hold is not supported on the Kubernetes runtime")
		}
		if cur, gerr := s.manager.Get(req.Username); gerr == nil && cur != nil {
			if err := s.manager.Hold(req.Username); err != nil {
				return nil, status.Errorf(codes.Internal, "failed to hold %s, box not stopped: %v", req.Username, err)
			}
			log.Printf("[hold] placed box=%q", req.Username)
		}
	}

	alreadyStopped := false
	if bb, isK8s := s.k8sBoxes(); isK8s {
		// K8s runtime: suspend the Sandbox (operatingMode=Suspended); the
		// controller deletes only the pod — PVC + Service + identity persist.
		if err := bb.Stop(ctx, box.BoxRef{Tenant: req.Username}, req.Force); err != nil {
			return nil, fmt.Errorf("failed to stop container: %w", err)
		}
	} else if c, err := s.manager.StopIfRunning(req.Username, req.Force); err != nil {
		// Try peer
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			peer, unreachablePeers := s.peerPool.FindContainerPeer(req.Username, authToken)
			if peer == nil && len(unreachablePeers) > 0 {
				// #1905: don't report "failed to stop" as if the container
				// didn't exist when its backend was merely unreachable.
				return nil, status.Errorf(codes.Unavailable, "cannot stop %s: %d backend(s) unreachable (%s)",
					req.Username, len(unreachablePeers), unreachablePeers[0].Reason)
			}
			if peer != nil {
				body, _ := json.Marshal(map[string]bool{"force": req.Force, "hold": req.Hold})
				respBody, statusCode, fwdErr := peer.ForwardRequest("POST", fmt.Sprintf("/v1/containers/%s/stop", req.Username), authToken, body)
				if err := peerCallError(peer.ID, "stop "+req.Username, statusCode, respBody, fwdErr); err != nil {
					return nil, err
				}
				return &pb.StopContainerResponse{
					Message: fmt.Sprintf("Container for user %s stopped on backend %s", req.Username, peer.ID),
				}, nil
			}
		}
		return nil, lifecycleError(codes.Internal, fmt.Sprintf("failed to stop container: %v", err), err)
	} else if !c {
		// #3242: the end state already held. Nothing changed, so none of the
		// post-stop work runs: re-stamping stopped_at would keep postponing the
		// stopped->delete timer (#525) on every redundant stop.
		alreadyStopped = true
	}

	if alreadyStopped {
		// Already down: still make sure a restart does not start it (#4311).
		s.autostartOffAfterStop(req.Username, reason)
		info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
		if err != nil {
			return nil, fmt.Errorf("container already stopped but failed to get info: %w", err)
		}
		resp := &pb.StopContainerResponse{
			Message: fmt.Sprintf("Container for user %s was already stopped", req.Username),
		}
		if info != nil {
			resp.Container = toProtoContainer(info)
		}
		return resp, nil
	}

	// Post-stop hook (#1201): drop the encryption key so the stopped
	// container's dataset is ciphertext, including to host root. Runs
	// only once the LXC is actually down — unloading a key under a
	// running container would pull its storage away.
	//
	// Best-effort by design: the container has already stopped, so a
	// failed unload cannot be reported as a failed stop. The operator
	// learns from the log, and "key still in use" (a co-tenant still
	// running under the same encryptionroot) is the expected case.
	s.encryption.PostStop(ctx, req.Username+"-container")

	// The box is down on this backend: turn boot.autostart off so a host or
	// Incus restart does not start it again (#4311). After the stop, never
	// before, so a failed stop leaves a running box that still comes back;
	// and after the key unload above, which must not wait on bookkeeping.
	s.autostartOffAfterStop(req.Username, reason)

	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, fmt.Errorf("container stopped but failed to get info: %w", err)
	}
	if info == nil {
		return nil, fmt.Errorf("container stopped but not found on read-back")
	}

	// Two-phase reaping (#525): record when the box became stopped so the
	// ttlsweeper's stopped→delete timer runs from here. Best-effort — a failed
	// stamp just means the stopped→delete clock doesn't start until a later
	// stop restamps it; it never fails the stop. Only matters for boxes that
	// opted into delete_after_stopped, but stamping unconditionally keeps the
	// timestamp honest for any box and costs one config write. LXC-only: the
	// stopped→delete rule isn't modeled on the k8s runtime yet.
	if _, isK8s := s.k8sBoxes(); !isK8s {
		if serr := s.manager.SetConfig(info.Ref.Name, incus.StoppedAtKey, time.Now().UTC().Format(time.RFC3339)); serr != nil {
			log.Printf("[ttl] failed to stamp %s on %q: %v (stopped→delete timer not started)", incus.StoppedAtKey, info.Ref.Name, serr)
		}
		// Why it stopped (#3977), next to when. Best-effort like stopped_at: a
		// failed write leaves the box reporting UNKNOWN, never a wrong reason.
		if v, ok := boxlifecycle.ConfigValue(reason); ok {
			if serr := s.manager.SetConfig(info.Ref.Name, incus.StopReasonKey, v); serr != nil {
				log.Printf("[stop] failed to stamp %s on %q: %v (reports UNKNOWN)", incus.StopReasonKey, info.Ref.Name, serr)
			}
		}
	}

	s.emitter.EmitContainerStopped(toProtoContainer(info))

	return &pb.StopContainerResponse{
		Message:   fmt.Sprintf("Container for user %s stopped successfully", req.Username),
		Container: toProtoContainer(info),
	}, nil
}

// StopForAutoSleep is the entry point for the autosleep ticker. It
// reuses StopContainer's full plumbing (manager.Stop, event emission)
// so observers can't distinguish an auto-sleep from a manual stop on
// the bus — by design — and prepends a tagged log line so operators
// can grep for the reason that triggered it.
//
// Lives on ContainerServer rather than the autosleep package so the
// ticker depends on a narrow interface (Stopper) rather than the full
// internal/server import graph.
func (s *ContainerServer) StopForAutoSleep(ctx context.Context, username, reason string, idleMinutes int) error {
	// Autosleep is daemon-internal — promote the context to the system
	// identity so the StopContainer authz check passes.
	ctx = auth.ContextWithSystemIdentity(ctx)
	log.Printf("[autosleep] stopping username=%q reason=%q idle_minutes=%d", username, reason, idleMinutes)

	// Swap Caddy routes to the wake handler BEFORE stopping the
	// container. Doing the swap first means any request arriving in
	// the brief stop-window lands on /wake/, which (since the
	// container is still Running at that instant) returns ready=true
	// immediately and proxies through — one extra hop, but no 502.
	// The reverse order leaves Caddy pointing at a dead container
	// for the duration of the graceful stop, which is a guaranteed
	// 502 window on every auto-sleep event. See #224.
	if s.wakeRouter != nil && s.routeStore != nil {
		containerName := username + "-container"
		routes, err := s.routeStore.ListByContainer(ctx, containerName)
		if err != nil {
			log.Printf("[autosleep] list routes for %q: %v (skipping swap-to-wake)", containerName, err)
		} else if len(routes) > 0 {
			if err := s.wakeRouter.SwapToWake(ctx, containerName, routes); err != nil {
				log.Printf("[autosleep] swap-to-wake %q: %v", containerName, err)
				// Don't fail the stop — RouteSyncJob will re-converge.
			}
		}
	}

	if _, err := s.stopContainer(ctx, &pb.StopContainerRequest{Username: username, Force: false}, pb.StopReason_STOP_REASON_AUTO_SLEEP); err != nil {
		return err
	}
	return nil
}

// ResizeContainer dynamically resizes container resources
func (s *ContainerServer) ResizeContainer(ctx context.Context, req *pb.ResizeContainerRequest) (*pb.ResizeContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	// At least one resource must be specified
	if req.Cpu == "" && req.Memory == "" && req.Disk == "" && req.CpuRequest == "" && req.MemoryRequest == "" {
		return nil, fmt.Errorf("at least one resource (cpu, memory, disk, cpu_request, or memory_request) must be specified")
	}

	containerName := fmt.Sprintf("%s-container", req.Username)

	if bb, isK8s := s.k8sBoxes(); isK8s {
		ref := box.BoxRef{Tenant: req.Username}
		if err := bb.Resize(ctx, ref, box.ResourceLimits{CPU: req.Cpu, Memory: req.Memory, Disk: req.Disk, CPURequest: req.CpuRequest, MemoryRequest: req.MemoryRequest}); err != nil {
			return nil, fmt.Errorf("failed to resize container: %w", err)
		}
		// The agent-sandbox controller doesn't restart a live pod on template
		// drift, so bounce a running box (suspend → resume, i.e. pod recreate)
		// to apply the new limits now — same downtime as the StatefulSet
		// rolling restart the old path triggered. A stopped box just picks the
		// limits up at its next start.
		if cur, gerr := bb.Get(ctx, ref); gerr == nil && cur != nil && cur.State == pb.ContainerState_CONTAINER_STATE_RUNNING {
			if err := bb.Stop(ctx, ref, false); err != nil {
				return nil, fmt.Errorf("resized but failed to restart (stop) container: %w", err)
			}
			if err := bb.Start(ctx, ref); err != nil {
				return nil, fmt.Errorf("resized but failed to restart (start) container: %w", err)
			}
		}
		info, err := s.boxes().Get(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("failed to get updated container info: %w", err)
		}
		if info == nil {
			return nil, fmt.Errorf("container resized but not found on read-back")
		}
		return &pb.ResizeContainerResponse{
			Message:   fmt.Sprintf("Container %s resized successfully", containerName),
			Container: toProtoContainer(info),
		}, nil
	}

	// CPU capacity admission (#1579): only when the gate is enabled and the
	// resize actually names a new CPU value, and only once the container is
	// confirmed to live on THIS host — checked here, before the local resize
	// attempt below, rather than unconditionally before the local/peer
	// dispatch decision, so a resize routed to a peer is never evaluated
	// against the wrong host's capacity. The peer's own ResizeContainer
	// handler runs this same check against its own host once the request is
	// forwarded, so no forwarding-side admission logic is needed here.
	//
	// #1588: an admitted resize reserves its cores until cpuRelease runs.
	// ResizeContainer is fully synchronous with several return points below
	// (local success, peer-forwarded success, various errors) — deferring a
	// closure over cpuRelease, rather than calling it inline, releases the
	// reservation on every one of them uniformly instead of needing a call
	// at each site.
	cpuRelease := noopRelease
	defer func() { cpuRelease() }()
	if s.cpuOvercommitFactor > 0 && req.Cpu != "" {
		if current, gerr := s.manager.GetInfo(containerName); gerr == nil && current != nil {
			rel, aerr := s.admitCPUResize(req.Username, current.CPU, req.Cpu)
			if aerr != nil {
				return nil, aerr
			}
			cpuRelease = rel
		}
	}

	// Perform resize — try local first, then peer
	if err := s.manager.Resize(containerName, req.Cpu, req.Memory, req.Disk, false); err != nil {
		// Container not found locally — check peers
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			log.Printf("[resize] container %q not local, searching peers (token len=%d)", containerName, len(authToken))
			peer, unreachablePeers := s.peerPool.FindContainerPeer(req.Username, authToken)
			if peer == nil && len(unreachablePeers) > 0 {
				// #1905: don't report "failed to resize" as if the
				// container didn't exist when its backend was merely
				// unreachable.
				return nil, fmt.Errorf("cannot resize %q: %d backend(s) unreachable (%q)",
					req.Username, len(unreachablePeers), unreachablePeers[0].Reason)
			}
			if peer != nil {
				log.Printf("[resize] found %q on peer %s, forwarding", containerName, peer.ID)
				body, _ := json.Marshal(map[string]string{
					"cpu":           req.Cpu,
					"memory":        req.Memory,
					"disk":          req.Disk,
					"memoryRequest": req.MemoryRequest,
					"cpuRequest":    req.CpuRequest,
				})
				respBody, statusCode, fwdErr := peer.ForwardRequest("PUT", fmt.Sprintf("/v1/containers/%s/resize", req.Username), authToken, body)
				if fwdErr != nil {
					return nil, fmt.Errorf("failed to resize container on peer %s: %w", peer.ID, fwdErr)
				}
				if statusCode >= 400 {
					return nil, fmt.Errorf("peer %s returned status %d for resize: %q", peer.ID, statusCode, string(respBody))
				}
				return &pb.ResizeContainerResponse{
					Message: fmt.Sprintf("Container %s resized on backend %s", containerName, peer.ID),
				}, nil
			}
		}
		return nil, fmt.Errorf("failed to resize container: %w", err)
	}

	// Get updated container info
	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, fmt.Errorf("failed to get updated container info: %w", err)
	}
	if info == nil {
		return nil, fmt.Errorf("container resized but not found on read-back")
	}

	// Convert to protobuf
	protoContainer := toProtoContainer(info)

	return &pb.ResizeContainerResponse{
		Message:   fmt.Sprintf("Container %s resized successfully", containerName),
		Container: protoContainer,
	}, nil
}

// CleanupDisk frees disk space inside a container
func (s *ContainerServer) CleanupDisk(ctx context.Context, req *pb.CleanupDiskRequest) (*pb.CleanupDiskResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	message, freedBytes, err := s.manager.CleanupDisk(req.Username)
	if err != nil {
		// Try peer
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			peer, unreachablePeers := s.peerPool.FindContainerPeer(req.Username, authToken)
			if peer == nil && len(unreachablePeers) > 0 {
				// #1905: don't report "failed to cleanup" as if the
				// container didn't exist when its backend was merely
				// unreachable.
				return nil, fmt.Errorf("cannot cleanup disk for %q: %d backend(s) unreachable (%q)",
					req.Username, len(unreachablePeers), unreachablePeers[0].Reason)
			}
			if peer != nil {
				respBody, statusCode, fwdErr := peer.ForwardRequest("POST", fmt.Sprintf("/v1/containers/%s/cleanup-disk", req.Username), authToken, nil)
				if fwdErr != nil {
					return nil, fmt.Errorf("failed to cleanup disk on peer %s: %w", peer.ID, fwdErr)
				}
				if statusCode >= 400 {
					return nil, fmt.Errorf("peer %s returned status %d for cleanup: %q", peer.ID, statusCode, string(respBody))
				}
				// Parse peer response
				var peerResp struct {
					Message    string `json:"message"`
					FreedBytes int64  `json:"freedBytes"`
				}
				if jsonErr := json.Unmarshal(respBody, &peerResp); jsonErr == nil {
					return &pb.CleanupDiskResponse{
						Message:    peerResp.Message,
						FreedBytes: peerResp.FreedBytes,
					}, nil
				}
				return &pb.CleanupDiskResponse{
					Message: fmt.Sprintf("Disk cleaned on backend %s", peer.ID),
				}, nil
			}
		}
		return nil, fmt.Errorf("failed to clean up disk: %w", err)
	}

	// Get updated container info
	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, fmt.Errorf("disk cleaned but failed to get container info: %w", err)
	}
	if info == nil {
		return nil, fmt.Errorf("disk cleaned but container not found on read-back")
	}

	return &pb.CleanupDiskResponse{
		Message:    message,
		FreedBytes: freedBytes,
		Container:  toProtoContainer(info),
	}, nil
}

// InstallStack installs a software stack or base script on a running container
func (s *ContainerServer) InstallStack(ctx context.Context, req *pb.InstallStackRequest) (*pb.InstallStackResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if req.StackId == "" {
		return nil, fmt.Errorf("stack_id is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	// Reject stack installation on Windows VMs
	if containerInfo, getErr := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username}); getErr == nil && containerInfo != nil {
		if osLabel, ok := containerInfo.Labels[ostype.OSTypeLabelKey]; ok {
			if ostype.IsWindows(ostype.OSTypeFromLabel(osLabel)) {
				return nil, fmt.Errorf("stack installation is not supported on Windows VMs")
			}
		}
	}

	if err := s.manager.InstallStack(req.Username, req.StackId); err != nil {
		return nil, fmt.Errorf("failed to install stack: %w", err)
	}

	// Get updated container info
	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, fmt.Errorf("stack installed but failed to get container info: %w", err)
	}
	if info == nil {
		return nil, fmt.Errorf("stack installed but container not found on read-back")
	}

	return &pb.InstallStackResponse{
		Message:   fmt.Sprintf("Stack %q installed successfully on %s-container", req.StackId, req.Username),
		Container: toProtoContainer(info),
	}, nil
}

// ListStacks returns the catalog of available software stacks and their
// parameter schemas. The web UI uses this to render the Create Container
// dialog's stack dropdown and any dynamically-shown parameter inputs.
func (s *ContainerServer) ListStacks(ctx context.Context, req *pb.ListStacksRequest) (*pb.ListStacksResponse, error) {
	// Static built-in stack catalog, but still behind a read scope (#1718):
	// before this, any caller reaching the surface got it with no token authority
	// at all.
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	mgr := stacks.GetDefault()
	all := mgr.GetAllStacks()

	out := make([]*pb.StackInfo, 0, len(all))
	for _, stk := range all {
		params := make([]*pb.StackParameter, 0, len(stk.Parameters))
		for _, p := range stk.Parameters {
			params = append(params, &pb.StackParameter{
				Name:        p.Name,
				Label:       p.Label,
				Description: p.Description,
				Type:        p.Type,
				Default:     p.Default,
				Required:    p.Required,
			})
		}
		out = append(out, &pb.StackInfo{
			Id:          stk.ID,
			Name:        stk.Name,
			Description: stk.Description,
			Icon:        stk.Icon,
			Parameters:  params,
		})
	}

	return &pb.ListStacksResponse{Stacks: out}, nil
}

// AdoptMigratedContainer is the destination-side helper called by a
// peer's MoveContainer after the LXC has been `incus copy`'d to this
// daemon. The LXC exists on this host's incusd but Containarium
// doesn't know about it yet — no host user, no shell wrapper, no
// route record. This RPC fills that in and returns the container's
// new local IP for the source to use in its route store cutover.
//
// Idempotent on retry: if the host user already exists,
// EnsureJumpServerAccount is a no-op; starting an already-running
// container is a no-op; etc. So a transient network failure
// mid-adoption can be safely re-driven.
func (s *ContainerServer) AdoptMigratedContainer(ctx context.Context, req *pb.AdoptMigratedContainerRequest) (*pb.AdoptMigratedContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	// AdoptMigratedContainer is called peer-to-peer with the
	// destination daemon's system token (admin role). It has no
	// user-facing semantic — it's the receiving half of
	// MoveContainer's handshake. Admin-only at both gates: the
	// RequireRole check stops any user token from crafting an
	// adoption request, even one that names their own username
	// (which AuthorizeTenant would otherwise pass).
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	containerName := fmt.Sprintf("%s-container", req.Username)

	// Encryption placement first: a container this daemon cannot unlock must
	// be refused before any host-side state is created for it (#1203).
	if err := s.recordAdoptedPlacement(req); err != nil {
		return nil, err
	}

	if err := s.waitAccountRemoved(ctx, req.Username); err != nil {
		return nil, err
	}

	// Host-side jump-server account. EnsureJumpServerAccount handles
	// the idempotent case so re-running this RPC won't error.
	if err := container.EnsureJumpServerAccount(req.Username); err != nil {
		return nil, fmt.Errorf("ensure jump server account: %w", err)
	}

	// OTel env-var re-stamping. If the migrated container had
	// monitoring=true on the source, the OTEL_* env vars are still
	// pointing at the SOURCE daemon's collector IP — which is unreachable
	// (or wrong tenant!) from this destination. Re-stamp them with our
	// local collector endpoint before starting the container, so the
	// SDK inside picks up the new endpoint on its first batch flush.
	//
	// Reading MonitoringEnabled from the just-arrived LXC's Incus config
	// is reliable: the env vars themselves are the source of truth, and
	// `incus copy` preserves them, so if the source had monitoring on,
	// OTEL_EXPORTER_OTLP_ENDPOINT is non-empty in the destination's
	// config map right now (just pointing at the wrong place).
	if s.otelCollectorEndpoint != "" {
		if info, _ := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username}); info != nil && info.MonitoringEnabled {
			// Phase 2.5 follow-up — re-stamp the bearer at
			// the destination too. Best-effort; an empty
			// bearer omits the header so monitoring still
			// works (collector remains open).
			bearer, _ := LoadOrCreateOTelBearer()
			envVars := container.OTelEnvVarsForMigrationWithBearer(
				req.Username, container.OTelContainerID(info.Labels, containerName), s.localBackendID(), s.otelCollectorEndpoint, bearer,
			)
			for k, v := range envVars {
				if err := s.manager.SetEnv(containerName, k, v); err != nil {
					log.Printf("[adopt] failed to re-stamp %s on %q: %v (continuing — partial OTel beats none)", k, containerName, err)
				}
			}
			// Re-drop the dotenv file at the destination too, so
			// docker apps pick up the new collector endpoint. #370.
			if err := s.manager.WriteOTelEnvFile(containerName, envVars); err != nil {
				log.Printf("[adopt] failed to write env file on %q: %v (continuing)", containerName, err)
			}
			log.Printf("[adopt] re-stamped OTel env vars on %q for destination collector", containerName)
		}
	}

	// Start the container — the source already pushed the LXC's
	// filesystem state. Idempotent if already running.
	if s.moveRunner != nil {
		if err := s.moveRunner.Start(containerName); err != nil {
			return nil, fmt.Errorf("start adopted container: %w", err)
		}
	}

	// Get the new IP. The box backend's Get() reads from the substrate. The
	// container is running as soon as Start returns, but its DHCP lease can
	// take a moment, so wait for the address instead of reading it once.
	newIP, err := waitForContainerIP(ctx, func() (string, error) {
		info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
		if err != nil {
			return "", fmt.Errorf("get adopted container info: %w", err)
		}
		if info == nil {
			return "", nil
		}
		return info.IPAddress, nil
	}, adoptIPWait, time.Second)
	if err != nil {
		return nil, err
	}

	// The adopted container now lives on this VM under a new IP —
	// refresh the local collector's IP map so its OTLP traffic is
	// attributed correctly. The source VM will refresh its own map
	// when it deletes/cleans the migrated-out shell.
	s.refreshContainerIPMap()

	// Note: we deliberately do NOT create matching route store rows
	// here. The source-side orchestrator owns the route lifecycle —
	// it updates the existing route rows' target_ip after we return
	// the new IP. This keeps the source of truth on one side and
	// avoids a transient "route exists on both sides at different
	// IPs" window.
	//
	// req.SourceRoutes is accepted (and logged) for forward
	// compatibility: if a future variant of the protocol wants the
	// destination to be authoritative over its own route store, the
	// data is already on the wire.
	if len(req.SourceRoutes) > 0 {
		log.Printf("[adopt] %q arriving with %d source routes (source owns the swap)", req.Username, len(req.SourceRoutes))
	}

	return &pb.AdoptMigratedContainerResponse{
		Message:      fmt.Sprintf("Container %s adopted, ready at %s", req.Username, newIP),
		NewIpAddress: newIP,
	}, nil
}

// otelEnvKeys lists the environment variables the toggle path
// stamps / unsets. Includes both the legacy OTEL_* form (read by
// OTel SDKs auto-discovering) and the split CONTAINARIUM_* form
// (read by the platform sidecar's compose interpolation). Both
// shapes have to be unset on disable so the LXC's env is fully
// clean afterward; otherwise a leftover CONTAINARIUM_CONTAINER_ID
// would still appear in `printenv` and confuse audit / debug.
var otelEnvKeys = []string{
	"OTEL_EXPORTER_OTLP_ENDPOINT",
	"OTEL_EXPORTER_OTLP_PROTOCOL",
	"OTEL_EXPORTER_OTLP_HEADERS", // Phase 2.5 follow-up — bearer auth
	"OTEL_SERVICE_NAME",
	"OTEL_RESOURCE_ATTRIBUTES",
	"CONTAINARIUM_CONTAINER_ID",
	"CONTAINARIUM_BACKEND_ID",
	"CONTAINARIUM_TENANT_ID",
}

// ToggleMonitoring enables / disables app-emitted OTel on an existing
// container without recreating it. Per the OTel design doc's v2 TODO.
//
// Enable path: requires the daemon to have a collector endpoint
// configured (FailedPrecondition if not). Stamps the four OTEL_*
// env vars via incus config-update, then stops + starts the LXC so
// the env reaches the app process — env-var changes don't take
// effect on a running container's processes.
//
// Disable path: deletes the four OTEL_* env keys from the LXC's
// Incus config (so the SDK falls back to its no-endpoint defaults
// rather than seeing literal empty strings, which some SDKs flag
// as misconfig), then stops + starts the LXC.
//
// Core containers are refused — they don't run user code and don't
// need app-emitted telemetry.
func (s *ContainerServer) ToggleMonitoring(ctx context.Context, req *pb.ToggleMonitoringRequest) (*pb.ToggleMonitoringResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "container for user %s not found: %v", req.Username, err)
	}
	if info == nil {
		return nil, status.Errorf(codes.NotFound, "container for user %s not found", req.Username)
	}
	if info.IsCore {
		return nil, status.Errorf(codes.InvalidArgument, "container %s is a core container; monitoring is for user containers only", info.Ref.Name)
	}

	containerName := info.Ref.Name

	if req.Enabled {
		if s.otelCollectorEndpoint == "" {
			return nil, status.Error(codes.FailedPrecondition, "OTel collector endpoint is not configured on this daemon; cannot enable monitoring")
		}
		// Phase 2.5 follow-up — bearer load is best-effort.
		// On failure the header is omitted and the collector
		// stays open (pre-2.5 behavior), so monitoring still
		// works for the operator.
		bearer, _ := LoadOrCreateOTelBearer()
		envVars := container.OTelEnvVarsForMigrationWithBearer(
			req.Username, container.OTelContainerID(info.Labels, containerName), s.localBackendID(), s.otelCollectorEndpoint, bearer,
		)
		for k, v := range envVars {
			if err := s.manager.SetEnv(containerName, k, v); err != nil {
				return nil, status.Errorf(codes.Internal, "failed to stamp %s: %v", k, err)
			}
		}
		// Also drop the dotenv file so nested docker / docker-compose
		// apps (which don't inherit the LXC env) can consume the config
		// via `env_file:`. Best-effort — the Incus-config env above
		// already covers native-LXC apps. See #370.
		if err := s.manager.WriteOTelEnvFile(containerName, envVars); err != nil {
			log.Printf("[togglemonitor] %q: failed to write env file: %v (native-LXC env still stamped)", containerName, err)
		}
	} else {
		for _, k := range otelEnvKeys {
			if err := s.manager.UnsetEnv(containerName, k); err != nil {
				return nil, status.Errorf(codes.Internal, "failed to unset %s: %v", k, err)
			}
		}
		if err := s.manager.RemoveOTelEnvFile(containerName); err != nil {
			log.Printf("[togglemonitor] %q: failed to remove env file: %v", containerName, err)
		}
	}

	// Restart so the new env reaches the app. The container was
	// running before — we ignore stop errors (LXC might be already
	// stopped, in which case stop is a no-op).
	wasRunning := info.State == pb.ContainerState_CONTAINER_STATE_RUNNING
	if wasRunning {
		if err := s.manager.Stop(req.Username, false); err != nil {
			log.Printf("[togglemonitor] %q stop returned %v (continuing)", containerName, err)
		}
		if err := s.manager.Start(req.Username); err != nil {
			return nil, status.Errorf(codes.Internal, "failed to start container after env update: %v", err)
		}
	}

	// Refresh the collector's IP map — the container may have a
	// new IP after restart, and we want source-IP attribution to
	// stay accurate.
	s.refreshContainerIPMap()

	msg := "monitoring disabled"
	if req.Enabled {
		msg = "monitoring enabled"
	}
	if wasRunning {
		msg += " — container restarted"
	} else {
		msg += " — container was stopped; new env takes effect on next start"
	}

	return &pb.ToggleMonitoringResponse{
		Message:           msg,
		MonitoringEnabled: req.Enabled,
	}, nil
}

// ToggleAutoSleep writes the per-container auto-sleep opt-in flag
// (Phase 1 of the serverless feature). Works on running or stopped
// containers; Incus accepts config updates in either state.
//
// On enable, both the flag and the threshold key are written. The
// threshold key persists across disables so a re-enable restores
// the prior value; an explicit idle_threshold_minutes > 0 always
// overwrites, otherwise the existing key or the 15-minute default
// applies. Core containers are refused — they don't represent user
// workloads and shouldn't be sleeping.
func (s *ContainerServer) ToggleAutoSleep(ctx context.Context, req *pb.ToggleAutoSleepRequest) (*pb.ToggleAutoSleepResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: req.Username})
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "container for user %s not found: %v", req.Username, err)
	}
	if info == nil {
		return nil, status.Errorf(codes.NotFound, "container for user %s not found", req.Username)
	}
	if info.IsCore {
		return nil, status.Errorf(codes.InvalidArgument, "container %s is a core container; auto-sleep is for user containers only", info.Ref.Name)
	}

	containerName := info.Ref.Name
	effectiveThreshold := info.IdleThresholdMinutes
	if req.IdleThresholdMinutes > 0 {
		effectiveThreshold = req.IdleThresholdMinutes
	}
	if effectiveThreshold < 1 {
		effectiveThreshold = incus.DefaultIdleThresholdMinutes
	}

	// A newly created Running box can have no last-start stamp: Create
	// starts the workload without calling StartContainer. The auto-sleep
	// ticker then sees neither a start nor network activity and will never
	// stop it. Arm the clock before accepting opt-in; on failure do not
	// enable a timer that the ticker cannot evaluate.
	if req.Enabled && info.State == pb.ContainerState_CONTAINER_STATE_RUNNING {
		// Re-enabling an already armed policy must not indefinitely
		// extend the anti-thrash window. Repair legacy opt-ins when
		// their last-start clock is still absent.
		needsClock := !info.AutoSleepEnabled
		if !needsClock {
			current, getErr := s.manager.Get(req.Username)
			if getErr != nil {
				return nil, status.Errorf(codes.Internal, "failed to read auto-sleep clock: %v", getErr)
			}
			needsClock = current == nil || current.LastStartedAt.IsZero()
		}
		if needsClock {
			if err := s.manager.SetConfig(containerName, incus.LastStartedAtKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
				return nil, status.Errorf(codes.Internal, "failed to arm auto-sleep clock: %v", err)
			}
		}
	}
	enabledStr := "false"
	if req.Enabled {
		enabledStr = "true"
	}
	if err := s.manager.SetConfig(containerName, incus.AutoSleepEnabledKey, enabledStr); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to set %s: %v", incus.AutoSleepEnabledKey, err)
	}
	if req.Enabled || req.IdleThresholdMinutes > 0 {
		if err := s.manager.SetConfig(containerName, incus.IdleThresholdMinutesKey, strconv.Itoa(int(effectiveThreshold))); err != nil {
			return nil, status.Errorf(codes.Internal, "failed to set %s: %v", incus.IdleThresholdMinutesKey, err)
		}
	}

	msg := "auto-sleep disabled"
	if req.Enabled {
		msg = fmt.Sprintf("auto-sleep enabled at %dm", effectiveThreshold)
	}
	return &pb.ToggleAutoSleepResponse{
		Message:              msg,
		AutoSleepEnabled:     req.Enabled,
		IdleThresholdMinutes: effectiveThreshold,
	}, nil
}

// AddSSHKey appends an SSH public key to the user's host-side
// authorized_keys file (/home/<username>/.ssh/authorized_keys).
//
// Scope note: this writes the host-side file, not the LXC-internal
// one. That's the file sshpiper's keysync (running on the sentinel)
// reads from via /authorized-keys to authenticate inbound SSH. Adding
// only inside the LXC would not let anyone SSH in via the sentinel.
//
// The intended use case is recovery after a lost ephemeral key: an
// agent or operator generates a fresh keypair locally, calls this RPC
// with the public half, and the key is live for SSH by the time this
// returns — the sentinel is told to re-pull immediately rather than
// the caller waiting out the keysync tick (cloud #971). If the
// sentinel is unreachable the key still goes live on that next tick.
//
// Idempotent — a key already present is a no-op success.
func (s *ContainerServer) AddSSHKey(ctx context.Context, req *pb.AddSSHKeyRequest) (*pb.AddSSHKeyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSSHWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if req.SshPublicKey == "" {
		return nil, fmt.Errorf("ssh_public_key is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	if err := s.waitAccountRemoved(ctx, req.Username); err != nil {
		return nil, err
	}

	// Heal a box created before #2489 without SSH keys: it has a container but
	// no host-side jump account, so AddAuthorizedKey would refuse it forever
	// ("host user ... does not exist"). The tenant is already authorized above
	// and the container must exist, so creating the (idempotent) account here
	// cannot mint accounts for names that are not boxes.
	if s.manager != nil {
		if _, gerr := s.manager.Get(req.Username); gerr == nil {
			if err := container.EnsureJumpServerAccount(req.Username); err != nil {
				return nil, fmt.Errorf("ensure host account: %w", err)
			}
		}
	}

	if err := s.authorizedKeys.addKey(req.Username, req.SshPublicKey); err != nil {
		return nil, fmt.Errorf("add authorized key: %w", err)
	}
	// Register after the file write: a registry failure leaves the key in
	// authorized_keys but unknown to the authorization decider, so report
	// it and let the caller retry this idempotent call.
	if err := s.registerSSHKey(ctx, req.Username, req.SshPublicKey, sshauthz.SourceAPI); err != nil {
		return nil, registryError("add ssh key", err)
	}

	total, err := s.authorizedKeys.countKeys(req.Username)
	if err != nil {
		// Counting failed but the add succeeded — return success with
		// zero so the caller still knows the add went through.
		log.Printf("[add-ssh-key] count after add failed for %q: %v", req.Username, err)
		total = 0
	}

	s.notifySentinelKeyChange(ctx, "add_ssh_key "+req.Username)

	return &pb.AddSSHKeyResponse{
		Message:   fmt.Sprintf("SSH key added for %s (sentinel resynced; falls back to the periodic keysync if it was unreachable)", req.Username),
		TotalKeys: total,
	}, nil
}

// setSSHKeysRegistryTimeout bounds the registry work SetSSHKeys does while
// holding the per-user authorized_keys lock. A var so tests can shorten it.
var setSSHKeysRegistryTimeout = 10 * time.Second

// SetSSHKeys makes the user's host-side authorized_keys hold exactly the
// requested keys (#2945). Authorization is AddSSHKey's: ssh:write plus
// tenant access to the box.
//
// Every key is validated before any write, so one bad entry fails the call
// with no change. Platform-managed lines (the sentinel's upstream key) are
// preserved by the file layer and never revoked, so a caller cannot lock the
// platform out. Keys dropped by the call are revoked in the ssh_keys
// registry exactly as RemoveSSHKey does (only the entries this account owns,
// #3187), except that a key another account still holds is dropped from this
// account's file without being revoked (#3222). Kept keys are registered like
// AddSSHKey does. An empty list is accepted only with allow_empty, so an
// omitted field cannot wipe a box.
func (s *ContainerServer) SetSSHKeys(ctx context.Context, req *pb.SetSSHKeysRequest) (*pb.SetSSHKeysResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSSHWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}
	if len(req.SshPublicKeys) > container.MaxAuthorizedKeys {
		return nil, status.Errorf(codes.InvalidArgument, "ssh_public_keys has %d entries, over the limit of %d", len(req.SshPublicKeys), container.MaxAuthorizedKeys)
	}
	switch {
	case len(req.SshPublicKeys) == 0 && !req.AllowEmpty:
		return nil, status.Error(codes.InvalidArgument, "ssh_public_keys is empty: set allow_empty=true to remove every key")
	case len(req.SshPublicKeys) > 0 && req.AllowEmpty:
		return nil, status.Error(codes.InvalidArgument, "allow_empty must be false when ssh_public_keys is given")
	}
	fingerprints := make(map[string]bool, len(req.SshPublicKeys))
	for i, k := range req.SshPublicKeys {
		if err := container.ValidateStrictSSHPublicKey(k); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "ssh_public_keys[%d]: %v", i, err)
		}
		rec, err := sshauthz.NewKeyRecord(k, req.Username, sshauthz.SourceAPI, s.sshKeyClock())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "ssh_public_keys[%d]: %v", i, err)
		}
		fingerprints[rec.Fingerprint] = true
	}

	if err := s.waitAccountRemoved(ctx, req.Username); err != nil {
		return nil, err
	}

	// Same heal as AddSSHKey for a box created without a host account.
	if s.manager != nil {
		if _, gerr := s.manager.Get(req.Username); gerr == nil {
			if err := container.EnsureJumpServerAccount(req.Username); err != nil {
				return nil, fmt.Errorf("ensure host account: %w", err)
			}
		}
	}

	// Both registry steps run inside the file layer's per-user critical
	// section, so concurrent Sets are ordered end to end (a later Set's
	// revocation can never be undone by an earlier Set's registration), and
	// each is bounded so a slow registry cannot hold the lock indefinitely.
	//
	// Revoke first: if it fails nothing is written and a retry still sees the
	// keys. (Revoked but still in the file, if the write then fails, is the
	// safe direction.) Register after the write; it is idempotent, so a
	// failure here is retried by repeating the call.
	removed, err := s.authorizedKeys.replaceKeys(req.Username, req.SshPublicKeys, container.ReplaceHooks{
		BeforeWrite: func(drop []string) error {
			rctx, cancel := context.WithTimeout(ctx, setSSHKeysRegistryTimeout)
			defer cancel()
			for _, k := range drop {
				err := s.revokeSSHKey(rctx, req.Username, k)
				if errors.Is(err, sshauthz.ErrKeyHeldByOtherAccount) {
					// Another account still holds this key: this call only
					// removes this account's entry (#3222). The registry row
					// stays active for the other holder.
					continue
				}
				if err != nil {
					return registryError("set ssh keys", err)
				}
			}
			return nil
		},
		AfterWrite: func() error {
			rctx, cancel := context.WithTimeout(ctx, setSSHKeysRegistryTimeout)
			defer cancel()
			for _, k := range req.SshPublicKeys {
				if err := s.registerSSHKey(rctx, req.Username, k, sshauthz.SourceAPI); err != nil {
					return registryError("set ssh keys", err)
				}
			}
			return nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("replace authorized keys: %w", err)
	}

	// Revoked keys left in sshpiper's table would stay working credentials.
	s.notifySentinelKeyChange(ctx, "set_ssh_keys "+req.Username)

	return &pb.SetSSHKeysResponse{
		Message:     fmt.Sprintf("SSH keys set for %s", req.Username),
		RemovedKeys: safecast.I32(len(removed)),
		TotalKeys:   safecast.I32(len(fingerprints)),
	}, nil
}

// RemoveSSHKey removes a specific SSH public key from the user's
// host-side authorized_keys file. No-op if the key isn't present.
func (s *ContainerServer) RemoveSSHKey(ctx context.Context, req *pb.RemoveSSHKeyRequest) (*pb.RemoveSSHKeyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSSHWrite); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if req.SshPublicKey == "" {
		return nil, fmt.Errorf("ssh_public_key is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	// Revoke before the file changes, as SetSSHKeys does: a registry failure
	// leaves the key in place and is reported, so the caller's retry repeats
	// the revocation. Only the entry this account owns is revoked (#3187), and
	// not while another account still holds the key (#3222).
	if err := s.revokeSSHKey(ctx, req.Username, req.SshPublicKey); err != nil {
		if !errors.Is(err, sshauthz.ErrKeyHeldByOtherAccount) {
			return nil, registryError("remove ssh key", err)
		}
		// Another account still holds this key: only this account's entry is
		// removed and the registry row stays active for the other holder
		// (#3222), as SetSSHKeys does. The response does not name the holder; an
		// unreadable account fails the call with ErrHolderUnknown, which names
		// no account either (the daemon log does).
		log.Printf("[remove-ssh-key] %q dropped a key another account still holds; registry entry left active", req.Username)
	}
	if err := s.authorizedKeys.removeKey(req.Username, req.SshPublicKey); err != nil {
		return nil, fmt.Errorf("remove authorized key: %w", err)
	}

	total, err := s.authorizedKeys.countKeys(req.Username)
	if err != nil {
		log.Printf("[remove-ssh-key] count after remove failed for %q: %v", req.Username, err)
		total = 0
	}

	// A revoked key that stays in sshpiper's table is still a working
	// credential, so this one is worth not leaving on a timer.
	s.notifySentinelKeyChange(ctx, "remove_ssh_key "+req.Username)

	return &pb.RemoveSSHKeyResponse{
		Message:   fmt.Sprintf("SSH key removed for %s", req.Username),
		TotalKeys: total,
	}, nil
}

// GetMetrics gets runtime metrics for containers
func (s *ContainerServer) GetMetrics(ctx context.Context, req *pb.GetMetricsRequest) (*pb.GetMetricsResponse, error) {
	// Tenant isolation: as with ListContainers, empty username for a
	// non-admin is rewritten to the authenticated subject (was "all
	// containers"); a different explicit username is denied.
	subject, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject")
	}
	if !auth.HasRole(roles, auth.RoleAdmin) {
		if req.Username != "" && req.Username != subject {
			return nil, status.Error(codes.PermissionDenied, "not authorized for this tenant")
		}
		req.Username = subject
	}

	var protoMetrics []*pb.ContainerMetrics
	var unreachableBackends []*pb.UnreachableBackend

	if req.Username != "" {
		// Get metrics for a specific container — try local first, then peers
		metrics, err := s.manager.GetMetrics(req.Username)
		if err != nil {
			// Not found locally — try peers
			if s.peerPool != nil {
				authToken := extractAuthToken(ctx)
				peer, unreachablePeers := s.peerPool.FindContainerPeer(req.Username, authToken)
				if peer != nil {
					body, peerErr := peer.ForwardGetMetrics(authToken, req.Username)
					if peerErr == nil {
						// Parse and return peer metrics (use protojson for enum handling)
						var peerResp pb.GetMetricsResponse
						if jsonErr := protojson.Unmarshal(body, &peerResp); jsonErr == nil {
							return &peerResp, nil
						}
					}
				}
				if peer == nil && len(unreachablePeers) > 0 {
					// #1905: report the unreachable backend structurally
					// (same contract #1901 introduced) instead of an error
					// that reads as "no such container."
					for _, u := range unreachablePeers {
						unreachableBackends = append(unreachableBackends, &pb.UnreachableBackend{
							BackendId: u.BackendID,
							Reason:    u.Reason,
						})
					}
					return &pb.GetMetricsResponse{UnreachableBackends: unreachableBackends}, nil
				}
			}
			return nil, fmt.Errorf("failed to get metrics: %w", err)
		}
		protoMetrics = append(protoMetrics, toProtoMetrics(metrics))
	} else {
		// Get metrics for all containers (local)
		allMetrics, err := s.manager.GetAllMetrics()
		if err != nil {
			return nil, fmt.Errorf("failed to get metrics: %w", err)
		}
		for _, m := range allMetrics {
			protoMetrics = append(protoMetrics, toProtoMetrics(m))
		}

		// Merge metrics from all healthy peers. A peer that can't be reached
		// contributes zero entries to `metrics` — that's reported separately
		// in `unreachable_backends` so callers can tell "unreachable" from
		// "genuinely idle/no usage" instead of rendering both as blank (#1901).
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			for _, peer := range s.peerPool.Peers() {
				if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
					unreachableBackends = append(unreachableBackends, &pb.UnreachableBackend{
						BackendId: peer.ID,
						Reason:    "peer marked unhealthy by sentinel",
					})
					continue
				}
				body, err := peer.ForwardGetMetrics(authToken, "")
				if err != nil {
					log.Printf("[metrics] peer %s: %v", peer.ID, err)
					unreachableBackends = append(unreachableBackends, &pb.UnreachableBackend{
						BackendId: peer.ID,
						Reason:    fmt.Sprintf("peer fetch failed: %v", err),
					})
					continue
				}
				var peerMetricsResp pb.GetMetricsResponse
				if err := protojson.Unmarshal(body, &peerMetricsResp); err != nil {
					log.Printf("[metrics] peer %s parse error: %v", peer.ID, err)
					unreachableBackends = append(unreachableBackends, &pb.UnreachableBackend{
						BackendId: peer.ID,
						Reason:    fmt.Sprintf("peer response unparseable: %v", err),
					})
					continue
				}
				protoMetrics = append(protoMetrics, peerMetricsResp.Metrics...)
			}
		}
	}

	return &pb.GetMetricsResponse{
		Metrics:             protoMetrics,
		UnreachableBackends: unreachableBackends,
	}, nil
}

// daemonReleaseChecker caches the latest GitHub release across requests so a
// busy fleet's status checks don't burn the unauthenticated GitHub rate
// limit. Package-level (not per-request) for that shared cache. #354.
var daemonReleaseChecker = releasecheck.New()

// GetLatestRelease reports the latest published Containarium release vs this
// daemon's running version. Admin-only, matching the other System endpoints.
// Best-effort: a failed/rate-limited GitHub lookup yields an empty
// latest_release (and update_available=false) rather than an error. #354.
func (s *ContainerServer) GetLatestRelease(ctx context.Context, req *pb.GetLatestReleaseRequest) (*pb.GetLatestReleaseResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	current := version.GetVersion()
	latest, _ := daemonReleaseChecker.Latest(ctx) // empty on persistent failure
	return &pb.GetLatestReleaseResponse{
		LatestRelease:   latest,
		CurrentVersion:  current,
		UpdateAvailable: releasecheck.UpdateAvailable(current, latest),
		TargetVersion:   s.upgradeTargetVersion(ctx, ""),
	}, nil
}

// upgradeTargetVersion is the version a TriggerUpgrade with this github_tag
// would install: the tag itself (resolving "latest" via the cached release
// check), or else the sentinel-served binary's version. Best-effort — ""
// when unknown, never an error, since it only informs the caller. #2171.
func (s *ContainerServer) upgradeTargetVersion(ctx context.Context, githubTag string) string {
	switch githubTag {
	case "":
	case "latest":
		latest, _ := daemonReleaseChecker.Latest(ctx)
		return strings.TrimPrefix(latest, "v")
	default:
		return strings.TrimPrefix(githubTag, "v")
	}
	if s.autoUpdater == nil {
		return ""
	}
	v, err := s.autoUpdater.ServedVersion(ctx)
	if err != nil {
		log.Printf("[upgrade] sentinel-served version unavailable: %v", err)
		return ""
	}
	return v
}

// rolledBackUpgrade returns why an upgrade would install nothing because its
// release was rolled back on this host, or "". If the release's checksum
// cannot be read, the upgrade job reports that.
func (s *ContainerServer) rolledBackUpgrade(ctx context.Context, githubTag string) string {
	binaryPath := s.binaryPath
	checksum := func() (string, error) {
		return releases.FetchSHA256(ctx, githubTag, githubUpgradeBinaryName)
	}
	if githubTag == "" {
		binaryPath, checksum = s.autoUpdater.binaryPath, func() (string, error) { return s.autoUpdater.getRemoteChecksum(ctx) }
	}
	local, err := checksumFile(binaryPath)
	if err != nil || len(rolledBackReleases(binaryPath, local)) == 0 {
		return ""
	}
	remote, err := checksum()
	if err != nil || remote == local {
		return ""
	}
	if err := checkNotRolledBack(binaryPath, local, remote); err != nil {
		return err.Error()
	}
	return ""
}

// ValidateGPU launches a throwaway nvidia.runtime LXC on the target backend,
// runs nvidia-smi inside, tears it down, and reports whether the GPU is usable.
// Admin-only. An empty (or local) backend_id runs the check on this daemon's
// own host; a peer backend_id forwards to that peer's daemon, which runs the
// same check locally on its host. See #316.
func (s *ContainerServer) ValidateGPU(ctx context.Context, req *pb.ValidateGPURequest) (*pb.ValidateGPUResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}

	// Remote backend → forward to the owning peer (it validates its own GPU).
	if req.BackendId != "" && req.BackendId != s.localBackendID() {
		if s.peerPool == nil {
			return nil, status.Errorf(codes.Unavailable, "backend %q: no peer pool configured on this daemon", req.BackendId)
		}
		peer := s.peerPool.Get(req.BackendId)
		if peer == nil {
			return nil, status.Errorf(codes.NotFound, "backend %q not found (see 'containarium backends list')", req.BackendId)
		}
		body, err := protojson.Marshal(req)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "marshal validate-gpu request: %v", err)
		}
		respBody, st, err := peer.ForwardRequest("POST", "/v1/validate-gpu", extractAuthToken(ctx), body)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "forward validate-gpu to %s: %v", req.BackendId, err)
		}
		if st >= 400 {
			return nil, status.Errorf(codes.Internal, "peer %s returned status %d for validate-gpu", req.BackendId, st)
		}
		var resp pb.ValidateGPUResponse
		if err := protojson.Unmarshal(respBody, &resp); err != nil {
			return nil, status.Errorf(codes.Internal, "parse peer %s validate-gpu response: %v", req.BackendId, err)
		}
		resp.BackendId = req.BackendId
		return &resp, nil
	}

	// Local backend.
	res := s.manager.ValidateGPU(req.Pci)
	return &pb.ValidateGPUResponse{
		Status:        gpuValidationStatusToProto(res.Status),
		GpuModel:      res.Model,
		DriverVersion: res.DriverVersion,
		Detail:        res.Detail,
		BackendId:     req.BackendId,
	}, nil
}

// gpuValidationStatusToProto maps the manager's GPU validation status string to
// the proto enum.
func gpuValidationStatusToProto(s string) pb.ValidateGPUResponse_GPUStatus {
	switch s {
	case container.GPUStatusOK:
		return pb.ValidateGPUResponse_GPU_STATUS_OK
	case container.GPUStatusUnavailable:
		return pb.ValidateGPUResponse_GPU_STATUS_UNAVAILABLE
	default:
		return pb.ValidateGPUResponse_GPU_STATUS_UNSPECIFIED
	}
}

// TriggerUpgrade upgrades a backend's daemon to the binary the sentinel
// currently serves, immediately rather than on the periodic auto-update tick.
// Admin-only. An empty (or local) backend_id upgrades this daemon; a peer
// backend_id forwards to that peer, which upgrades itself. The upgrade is
// async: a successful local swap restarts this daemon, so callers confirm the
// result via the backend version in ListBackends (the in-memory job is lost on
// restart, so GetUpgradeStatus then returns "unknown"). #354 Phase B.
func (s *ContainerServer) TriggerUpgrade(ctx context.Context, req *pb.TriggerUpgradeRequest) (*pb.TriggerUpgradeResponse, error) {
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	// #3057: enforce the same scope the MCP layer maps this tool to, so a
	// scoped admin token cannot bypass it over REST/gRPC. A nil scope claim
	// stays unrestricted (legacy tokens), per RequireScope.
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}

	// Checked before the backend is looked up, so the answer is the same for
	// a local and a remote backend and a malformed tag is not forwarded.
	if req.GithubTag != "" {
		if err := validateGitHubTag(req.GithubTag); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}

	// Remote backend → forward to the owning peer (it upgrades its own daemon).
	if req.BackendId != "" && req.BackendId != s.localBackendID() {
		if s.peerPool == nil {
			return nil, status.Errorf(codes.Unavailable, "backend %q: no peer pool configured on this daemon", req.BackendId)
		}
		peer := s.peerPool.Get(req.BackendId)
		if peer == nil {
			return nil, status.Errorf(codes.NotFound, "backend %q not found (see 'containarium backends list')", req.BackendId)
		}
		body, err := protojson.Marshal(req)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "marshal upgrade request: %v", err)
		}
		respBody, st, err := peer.ForwardRequest("POST", "/v1/backends/upgrade", extractAuthToken(ctx), body)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "forward upgrade to %s: %v", req.BackendId, err)
		}
		if st >= 400 {
			return nil, status.Errorf(codes.Internal, "peer %s returned status %d for upgrade", req.BackendId, st)
		}
		var resp pb.TriggerUpgradeResponse
		if err := protojson.Unmarshal(respBody, &resp); err != nil {
			return nil, status.Errorf(codes.Internal, "parse peer %s upgrade response: %v", req.BackendId, err)
		}
		resp.BackendId = req.BackendId
		return &resp, nil
	}

	// Local backend. Two upgrade sources: the default sentinel-served binary,
	// or (opt-in, #1028) a specific GitHub release tag. github_tag chooses
	// the path; the sentinel path's own gating (autoUpdater == nil) is
	// unchanged.
	usingGitHub := req.GithubTag != ""
	githubTag := req.GithubTag
	if usingGitHub {
		if s.binaryPath == "" {
			return nil, status.Error(codes.Unavailable, "GitHub-direct upgrade is not configured on this daemon (no binary path wired)")
		}
		// #3059: report a refused downgrade on the RPC itself rather than as
		// a failed async job. runGitHubUpgrade re-checks as defense in depth.
		// "latest" is resolved here so the tag compared is the tag installed.
		// If the lookup fails, the job repeats it and reports the error.
		if githubTag == "latest" {
			if resolved, err := resolveLatestRelease(ctx); err == nil {
				githubTag = resolved
			}
		}
		if err := releases.CheckDowngrade(runningVersion(), githubTag, req.AllowDowngrade); err != nil {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
	} else if s.autoUpdater == nil {
		// cloud#1547: this used to return with NO log line at all — on a BYOC
		// host whose containariumd was started without --sentinel-url (a
		// daemon startup flag, separate from `pool join`'s own tunnel
		// registration; a host can join and heartbeat fine while missing
		// this), every upgrade attempt died here silently. An operator
		// SSHed into the target host during a live incident saw nothing
		// arrive, before or after, which is what made the cloud-side "no
		// capacity in pool" error look like a fleet/capacity problem
		// instead of a one-line daemon misconfiguration. Log it, and name
		// the flag in the error too so the message alone (three hops away,
		// no log access) is actionable.
		log.Printf("[upgrade] rejected: TriggerUpgrade called on backend %q with no auto-updater configured (missing --sentinel-url at daemon startup)", s.localBackendID())
		return nil, status.Error(codes.Unavailable, "auto-update is not configured on this daemon — start containariumd with --sentinel-url (or CONTAINARIUM_SENTINEL_URL) to enable it")
	}

	current := version.GetVersion()
	target := s.upgradeTargetVersion(ctx, githubTag)
	backendKey := s.localBackendID()

	// The job checks this too, but its outcome is only seen by a caller that
	// polls. Answered as a noop rather than an error, because the daemon that
	// forwards a request to a peer drops the text of an error.
	skipped := ""
	if !req.Force {
		skipped = s.rolledBackUpgrade(ctx, githubTag)
	}

	s.upgradeMu.Lock()
	if s.upgradeJobs == nil {
		s.upgradeJobs = make(map[string]*upgradeJob)
		s.upgradeBusy = make(map[string]bool)
	}
	if s.upgradeBusy[backendKey] {
		s.upgradeMu.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "an upgrade is already in progress on this backend")
	}
	id := fmt.Sprintf("upg-%d", time.Now().UnixNano())
	job := &upgradeJob{id: id, backendID: req.BackendId, status: "in_progress", currentVersion: current, targetVersion: target}
	s.upgradeJobs[id] = job
	if skipped != "" {
		job.status = "noop"
		job.completedAt = time.Now().UTC().Format(time.RFC3339)
	} else {
		s.upgradeBusy[backendKey] = true
	}
	s.upgradeMu.Unlock()

	subject, _, _ := auth.SubjectFromGRPCContext(ctx)
	if skipped != "" {
		log.Printf("[upgrade] job %s, triggered by %q on backend %q: %s", id, subject, backendKey, skipped)
		s.logUpgradeAudit(ctx, subject, backendKey, id, "noop", skipped)
		return &pb.TriggerUpgradeResponse{
			UpgradeId:      id,
			Status:         "noop",
			CurrentVersion: current,
			Message:        skipped,
			BackendId:      req.BackendId,
			TargetVersion:  target,
		}, nil
	}
	if usingGitHub {
		log.Printf("[upgrade] triggered by %q on backend %q (from %s, github_tag=%q, force=%v, job=%s)", subject, backendKey, current, req.GithubTag, req.Force, id)
	} else {
		log.Printf("[upgrade] triggered by %q on backend %q (from %s, force=%v, job=%s)", subject, backendKey, current, req.Force, id)
	}
	s.logUpgradeAudit(ctx, subject, backendKey, id, "triggered", "")

	// Run async: a successful swap restarts the daemon, so neither this
	// goroutine nor the in-memory job survives a local upgrade. We still
	// record terminal state for the noop/failure paths, which return WITHOUT a
	// restart. Detach from the request's cancellation (the handler returns
	// immediately) while keeping its values — the upgrade must outlive the RPC.
	upgradeCtx := context.WithoutCancel(ctx)
	go func() {
		var changed bool
		var err error
		if usingGitHub {
			changed, err = runGitHubUpgrade(upgradeCtx, s.binaryPath, s.healthURL, githubTag, req.Force, req.AllowDowngrade)
		} else {
			changed, err = s.autoUpdater.TriggerNow(upgradeCtx, req.Force)
		}
		s.upgradeMu.Lock()
		defer s.upgradeMu.Unlock()
		s.upgradeBusy[backendKey] = false
		switch {
		case err != nil:
			job.status = "failed"
			job.errMsg = err.Error()
			job.completedAt = time.Now().UTC().Format(time.RFC3339)
			log.Printf("[upgrade] job %s failed: %v", id, err)
			s.logUpgradeAudit(upgradeCtx, subject, backendKey, id, "failed", err.Error())
		case !changed:
			job.status = "noop"
			job.completedAt = time.Now().UTC().Format(time.RFC3339)
			s.logUpgradeAudit(upgradeCtx, subject, backendKey, id, "noop", "")
		default:
			// changed: restart imminent; daemon will not record "completed" since
			// it is about to die. The post-restart version in ListBackends is the
			// canonical confirmation.
			s.logUpgradeAudit(upgradeCtx, subject, backendKey, id, "binary_swapped", "")
		}
	}()

	return &pb.TriggerUpgradeResponse{
		UpgradeId:      id,
		Status:         "in_progress",
		CurrentVersion: current,
		Message:        "upgrade started; if a new binary is applied the daemon restarts — confirm via the backend version in ListBackends",
		BackendId:      req.BackendId,
		TargetVersion:  target,
	}, nil
}

// GetUpgradeStatus polls an upgrade started by TriggerUpgrade. Admin-only.
// Returns status "unknown" for an unrecognized id — including the common case
// where a successful local self-upgrade restarted the daemon and dropped the
// in-memory job; callers should compare the backend version in ListBackends.
// A peer backend_id forwards the poll to that peer, which holds its own jobs
// (#4824). #354.
func (s *ContainerServer) GetUpgradeStatus(ctx context.Context, req *pb.GetUpgradeStatusRequest) (*pb.GetUpgradeStatusResponse, error) {
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	// #3057: enforce the same scope the MCP layer maps this tool to, so a
	// scoped admin token cannot bypass it over REST/gRPC. A nil scope claim
	// stays unrestricted (legacy tokens), per RequireScope.
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if req.UpgradeId == "" {
		return nil, status.Error(codes.InvalidArgument, "upgrade_id is required")
	}

	// Remote backend → ask the owning peer. Done before upgradeMu is taken, so
	// a slow peer cannot block local upgrades. backend_id is not passed on: the
	// peer looks the job up in its own memory.
	if req.BackendId != "" && req.BackendId != s.localBackendID() {
		if s.peerPool == nil {
			return nil, status.Errorf(codes.Unavailable, "backend %q: no peer pool configured on this daemon", req.BackendId)
		}
		peer := s.peerPool.Get(req.BackendId)
		if peer == nil {
			return nil, status.Errorf(codes.NotFound, "backend %q not found (see 'containarium backends list')", req.BackendId)
		}
		respBody, st, err := peer.ForwardRequest("GET", "/v1/upgrades/"+url.PathEscape(req.UpgradeId), extractAuthToken(ctx), nil)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "forward upgrade status to %s: %v", req.BackendId, err)
		}
		if st >= 400 {
			return nil, status.Errorf(codes.Internal, "peer %s returned status %d for upgrade status", req.BackendId, st)
		}
		var resp pb.GetUpgradeStatusResponse
		if err := peerReplyJSON.Unmarshal(respBody, &resp); err != nil {
			return nil, status.Errorf(codes.Internal, "parse peer %s upgrade status response: %v", req.BackendId, err)
		}
		return &resp, nil
	}

	// Read the job's fields under the same lock TriggerUpgrade's completion
	// goroutine writes them under — job is a plain struct, not synchronized
	// itself, so unlocking before reading its fields (as this used to do)
	// races with that goroutine. Surfaced by -race once a test polled status
	// immediately after triggering an upgrade (#1028).
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	job := s.upgradeJobs[req.UpgradeId]
	if job == nil {
		return &pb.GetUpgradeStatusResponse{
			Status:         "unknown",
			CurrentVersion: version.GetVersion(),
		}, nil
	}
	return &pb.GetUpgradeStatusResponse{
		Status:         job.status,
		CurrentVersion: job.currentVersion,
		Error:          job.errMsg,
		CompletedAt:    job.completedAt,
		TargetVersion:  job.targetVersion,
	}, nil
}

// GetSystemInfo gets information about the Incus host
func (s *ContainerServer) GetSystemInfo(ctx context.Context, req *pb.GetSystemInfoRequest) (*pb.GetSystemInfoResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	// Admin-only: exposes fleet-internal details (hostname, OS,
	// Incus version, container counts across tenants). A user
	// token has no legitimate reason to read this — they care
	// about their own container, not the daemon's identity.
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	// Get basic system info from container manager
	containers, err := s.manager.List()
	if err != nil {
		return nil, fmt.Errorf("failed to get containers: %w", err)
	}

	// Count running/stopped containers
	var running, stopped int32
	for _, c := range containers {
		if c.State == "Running" {
			running++
		} else {
			stopped++
		}
	}

	// Get Incus server info
	client, err := incus.New()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Incus: %w", err)
	}

	serverInfo, err := client.GetServerInfo()
	if err != nil {
		return nil, fmt.Errorf("failed to get server info: %w", err)
	}

	// Get network CIDR
	networkCIDR, err := client.GetNetworkSubnet("incusbr0")
	if err != nil {
		// Fallback to default if network info not available
		networkCIDR = "10.100.0.0/24"
	}

	// Get system resources (CPU, memory, disk)
	sysResources, err := client.GetSystemResources()
	if err != nil {
		// Log warning but continue - resource info is optional
		sysResources = &incus.SystemResources{}
	}

	// Build response
	info := &pb.SystemInfo{
		IncusVersion:         serverInfo.Environment.ServerVersion,
		Os:                   serverInfo.Environment.OSName,
		KernelVersion:        serverInfo.Environment.KernelVersion,
		ContainersRunning:    running,
		ContainersStopped:    stopped,
		ContainersTotal:      int32(len(containers)), // #nosec G115 -- container count cannot overflow int32
		Hostname:             serverInfo.Environment.ServerName,
		NetworkCidr:          networkCIDR,
		TotalCpus:            sysResources.TotalCPUs,
		TotalMemoryBytes:     sysResources.TotalMemoryBytes,
		AvailableMemoryBytes: sysResources.TotalMemoryBytes - sysResources.UsedMemoryBytes,
		TotalDiskBytes:       sysResources.TotalDiskBytes,
		AvailableDiskBytes:   sysResources.TotalDiskBytes - sysResources.UsedDiskBytes,
		CpuLoad_1Min:         sysResources.CPULoad1Min,
		CpuLoad_5Min:         sysResources.CPULoad5Min,
		CpuLoad_15Min:        sysResources.CPULoad15Min,
		// Advertise where monitoring=true containers ship telemetry so
		// tenants/agents can point docker-in-LXC apps (which don't
		// inherit the env-stamped value) at the collector. Empty when
		// the daemon has no OTel collector. See #370.
		OtelCollectorEndpoint: s.otelCollectorEndpoint,
		// This backend's daemon version, so the fleet's running versions +
		// drift are visible via get_system_info / /v1/backends. See #354.
		DaemonVersion: version.GetVersion(),
		// Advertised public SSH entrypoint (sentinel host), or empty for
		// direct/in-network mode — so an agent can tell from get_system_info
		// whether an external SSH/deploy entrypoint exists. See #1011.
		SshIngressHost: s.sshHost,
		// How this daemon's peer calls are secured (#3079).
		PeerTransport: peerTransportOf(s.peerPool),
		// Tenant-committed CPU cores on this host — pairs with TotalCpus to
		// answer "is this host over its CPU overcommit ceiling right now"
		// (#1580). Reuses the same containers list already fetched above,
		// and the same core-role exclusion the admission gate (#1029) uses,
		// via committedTenantCores — one summation shared by both, not two.
		CommittedCpuCores: committedTenantCores(containers, nil),
		// Optional API features, so a client can gate request fields an
		// older daemon would reject.
		Capabilities: daemonCapabilities(),
	}
	// The rest of the CPU budget (#2284): the platform's own core-role
	// commitment next to the tenant one, and the gate's posture so a
	// reader can tell whether being over the ceiling is being acted on.
	// Same container list, one assembly shared with the boot-time log.
	budget := s.cpuBudget(containers, float64(sysResources.TotalCPUs))
	info.CoreCommittedCpuCores = budget.CoreCommittedCores
	info.CpuAdmissionMode = cpuAdmissionModeToProto(budget.AdmissionMode)
	info.CpuOvercommitFactor = budget.OvercommitFactor
	s.withBackupKeyInfo(info)

	// The storage pool backing this backend's containers, and whether it
	// isolates tenant volumes (#1209). Left null when the pool can't be read:
	// an unread pool must not be reported as isolated. Carried on SystemInfo
	// so peers report it through the fan-out ListBackends already uses.
	if driver, derr := client.PoolDriver("default"); derr == nil {
		info.Storage = backendStorageFromPool("default", driver)
	}
	info.StoragePools = s.storagePoolCapacities()

	// This backend's spare-capacity advertisement (#680) and capability
	// profile (#681), so a peer's GetSystemInfo carries them to the
	// ListBackends fan-out with no extra forwarded call (#2135). Both stay
	// null when absent, same as on the local BackendInfo.
	info.Headroom, info.CapabilityProfile = s.capacitySignals(hostStateFrom(containers, sysResources, time.Now()))

	// Populate GPU info
	for _, gpu := range sysResources.GPUs {
		info.Gpus = append(info.Gpus, &pb.GPUInfo{
			Vendor:        mapGPUVendor(gpu.Vendor),
			Model:         mapGPUModel(gpu.Model),
			ModelName:     gpu.Model,
			PciAddress:    gpu.PCIAddress,
			DriverVersion: gpu.DriverVersion,
			CudaVersion:   gpu.CUDAVersion,
			VramBytes:     gpu.VRAMBytes,
		})
	}

	// Fetch system info from all healthy peers
	var peerInfos []*pb.SystemInfo
	if s.peerPool != nil {
		authToken := extractAuthToken(ctx)
		for _, peer := range s.peerPool.Peers() {
			if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
				continue
			}
			body, err := peer.ForwardGetSystemInfo(authToken)
			if err != nil {
				log.Printf("[system-info] peer %s: %v", peer.ID, err)
				continue
			}
			// Use protojson to handle enum string values from gRPC-gateway JSON
			var peerResp pb.GetSystemInfoResponse
			if err := protojson.Unmarshal(body, &peerResp); err != nil {
				log.Printf("[system-info] peer %s parse error: %v", peer.ID, err)
				continue
			}
			if peerResp.Info != nil {
				peerResp.Info.BackendId = peer.ID
				peerInfos = append(peerInfos, peerResp.Info)
			}
		}
	}

	return &pb.GetSystemInfoResponse{
		Info:  info,
		Peers: peerInfos,
	}, nil
}

// ListBackends returns the fleet topology — the local daemon plus any
// tunnel-connected peers — with per-backend health, version, OS, running
// container count, and GPU inventory. This is the proto-first replacement
// for the former hand-coded /v1/backends HTTP handler (#354): the wire
// shape is now generated from BackendInfo, so the CLI / MCP clients and
// the cloud control plane all share one contract that cannot drift.
//
// Admin-only: the response discloses fleet topology (peer IDs, hostnames,
// GPU inventory), which is operator-grade, not tenant-grade. The cloud
// control plane redacts it per-tenant at its own boundary.
func (s *ContainerServer) ListBackends(ctx context.Context, _ *pb.ListBackendsRequest) (*pb.ListBackendsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}

	// Without a peer pool this daemon has no backend identity to report
	// (the local backend ID comes from the pool), so the fleet view is
	// empty — same behavior as the handler this replaced.
	if s.peerPool == nil {
		return &pb.ListBackendsResponse{}, nil
	}

	backends := make([]*pb.BackendInfo, 0, 1+len(s.peerPool.Peers()))

	// Local backend. OS / container count / GPUs come from GetSystemInfo;
	// uptime from the wired process start time.
	//
	// Healthy used to be hardcoded true regardless of actual local health —
	// #920: an operator-visible "3 backends, all healthy" list_backends
	// response coexisted with a local backend degraded enough (CPU-starved
	// incusd, #755) to fail real creates. localBackendHealthy is the same
	// probe resolvePoolPlacement's local-backend auto-placement branch now
	// gates on — single source of truth, so this listing and placement can
	// no longer silently disagree about the local backend's health.
	// unhealthy_reason is derived from the same verdict (#3722).
	localHealthy := s.localBackendHealthy()
	local := &pb.BackendInfo{
		Id:              s.peerPool.LocalBackendID(),
		Type:            "local",
		Healthy:         localHealthy,
		UnhealthyReason: localUnhealthyReason(localHealthy),
		Version:         version.GetVersion(),
	}
	if !s.startTime.IsZero() {
		local.UptimeSeconds = int64(time.Since(s.startTime).Seconds())
	}
	// OS / container count / GPUs come from GetSystemInfo, which needs the
	// container manager + Incus. Guard the nil manager so a daemon (or test)
	// without one still reports the local backend's identity + health
	// instead of panicking.
	// The local probe is bounded by its own deadline (#2318): a wedged or
	// starved incusd must degrade to "no load block" (UNKNOWN), not block
	// the whole listing. It runs concurrently with the peer probes below.
	var localInfo *pb.SystemInfo
	var localDone chan struct{}
	if s.manager != nil {
		localDone = make(chan struct{})
		go func() {
			defer close(localDone)
			localInfo = s.probeLocalSystemInfo(ctx)
		}()
	}
	// Surface the local backend's spare-capacity advertisement (#680) and
	// last-recorded capability profile (#681); see capacitySignals.
	local.Headroom, local.CapabilityProfile = s.capacitySignals(s.hostStateSnapshot())
	backends = append(backends, local)

	// Peer backends. Forward GetSystemInfo to each healthy peer using the
	// caller's (admin) token — the same mechanism GetSystemInfo's peer
	// fan-out uses. Peers are probed in parallel, each under its own
	// deadline, and written to a pre-sized slot so the response keeps the
	// pool's peer order (#2318).
	authToken := extractAuthToken(ctx)
	peers := s.peerPool.Peers()
	peerInfos := make([]*pb.BackendInfo, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		// Read health and last-seen once, so healthy, unhealthy_reason
		// (#3722) and last_seen_at describe the same discovery result.
		healthy, lastSeen := s.peerPool.HealthOf(peer)
		pi := &pb.BackendInfo{
			Id:              peer.ID,
			Type:            "tunnel",
			Healthy:         healthy,
			UnhealthyReason: peerUnhealthyReason(healthy, lastSeen),
		}
		if !lastSeen.IsZero() {
			pi.LastSeenAt = lastSeen.UTC().Format(time.RFC3339)
		}
		peerInfos[i] = pi
		if !healthy {
			continue
		}
		wg.Add(1)
		go func(peer *PeerClient, pi *pb.BackendInfo) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, listBackendsProbeTimeout)
			defer cancel()
			body, err := peer.ForwardGetSystemInfoCtx(pctx, authToken)
			if err != nil {
				return
			}
			var peerResp pb.GetSystemInfoResponse
			if protojson.Unmarshal(body, &peerResp) != nil || peerResp.Info == nil {
				return
			}
			pi.Hostname = peerResp.Info.Hostname
			pi.Os = peerResp.Info.Os
			pi.Version = peerResp.Info.DaemonVersion
			pi.IncusVersion = peerResp.Info.IncusVersion
			pi.ContainerCount = peerResp.Info.ContainersRunning
			pi.Gpus = backendGPUsFromSystemInfo(peerResp.Info)
			// Live load for peers — including BYOC tunnel hosts, which had
			// no load signal anywhere in the product (cloud #966).
			pi.HostLoad = hostLoadFromSystemInfo(peerResp.Info, time.Now())
			// Peers report their own pool's driver + isolation over the same
			// fan-out (#1209).
			pi.Storage = peerResp.Info.Storage
			// A peer's spare-capacity advertisement and capability profile
			// ride the same SystemInfo (#2135); a peer that advertises or
			// profiled nothing — or predates these fields — leaves them null.
			pi.Headroom = peerResp.Info.Headroom
			pi.CapabilityProfile = peerResp.Info.CapabilityProfile
		}(peer, pi)
	}
	wg.Wait()
	backends = append(backends, peerInfos...)

	// The local probe has its own deadline, so this wait is bounded too.
	if localDone != nil {
		<-localDone
		if localInfo != nil {
			local.Hostname = localInfo.Hostname
			local.Os = localInfo.Os
			local.IncusVersion = localInfo.IncusVersion
			local.ContainerCount = localInfo.ContainersRunning
			local.Gpus = backendGPUsFromSystemInfo(localInfo)
			// The same SystemInfo already carries the host's measured load
			// and memory/disk usage (cloud #966). Null when unusable.
			local.HostLoad = hostLoadFromSystemInfo(localInfo, time.Now())
			// Storage pool + tenant-volume isolation (#1209); null stays
			// distinguishable from "isolated".
			local.Storage = localInfo.Storage
		}
	}

	return &pb.ListBackendsResponse{Backends: backends}, nil
}

// listBackendsProbeTimeout bounds each per-backend GetSystemInfo probe made by
// ListBackends (the local one and every peer), so one wedged backend cannot
// hold the whole fleet listing hostage (#2318). A var so tests can shrink it.
var listBackendsProbeTimeout = 5 * time.Second

// probeLocalSystemInfo runs the local GetSystemInfo under
// listBackendsProbeTimeout and returns nil on error or timeout. The underlying
// manager/Incus calls take no context and cannot be cancelled, so on timeout
// the worker goroutine finishes on its own when the call returns; its result
// channel is buffered so it never blocks on send.
func (s *ContainerServer) probeLocalSystemInfo(ctx context.Context) *pb.SystemInfo {
	fn := s.GetSystemInfo
	if s.systemInfoFn != nil {
		fn = s.systemInfoFn
	}
	ch := make(chan *pb.SystemInfo, 1)
	go func() {
		resp, err := fn(ctx, &pb.GetSystemInfoRequest{})
		if err != nil || resp == nil {
			ch <- nil
			return
		}
		ch <- resp.Info
	}()
	t := time.NewTimer(listBackendsProbeTimeout)
	defer t.Stop()
	select {
	case info := <-ch:
		return info
	case <-t.C:
		return nil
	case <-ctx.Done():
		return nil
	}
}

// capStore returns the lazily-initialized per-daemon capacity store. Safe to
// call from any RPC; the first caller wins.
func (s *ContainerServer) capStore() *capacity.Store {
	s.capacityStoreOnce.Do(func() {
		if s.capacityStore == nil {
			s.capacityStore = capacity.NewStore()
		}
	})
	return s.capacityStore
}

// maxDrainWindow caps a caller-supplied drain window so an absurd value can't
// pin the host (and the drainer's in-flight guard) for an unreasonable time.
// drainCtxGrace is extra headroom past the window for the final force-stop.
const (
	maxDrainWindow = 10 * time.Minute
	drainCtxGrace  = 30 * time.Second
)

// drainHandle returns the lazily-initialized per-daemon drainer. A single
// drainer instance is reused across withdraw calls so its in-flight guard
// coalesces overlapping drains — repeated advertise/withdraw cycles can't stack
// concurrent stop storms and wedge the host (#682). The drainer routes each
// stop back through StopWorkload, which reuses StopContainer's plumbing.
func (s *ContainerServer) drainHandle() *capacity.Drainer {
	s.drainerOnce.Do(func() {
		if s.drainer == nil {
			s.drainer = capacity.NewDrainer(s)
		}
	})
	return s.drainer
}

// StopWorkload stops the workload owned by username, satisfying
// capacity.DrainStopper. It routes through StopContainer so a drained workload
// emits the same stop event a manual stop does and the control plane can
// reschedule it — there is no drain-only side door. The daemon context is
// promoted to the system identity (the drain is daemon-internal, triggered by a
// headroom withdraw, not by an end-user request).
func (s *ContainerServer) StopWorkload(ctx context.Context, username string, force bool) error {
	ctx = auth.ContextWithSystemIdentity(ctx)
	_, err := s.StopContainer(ctx, &pb.StopContainerRequest{Username: username, Force: force})
	return err
}

// hostStateSnapshot gathers the current host-level resource + container
// snapshot the headroom computation consumes. It reuses the same Incus
// system-resources call GetSystemInfo uses and the manager's container list,
// so the figures match what ListBackends already reports. Best-effort: a
// missing manager or Incus call yields a zero-resource snapshot rather than an
// error, so advertise/withdraw still work on an unwired server.
func (s *ContainerServer) hostStateSnapshot() capacity.HostState {
	if s.manager == nil {
		return capacity.HostState{Now: time.Now()}
	}
	containers, _ := s.manager.List()
	client, err := incus.New()
	if err != nil {
		return hostStateFrom(containers, nil, time.Now())
	}
	res, err := client.GetSystemResources()
	if err != nil {
		res = nil
	}
	return hostStateFrom(containers, res, time.Now())
}

// hostStateFrom builds the headroom computation's host snapshot from an
// already-fetched container list and Incus resource read, so GetSystemInfo
// can compute its headroom (#2135) from the figures it just gathered instead
// of re-querying Incus. A nil res yields zero resources, same as a failed
// read in hostStateSnapshot.
func hostStateFrom(containers []incus.ContainerInfo, res *incus.SystemResources, now time.Time) capacity.HostState {
	st := capacity.HostState{Now: now, Containers: containers}
	if res == nil {
		return st
	}
	st.AvailableMemoryBytes = res.TotalMemoryBytes - res.UsedMemoryBytes
	st.AvailableDiskBytes = res.TotalDiskBytes - res.UsedDiskBytes
	// Available CPU cores ≈ total cores minus the 1-minute load average,
	// clamped to [0, TotalCPUs]. This is a COARSE, burstable hint only: load
	// average counts runnable+uninterruptible tasks (I/O wait can inflate it
	// without the CPU being busy), so it neither equals idle cores nor is the
	// binding constraint — RAM and disk are the hard limits on how many guests
	// a host can take. The upper clamp guards against a bogus/negative load
	// reading reporting more spare cores than exist.
	avail := float64(res.TotalCPUs) - res.CPULoad1Min
	if avail < 0 {
		avail = 0
	}
	if avail > float64(res.TotalCPUs) {
		avail = float64(res.TotalCPUs)
	}
	st.AvailableCPUs = int32(avail)
	return st
}

// policyFromProto maps the wire CapacityPolicy onto the internal policy. A nil
// proto policy yields the zero (always-open, no-exclusion) policy.
func policyFromProto(p *pb.CapacityPolicy) capacity.Policy {
	if p == nil {
		return capacity.Policy{}
	}
	return capacity.Policy{
		WindowStartHour:         p.GetWindowStartHour(),
		WindowEndHour:           p.GetWindowEndHour(),
		ExcludedWorkloadClasses: p.GetExcludedWorkloadClasses(),
		ReserveFraction:         p.GetReserveFraction(),
	}
}

// capacitySignals returns this backend's spare-capacity advertisement (#680)
// and last-recorded capability profile (#681) on the wire types. Each is nil
// when absent: headroom only when something is actively advertised, so the
// control plane can tell "not offering" from "offering zero", and the
// profile only once ProfileBackend has run, so "unprofiled" stays distinct
// from "profiled CPU-only". Shared by ListBackends' local entry and
// GetSystemInfo, which carries both to a peer's ListBackends (#2135).
func (s *ContainerServer) capacitySignals(st capacity.HostState) (*pb.CapacityHeadroom, *pb.CapabilityProfile) {
	var headroom *pb.CapacityHeadroom
	if h := s.capStore().Current(st); h.Advertised {
		headroom = headroomToProto(h)
	}
	var profile *pb.CapabilityProfile
	if p, ok := s.capabStore().Current(); ok {
		profile = profileToProto(p)
	}
	return headroom, profile
}

// headroomToProto maps the internal headroom onto the wire type.
func headroomToProto(h capacity.Headroom) *pb.CapacityHeadroom {
	out := &pb.CapacityHeadroom{
		Advertised:       h.Advertised,
		SpareCpus:        h.SpareCPUs,
		SpareMemoryBytes: h.SpareMemoryBytes,
		SpareDiskBytes:   h.SpareDiskBytes,
		IdleFraction:     h.IdleFraction,
		Policy: &pb.CapacityPolicy{
			WindowStartHour:         h.Policy.WindowStartHour,
			WindowEndHour:           h.Policy.WindowEndHour,
			ExcludedWorkloadClasses: h.Policy.ExcludedWorkloadClasses,
			ReserveFraction:         h.Policy.ReserveFraction,
		},
	}
	if !h.AdvertisedAt.IsZero() {
		out.AdvertisedAt = h.AdvertisedAt.UTC().Format(time.RFC3339)
	}
	return out
}

// AdvertiseCapacity publishes this backend's spare scheduling headroom to the
// control plane, bounded by the supplied local policy. The advertisement is
// surfaced through ListBackends. Admin-only. See #680.
func (s *ContainerServer) AdvertiseCapacity(ctx context.Context, req *pb.AdvertiseCapacityRequest) (*pb.AdvertiseCapacityResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	// Validate the policy server-side — the CLI checks these, but a direct
	// gRPC/REST caller must not be trusted. A negative reserve_fraction would
	// otherwise clamp to a ZERO reservation (advertising 100% of the host as
	// spare — the opposite of intent); an out-of-range window hour would make
	// the window silently never open.
	if pol := req.GetPolicy(); pol != nil {
		if rf := pol.GetReserveFraction(); rf < 0 || rf >= 1 {
			return nil, status.Errorf(codes.InvalidArgument, "reserve_fraction must be in [0,1), got %v", rf)
		}
		if hs, he := pol.GetWindowStartHour(), pol.GetWindowEndHour(); hs < 0 || hs > 23 || he < 0 || he > 23 {
			return nil, status.Errorf(codes.InvalidArgument, "window hours must be in [0,23], got start=%d end=%d", hs, he)
		}
	}
	p := policyFromProto(req.GetPolicy())
	h := s.capStore().Advertise(p, s.hostStateSnapshot())
	return &pb.AdvertiseCapacityResponse{Headroom: headroomToProto(h)}, nil
}

// WithdrawCapacity withdraws any active headroom advertisement. Idempotent:
// withdrawing when nothing is advertised succeeds as a no-op. Admin-only.
//
// When req.Drain is set the backend also reclaims the guest workloads it had
// implicitly offered: it snapshots the host, selects the same candidate set the
// headroom computation considered free, and drains them gracefully within a
// bounded window (req.DrainWindowSeconds, default 120s) instead of hard-killing
// them. Each drained workload is stopped through the normal StopContainer path
// so the control plane observes a stop event and can reschedule it. Any
// candidate still running when the window expires is force-stopped so the host
// is reliably reclaimed — no wedge on repeated advertise/withdraw cycles, since
// the drainer coalesces an overlapping drain rather than stacking a second one.
// See #680, #682.
func (s *ContainerServer) WithdrawCapacity(ctx context.Context, req *pb.WithdrawCapacityRequest) (*pb.WithdrawCapacityResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}

	// Flip the advertisement off first so no new work is directed here while we
	// drain. Withdraw is idempotent, so the order is safe even if the drain
	// fails partway.
	h := s.capStore().Withdraw()
	resp := &pb.WithdrawCapacityResponse{Headroom: headroomToProto(h)}

	if !req.GetDrain() {
		return resp, nil
	}

	st := s.hostStateSnapshot()
	candidates := capacity.DrainCandidates(s.capStore().Policy(), st)
	if len(candidates) == 0 {
		return resp, nil
	}

	window := time.Duration(req.GetDrainWindowSeconds()) * time.Second
	if window > maxDrainWindow {
		window = maxDrainWindow // clamp an absurd request so the drain can't pin the host for ages
	}
	// Detach the drain from the request context and bound it by the window: a
	// graceful drain can take the full window (default 120s), far longer than a
	// typical CLI / grpc-gateway HTTP timeout — we must NOT abandon a
	// half-finished reclaim just because the caller disconnected. (Same posture
	// as the upgrade path's context.WithoutCancel.) The +grace covers the final
	// force-stop after the window elapses.
	effectiveWindow := window
	if effectiveWindow <= 0 {
		effectiveWindow = capacity.DefaultDrainWindow
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), effectiveWindow+drainCtxGrace)
	defer cancel()
	result, skipped := s.drainHandle().Drain(drainCtx, candidates, window)
	if skipped {
		// A drain was already in flight (e.g. a rapid second withdraw). The
		// advertisement is already off; the running drain reclaims the host.
		log.Printf("[drain] withdraw coalesced: a drain is already in flight")
		return resp, nil
	}

	resp.Drained = result.Drained
	resp.ForceStopped = result.ForceStopped
	resp.DrainWindowExceeded = result.WindowExceeded
	// Surface guests that couldn't be stopped even after force — a non-empty
	// map means the host is NOT fully reclaimed, so the control plane must not
	// treat their resources as freed.
	if len(result.Failed) > 0 {
		resp.Failed = result.Failed
	}
	log.Printf("[drain] withdraw drained=%d force_stopped=%d failed=%d window_exceeded=%t elapsed=%s",
		len(result.Drained), len(result.ForceStopped), len(result.Failed), result.WindowExceeded, result.Elapsed)
	return resp, nil
}

// GetCapacityHeadroom returns this backend's current advertisement with spare
// figures recomputed against the live host snapshot. Admin-only. See #680.
func (s *ContainerServer) GetCapacityHeadroom(ctx context.Context, _ *pb.GetCapacityHeadroomRequest) (*pb.GetCapacityHeadroomResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	h := s.capStore().Current(s.hostStateSnapshot())
	return &pb.GetCapacityHeadroomResponse{Headroom: headroomToProto(h)}, nil
}

// capabStore returns the lazily-initialized per-daemon capability-profile
// store. Safe to call from any RPC; the first caller wins.
func (s *ContainerServer) capabStore() *capabilities.Store {
	s.capabilityStoreOnce.Do(func() {
		if s.capabilityStore == nil {
			s.capabilityStore = capabilities.NewStore()
		}
	})
	return s.capabilityStore
}

// gatherHostFacts collects the inputs the capability profile is computed from:
// host system resources (CPU cores + model, RAM, disk) via the same Incus call
// GetSystemInfo uses, the GPU passthrough probe (unless skipped), the bounded
// CPU/memory micro-benchmark, and the operator-set region / reported class.
// Missing resources, a failed GPU probe or an invalid benchmark leave the
// previous profile untouched; unknown host capacity must not become a profile.
func (s *ContainerServer) gatherHostFacts(skipGPU bool) (capabilities.HostFacts, error) {
	f := capabilities.HostFacts{
		Now:           time.Now(),
		Region:        s.region,
		ReportedClass: s.reportedClass,
	}

	var res *incus.SystemResources
	var resourceErr error
	if s.capabilityResources != nil {
		res, resourceErr = s.capabilityResources()
	} else if client, err := incus.New(); err == nil {
		res, resourceErr = client.GetSystemResources()
	} else {
		resourceErr = err
	}
	if resourceErr != nil {
		return capabilities.HostFacts{}, fmt.Errorf("system resource discovery: %w", resourceErr)
	}
	if res == nil {
		return capabilities.HostFacts{}, fmt.Errorf("system resource discovery returned no resources")
	}
	if res.TotalCPUs <= 0 || res.TotalMemoryBytes <= 0 {
		return capabilities.HostFacts{}, fmt.Errorf("system resource discovery returned invalid CPU or memory capacity")
	}
	// Only NVIDIA hosts need the nvidia.runtime probe; CPU-only hosts have
	// no GPU to validate.
	probeGPU := false
	f.CPUCores = res.TotalCPUs
	f.CPUModel = res.CPUModel
	f.TotalMemoryBytes = res.TotalMemoryBytes
	f.TotalDiskBytes = res.TotalDiskBytes
	for _, gpu := range res.GPUs {
		vendor := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(gpu.Vendor)), "0x")
		if vendor == "10de" || strings.Contains(vendor, "nvidia") {
			probeGPU = true
			break
		}
	}

	// GPU model/driver from the existing nvidia.runtime passthrough probe —
	// the same ValidateGPU the validate-gpu command runs. Skipped on request
	// (CPU-only backends) or when no container manager is wired.
	if !skipGPU && probeGPU && (s.manager != nil || s.capabilityGPUProbe != nil) {
		var res container.GPUValidationResult
		if s.capabilityGPUProbe != nil {
			res = s.capabilityGPUProbe()
		} else {
			res = s.manager.ValidateGPU("")
		}
		if res.Status != container.GPUStatusOK {
			return capabilities.HostFacts{}, fmt.Errorf("GPU probe: %s", res.Detail)
		}
		f.GPUAvailable = true
		f.GPUModel = res.Model
		f.GPUDriverVersion = res.DriverVersion
	}

	// Bounded CPU/memory micro-benchmark.
	var b container.BenchmarkResult
	if s.capabilityBenchmark != nil {
		var err error
		b, err = s.capabilityBenchmark()
		if err != nil {
			return capabilities.HostFacts{}, fmt.Errorf("benchmark: %w", err)
		}
	} else {
		b = container.RunBenchmark()
	}
	if b.CPUOpsPerSec <= 0 || b.MemBytesPerSec <= 0 || b.DurationMs <= 0 {
		return capabilities.HostFacts{}, fmt.Errorf("benchmark returned invalid measurements")
	}
	f.Benchmark = capabilities.Benchmark{
		CPUOpsPerSec:   b.CPUOpsPerSec,
		MemBytesPerSec: b.MemBytesPerSec,
		DurationMs:     b.DurationMs,
	}
	return f, nil
}

// recordCapabilityProfile is shared by the explicit RPC and pool startup.
// Recheck existence under the same lock that protects explicit profiles so
// startup can never overwrite a profile recorded by a concurrent operator.
func (s *ContainerServer) recordCapabilityProfile(skipGPU, onlyIfMissing bool) (capabilities.Profile, error) {
	if !s.profileMu.TryLock() {
		return capabilities.Profile{}, status.Error(codes.Aborted, "a backend profile is already in progress; retry shortly")
	}
	defer s.profileMu.Unlock()
	if onlyIfMissing {
		if p, ok := s.capabStore().Current(); ok {
			return p, nil
		}
	}
	f, err := s.gatherHostFacts(skipGPU)
	if err != nil {
		return capabilities.Profile{}, status.Errorf(codes.Internal, "profile backend: %v", err)
	}
	return s.capabStore().Record(f), nil
}

// profileToProto maps the internal capability profile onto the wire type.
func profileToProto(p capabilities.Profile) *pb.CapabilityProfile {
	out := &pb.CapabilityProfile{
		CpuCores:         p.CPUCores,
		CpuModel:         p.CPUModel,
		TotalMemoryBytes: p.TotalMemoryBytes,
		TotalDiskBytes:   p.TotalDiskBytes,
		GpuModel:         p.GPUModel,
		GpuDriverVersion: p.GPUDriverVersion,
		GpuAvailable:     p.GPUAvailable,
		Region:           p.Region,
		ReportedClass:    p.ReportedClass,
		MeasuredClass:    p.MeasuredClass,
		ClassConsistent:  p.ClassConsistent,
		Benchmark: &pb.CapabilityBenchmark{
			CpuOpsPerSec:   p.Benchmark.CPUOpsPerSec,
			MemBytesPerSec: p.Benchmark.MemBytesPerSec,
			DurationMs:     p.Benchmark.DurationMs,
		},
	}
	if !p.ProfiledAt.IsZero() {
		out.ProfiledAt = p.ProfiledAt.UTC().Format(time.RFC3339)
	}
	return out
}

// ProfileBackend records a backend's hardware capability profile: read system
// info, run the GPU passthrough probe + bounded micro-benchmark, derive the
// measured class, reconcile it against the self-reported class, and persist it.
// Admin-only. An empty (or local) backend_id profiles this daemon; a peer
// backend_id forwards to that peer, which profiles itself. See #681.
func (s *ContainerServer) ProfileBackend(ctx context.Context, req *pb.ProfileBackendRequest) (*pb.ProfileBackendResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}

	// Remote backend → forward to the owning peer (it profiles its own host).
	if req.BackendId != "" && req.BackendId != s.localBackendID() {
		if s.peerPool == nil {
			return nil, status.Errorf(codes.Unavailable, "backend %q: no peer pool configured on this daemon", req.BackendId)
		}
		peer := s.peerPool.Get(req.BackendId)
		if peer == nil {
			return nil, status.Errorf(codes.NotFound, "backend %q not found (see 'containarium backends list')", req.BackendId)
		}
		body, err := protojson.Marshal(req)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "marshal profile request: %v", err)
		}
		respBody, st, err := peer.ForwardRequest("POST", "/v1/capabilities/profile", extractAuthToken(ctx), body)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "forward profile to %s: %v", req.BackendId, err)
		}
		if st >= 400 {
			return nil, status.Errorf(codes.Internal, "peer %s returned status %d for profile", req.BackendId, st)
		}
		var resp pb.ProfileBackendResponse
		if err := protojson.Unmarshal(respBody, &resp); err != nil {
			return nil, status.Errorf(codes.Internal, "parse peer %s profile response: %v", req.BackendId, err)
		}
		resp.BackendId = req.BackendId
		return &resp, nil
	}

	// Local backend. Serialize against concurrent profiles: gatherHostFacts
	// spins a throwaway GPU-probe LXC + runs a benchmark, so a second caller
	// (retry, multi-replica control plane) must not stack a second probe.
	p, err := s.recordCapabilityProfile(req.SkipGpu, false)
	if err != nil {
		return nil, err
	}
	return &pb.ProfileBackendResponse{
		Profile:   profileToProto(p),
		BackendId: req.BackendId,
	}, nil
}

// GetCapabilityProfile returns a backend's last-recorded capability profile
// without re-running the benchmark/probe. Admin-only. A peer backend_id
// forwards to that peer. Returns a null profile when nothing has been recorded
// yet. See #681.
func (s *ContainerServer) GetCapabilityProfile(ctx context.Context, req *pb.GetCapabilityProfileRequest) (*pb.GetCapabilityProfileResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}

	if req.BackendId != "" && req.BackendId != s.localBackendID() {
		if s.peerPool == nil {
			return nil, status.Errorf(codes.Unavailable, "backend %q: no peer pool configured on this daemon", req.BackendId)
		}
		peer := s.peerPool.Get(req.BackendId)
		if peer == nil {
			return nil, status.Errorf(codes.NotFound, "backend %q not found (see 'containarium backends list')", req.BackendId)
		}
		respBody, st, err := peer.ForwardRequest("GET", "/v1/capabilities/profile", extractAuthToken(ctx), nil)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "forward get-profile to %s: %v", req.BackendId, err)
		}
		if st >= 400 {
			return nil, status.Errorf(codes.Internal, "peer %s returned status %d for get-profile", req.BackendId, st)
		}
		var resp pb.GetCapabilityProfileResponse
		if err := protojson.Unmarshal(respBody, &resp); err != nil {
			return nil, status.Errorf(codes.Internal, "parse peer %s get-profile response: %v", req.BackendId, err)
		}
		resp.BackendId = req.BackendId
		return &resp, nil
	}

	resp := &pb.GetCapabilityProfileResponse{BackendId: req.BackendId}
	if p, ok := s.capabStore().Current(); ok {
		resp.Profile = profileToProto(p)
	}
	return resp, nil
}

// GetSelfMeasurement computes and signs a fresh integrity self-measurement for
// a backend: digests of the running daemon binary, the loaded in-kernel
// network-policy program object(s), and the canonical policy/config state,
// signed with the node's identity key (the sentinel-issued peer leaf reused
// from the peer-PKI plumbing). The daemon also emits the same measurement on
// its heartbeat. A peer backend_id forwards to that peer (which measures
// itself). Admin-only. The control plane verifies the measurement to detect
// tampering; the verification half lives elsewhere. See #683.
func (s *ContainerServer) GetSelfMeasurement(ctx context.Context, req *pb.GetSelfMeasurementRequest) (*pb.GetSelfMeasurementResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}

	// Remote backend → forward to the owning peer (it measures its own host).
	if req.BackendId != "" && req.BackendId != s.localBackendID() {
		if s.peerPool == nil {
			return nil, status.Errorf(codes.Unavailable, "backend %q: no peer pool configured on this daemon", req.BackendId)
		}
		peer := s.peerPool.Get(req.BackendId)
		if peer == nil {
			return nil, status.Errorf(codes.NotFound, "backend %q not found (see 'containarium backends list')", req.BackendId)
		}
		respBody, st, err := peer.ForwardRequest("GET", "/v1/integrity/self-measurement", extractAuthToken(ctx), nil)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "forward self-measurement to %s: %v", req.BackendId, err)
		}
		if st >= 400 {
			return nil, status.Errorf(codes.Internal, "peer %s returned status %d for self-measurement", req.BackendId, st)
		}
		var resp pb.GetSelfMeasurementResponse
		if err := protojson.Unmarshal(respBody, &resp); err != nil {
			return nil, status.Errorf(codes.Internal, "parse peer %s self-measurement response: %v", req.BackendId, err)
		}
		resp.BackendId = req.BackendId
		return &resp, nil
	}

	// Local backend.
	m, err := s.computeSelfMeasurement()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "compute self-measurement: %v", err)
	}
	return &pb.GetSelfMeasurementResponse{
		Measurement: measurementToProto(m),
		BackendId:   req.BackendId,
	}, nil
}

// computeSelfMeasurement gathers this backend's integrity inputs (running
// binary path, loaded in-kernel network-policy program object(s), policy/config
// state, node identity signer) and computes the signed measurement. The signer
// is the sentinel-issued peer leaf from the peer pool; when no PKI has been
// bootstrapped the measurement is produced unsigned.
func (s *ContainerServer) computeSelfMeasurement() (integrity.Measurement, error) {
	in := integrity.Inputs{
		ConfigState:   s.integrityConfigState,
		DaemonVersion: version.Version,
		Now:           time.Now(),
	}

	// Running daemon binary on disk. Best-effort: a path we can't resolve
	// leaves the binary digest empty rather than failing the measurement.
	if exe, err := os.Executable(); err == nil {
		in.BinaryPath = exe
	}

	// Loaded in-kernel network-policy program object(s). The daemon arms the
	// per-veth enforcer only when CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT points
	// at an object (a path on disk, or the one embedded in the binary); those
	// loaded bytes are exactly what we attest for this object.
	setting := EffectiveNetworkPolicyBPFObject(os.Getenv(appconfig.EnvNetworkPolicyBPFObject), appconfig.LoadThreatDetect().SentryEnabled)
	progs, err := integrityProgramObjects(setting, netbpf.EmbeddedObject())
	if err != nil {
		return integrity.Measurement{}, err
	}
	in.Programs = append(in.Programs, progs...)

	// The exec-watch object (#2637) is loaded from the same setting, but only
	// when the exec watcher actually loaded it (read live each measurement); an
	// object that never loaded is not attested (#3120). Running is a snapshot:
	// a watcher that stops right after the probe can leave one heartbeat's
	// attestation stale.
	if s.integrityExecWatch != nil && s.integrityExecWatch() {
		execProgs, err := integrityExecWatchObjects(setting, netbpf.EmbeddedExecObject())
		if err != nil {
			return integrity.Measurement{}, err
		}
		in.Programs = append(in.Programs, execProgs...)
	}

	// The file-open (openwatch) object (#3906) follows the exec object's rule
	// (#3923): attested only while its watcher has it loaded, by the bytes
	// the loader reads.
	if s.integrityOpenWatch != nil && s.integrityOpenWatch() {
		openProgs, err := integrityOpenWatchObjects(setting, netbpf.EmbeddedOpenObject())
		if err != nil {
			return integrity.Measurement{}, err
		}
		in.Programs = append(in.Programs, openProgs...)
	}

	// Node identity signer: the sentinel-issued peer leaf key.
	if s.peerPool != nil {
		signer, certPEM := s.peerPool.IdentitySigner()
		in.Signer = signer
		in.SigningCertPEM = certPEM
		// TPM-backed signing is a future hook; the software peer key signs today.
		in.TPMBacked = false
	}

	return integrity.Compute(in)
}

// integrityProgramObjects maps the network-policy object setting to the program
// objects the self-measurement digests. A path is digested from disk under its
// own name. The embedded selector (netbpf.IsEmbeddedValue) has no file, so the
// bytes the enforcer actually loads (netbpf.EmbeddedObject) are digested under
// the stable name "embedded" whichever alias was configured (#3079).
func integrityProgramObjects(setting string, embedded []byte) ([]integrity.ProgramObject, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return nil, nil
	}
	if netbpf.IsEmbeddedValue(setting) {
		if len(embedded) == 0 {
			return nil, fmt.Errorf("network-policy object %q selects the embedded BPF object but this build has none", setting)
		}
		return []integrity.ProgramObject{{Name: "embedded", Data: embedded}}, nil
	}
	return []integrity.ProgramObject{{Name: setting, Path: setting}}, nil
}

// execWatchEmbeddedName is the stable programDigests name of the embedded
// exec-watch object, whichever alias selected it (#3120).
const execWatchEmbeddedName = "execwatch-embedded"

// integrityExecWatchObjects maps the network-policy object setting to the
// exec-watch object the exec watcher loads from it (netbpf.ExecObjectSource,
// the same selection netbpf.ResolveExecWatch uses), so the bytes digested are
// the bytes handed to the loader. The embedded object is digested under
// "execwatch-embedded"; a sibling file under its own path. An empty setting
// means no program (the watcher is only started with a non-empty setting). An
// object the watcher cannot load (none bundled, or the sibling file missing)
// is skipped, not an error: the watcher reports that itself as
// `unavailable (...)` and nothing is loaded to attest. Other file errors
// surface when the measurement digests the path. The stat and the digest are
// separate reads: the digest is of the file at measurement time, recomputed on
// every heartbeat.
func integrityExecWatchObjects(setting string, embedded []byte) ([]integrity.ProgramObject, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return nil, nil
	}
	isEmbedded, path := netbpf.ExecObjectSource(setting)
	if isEmbedded {
		if len(embedded) == 0 {
			return nil, nil
		}
		return []integrity.ProgramObject{{Name: execWatchEmbeddedName, Data: embedded}}, nil
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return []integrity.ProgramObject{{Name: path, Path: path}}, nil
}

// openWatchEmbeddedName is the stable programDigests name of the embedded
// openwatch object, whichever alias selected it (#3923).
const openWatchEmbeddedName = "openwatch-embedded"

// integrityOpenWatchObjects maps the network-policy object setting to the
// openwatch object the file-open watcher loads from it (netbpf.OpenObjectSource,
// the same selection netbpf.ResolveOpenWatch uses), so the bytes digested are
// the bytes handed to the loader. Same rules as integrityExecWatchObjects: an
// empty setting means no program; an object the watcher cannot load (none
// bundled, or the sibling file missing) is skipped, because the watcher reports
// that itself as `unavailable (...)` and nothing is loaded to attest.
func integrityOpenWatchObjects(setting string, embedded []byte) ([]integrity.ProgramObject, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return nil, nil
	}
	isEmbedded, path := netbpf.OpenObjectSource(setting)
	if isEmbedded {
		if len(embedded) == 0 {
			return nil, nil
		}
		return []integrity.ProgramObject{{Name: openWatchEmbeddedName, Data: embedded}}, nil
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return []integrity.ProgramObject{{Name: path, Path: path}}, nil
}

// wireFileOpenWatcherIntegrity connects a constructed file-open watcher to the
// self-measurement; a nil watcher (sentry off) leaves it unwired.
func wireFileOpenWatcherIntegrity(cs *ContainerServer, w *FileOpenWatcher) {
	if w == nil {
		return
	}
	cs.SetIntegrityOpenWatch(w.Running)
}

// SetIntegrityOpenWatch wires a live probe of whether the file-open watcher
// loaded and attached its object, so the self-measurement attests the
// openwatch object only while it is loaded. Pass FileOpenWatcher.Running.
func (s *ContainerServer) SetIntegrityOpenWatch(loaded func() bool) {
	s.integrityOpenWatch = loaded
}

// wireExecWatcherIntegrity connects a constructed exec watcher to the
// self-measurement; a nil watcher (sentry off) leaves it unwired.
func wireExecWatcherIntegrity(cs *ContainerServer, w *ExecWatcher) {
	if w == nil {
		return
	}
	cs.SetIntegrityExecWatch(w.Running)
}

// SetIntegrityExecWatch wires a live probe of whether the exec watcher loaded
// and attached its object, so the self-measurement attests the exec-watch
// object only while it is loaded. Pass ExecWatcher.Running.
func (s *ContainerServer) SetIntegrityExecWatch(loaded func() bool) {
	s.integrityExecWatch = loaded
}

// SetIntegrityConfig wires the integrity-relevant policy/config posture this
// backend folds into its signed self-measurement (#683): base domain and the
// network-policy enforcement posture. Called once from DualServer setup with
// the resolved config; either field may be empty. The map is canonicalized
// (sorted keys) before hashing, so caller ordering is irrelevant.
func (s *ContainerServer) SetIntegrityConfig(state map[string]string) {
	s.integrityConfigState = state
}

// measurementToProto maps the internal integrity measurement onto the wire type.
func measurementToProto(m integrity.Measurement) *pb.SelfMeasurement {
	out := &pb.SelfMeasurement{
		HashAlgorithm:      m.HashAlgorithm,
		BinaryDigest:       m.BinaryDigest,
		ConfigDigest:       m.ConfigDigest,
		MeasurementDigest:  m.MeasurementDigest,
		Signature:          m.Signature,
		SignatureAlgorithm: m.SignatureAlgorithm,
		TpmBacked:          m.TPMBacked,
		Signed:             m.Signed,
		SigningCertPem:     m.SigningCertPEM,
		// RFC3339Nano (not RFC3339): the signed canonical form uses nanosecond
		// precision, so the wire MUST carry the same precision or a verifier
		// reconstructing the canonical bytes computes a different digest and
		// the signature never verifies.
		MeasuredAt:    m.MeasuredAt.UTC().Format(time.RFC3339Nano),
		DaemonVersion: m.DaemonVersion,
	}
	for _, p := range m.ProgramDigests {
		out.ProgramDigests = append(out.ProgramDigests, &pb.ProgramDigest{
			Name:   p.Name,
			Digest: p.Digest,
		})
	}
	return out
}

// backendGPUsFromSystemInfo projects a SystemInfo's GPU list onto the
// BackendInfo GPU wire shape (vendor string, model name, VRAM bytes).
func backendGPUsFromSystemInfo(info *pb.SystemInfo) []*pb.BackendGPU {
	if len(info.Gpus) == 0 {
		return nil
	}
	out := make([]*pb.BackendGPU, 0, len(info.Gpus))
	for _, g := range info.Gpus {
		out = append(out, &pb.BackendGPU{
			Vendor:    g.Vendor.String(),
			ModelName: g.ModelName,
			VramBytes: g.VramBytes,
		})
	}
	return out
}

// hostLoadFromSystemInfo projects a SystemInfo's measured host sample onto
// the BackendInfo live-usage wire shape (cloud #966 — the unshipped "live
// usage" half of #547).
//
// No new measurement or transport: GetSystemInfo already carries the host's
// load averages and memory/disk figures, and ListBackends already fetches it
// for the local backend and forwards it to every healthy peer. This is the
// projection that was missing, which is why capacity and committed were
// visible while actual load was not.
//
// Returns nil — not a zero-valued HostLoad — when there is no usable sample.
// GetSystemInfo swallows a failed GetSystemResources probe and substitutes an
// empty struct, so zeros mean "the probe failed" at least as often as they
// mean "idle", and a UI that renders 0% CPU / 0 bytes used for a struggling
// host is worse than one that renders nothing. total_memory_bytes is the
// discriminator: every real host has some.
func hostLoadFromSystemInfo(info *pb.SystemInfo, sampledAt time.Time) *pb.HostLoad {
	if info == nil || info.TotalMemoryBytes <= 0 {
		return nil
	}
	return &pb.HostLoad{
		CpuLoad_1M:       info.CpuLoad_1Min,
		CpuLoad_5M:       info.CpuLoad_5Min,
		CpuLoad_15M:      info.CpuLoad_15Min,
		CpuCores:         info.TotalCpus,
		MemoryUsedBytes:  usedFromTotalAndAvailable(info.TotalMemoryBytes, info.AvailableMemoryBytes),
		MemoryTotalBytes: info.TotalMemoryBytes,
		DiskUsedBytes:    usedFromTotalAndAvailable(info.TotalDiskBytes, info.AvailableDiskBytes),
		DiskTotalBytes:   info.TotalDiskBytes,
		SampledAt:        sampledAt.UTC().Format(time.RFC3339),
	}
}

// usedFromTotalAndAvailable converts the (total, available) pair SystemInfo
// reports into the (used) figure an operator reads, clamped to [0, total].
// The clamp matters because the two numbers come from separate probes on the
// host: a skewed or partial read can make available exceed total, and a
// negative "bytes in use" rendered in a dashboard reads as a product bug
// rather than as the bad sample it is.
func usedFromTotalAndAvailable(total, available int64) int64 {
	used := total - available
	if used < 0 {
		return 0
	}
	if used > total {
		return total
	}
	return used
}

// mapGPUVendor maps a vendor string to the proto enum.
func mapGPUVendor(vendor string) pb.GPUVendor {
	v := strings.ToLower(vendor)
	switch {
	case strings.Contains(v, "nvidia"):
		return pb.GPUVendor_GPU_VENDOR_NVIDIA
	case strings.Contains(v, "amd") || strings.Contains(v, "advanced micro"):
		return pb.GPUVendor_GPU_VENDOR_AMD
	case strings.Contains(v, "intel"):
		return pb.GPUVendor_GPU_VENDOR_INTEL
	default:
		return pb.GPUVendor_GPU_VENDOR_UNSPECIFIED
	}
}

// mapGPUModel maps a model name string to the proto enum.
func mapGPUModel(model string) pb.GPUModel {
	m := strings.ToLower(model)
	switch {
	// NVIDIA Consumer
	case strings.Contains(m, "rtx 5090"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_5090
	case strings.Contains(m, "rtx 5080"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_5080
	case strings.Contains(m, "rtx 4090"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_4090
	case strings.Contains(m, "rtx 4080"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_4080
	case strings.Contains(m, "rtx 4070 ti"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_4070_TI
	case strings.Contains(m, "rtx 4070"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_4070
	case strings.Contains(m, "rtx 3090"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_3090
	case strings.Contains(m, "rtx 3080"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_RTX_3080
	// NVIDIA Datacenter
	case strings.Contains(m, "b200"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_B200
	case strings.Contains(m, "h200"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_H200
	case strings.Contains(m, "h100"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_H100
	case strings.Contains(m, "a100"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_A100
	case strings.Contains(m, "a10g"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_A10G
	case strings.Contains(m, "a10"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_A10
	case strings.Contains(m, "l40s"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_L40S
	case strings.Contains(m, "l40"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_L40
	case strings.Contains(m, "l4"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_L4
	case strings.Contains(m, "t4"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_T4
	case strings.Contains(m, "v100"):
		return pb.GPUModel_GPU_MODEL_NVIDIA_V100
	// AMD
	case strings.Contains(m, "mi300x"):
		return pb.GPUModel_GPU_MODEL_AMD_MI300X
	case strings.Contains(m, "mi250x"):
		return pb.GPUModel_GPU_MODEL_AMD_MI250X
	case strings.Contains(m, "7900 xtx"):
		return pb.GPUModel_GPU_MODEL_AMD_RX_7900_XTX
	// Intel
	case strings.Contains(m, "max 1550"):
		return pb.GPUModel_GPU_MODEL_INTEL_MAX_1550
	case strings.Contains(m, "a770"):
		return pb.GPUModel_GPU_MODEL_INTEL_ARC_A770
	default:
		return pb.GPUModel_GPU_MODEL_UNSPECIFIED
	}
}

// toProtoMetrics converts internal metrics to protobuf
func toProtoMetrics(m *incus.ContainerMetrics) *pb.ContainerMetrics {
	return &pb.ContainerMetrics{
		Name:             m.Name,
		CpuUsageSeconds:  m.CPUUsageSeconds,
		MemoryUsageBytes: m.MemoryUsageBytes,
		MemoryPeakBytes:  m.MemoryLimitBytes,
		DiskUsageBytes:   m.DiskUsageBytes,
		NetworkRxBytes:   m.NetworkRxBytes,
		NetworkTxBytes:   m.NetworkTxBytes,
		ProcessCount:     m.ProcessCount,
		CpuNrPeriods:     m.CPUNrPeriods,
		CpuNrThrottled:   m.CPUNrThrottled,
		CpuThrottledUsec: m.CPUThrottledUsec,
	}
}

// toProtoContainer converts internal container info to protobuf
func toProtoContainer(st *box.BoxStatus) *pb.Container {
	// Resolve OS type from labels
	var osTypeEnum pb.OSType
	if osLabel, ok := st.Labels[ostype.OSTypeLabelKey]; ok {
		osTypeEnum = ostype.OSTypeFromLabel(osLabel)
	}

	// Determine access type based on OS
	accessType := pb.AccessType_ACCESS_TYPE_SSH
	var rdpAddress string
	if ostype.IsWindows(osTypeEnum) {
		accessType = pb.AccessType_ACCESS_TYPE_RDP
		if st.IPAddress != "" {
			rdpAddress = fmt.Sprintf("%s:3389", st.IPAddress)
		}
	}

	pc := &pb.Container{
		Name:                st.Ref.Name,
		NetworkTenant:       st.NetworkTenant,
		NetworkTenantSource: st.NetworkTenantSource,
		Username:            st.Ref.Tenant,
		State:               st.State,
		Resources: &pb.ResourceLimits{
			Cpu:           st.Resources.CPU,
			Memory:        st.Resources.Memory,
			Disk:          st.Resources.Disk,
			StorageClass:  st.Resources.StorageClass,
			MemoryRequest: st.Resources.MemoryRequest,
			CpuRequest:    st.Resources.CPURequest,
		},
		Network: &pb.NetworkInfo{
			IpAddress: st.IPAddress,
		},
		Labels:    st.Labels,
		CreatedAt: st.CreatedAt.Unix(),
		// Read back from the box (user.containarium.podman_enabled); boxes
		// created before that key existed report true. See #2858.
		PodmanEnabled: st.PodmanEnabled,
		// Empty when no stack is recorded: K8s does not persist it, and LXC
		// boxes created before user.containarium.stack existed have none.
		Stack:                st.Stack,
		GpuDevice:            st.GPU,
		GpuDevices:           st.GPUs,
		BackendId:            st.BackendID,
		OsType:               osTypeEnum,
		Isolation:            st.Isolation,
		AccessType:           accessType,
		RdpAddress:           rdpAddress,
		MonitoringEnabled:    st.MonitoringEnabled,
		AutoSleepEnabled:     st.AutoSleepEnabled,
		IdleThresholdMinutes: st.IdleThresholdMinutes,
		Image:                st.Image,
		Held:                 st.Held,
		// Kept from the box's create (#4200), so an async creator can read
		// them once provisioning settles.
		ProvisioningWarnings: st.ProvisioningWarnings,
	}
	// TTL — populated by SetContainerTTL on the writer side. Zero value means
	// no TTL set (parser silently drops missing/unparseable keys; a corrupted
	// key shouldn't 5xx the list endpoint).
	if !st.TTLExpiresAt.IsZero() {
		pc.TtlExpiresAt = timestamppb.New(st.TTLExpiresAt)
		pc.TtlRemainingSeconds = int64(boxlifecycle.TTLRemaining(st.TTLExpiresAt, time.Now()) / time.Second)
	}
	// Two-phase reaping status (#525): stopped_at (cleared on start, so unset
	// while running) + the stopped→delete window, so a reader sees the full
	// lifecycle (#264).
	if !st.StoppedAt.IsZero() {
		pc.StoppedAt = timestamppb.New(st.StoppedAt)
	}
	// Why it last stopped (#3977): UNSPECIFIED unless stopped, UNKNOWN for a
	// stopped box the daemon did not stamp.
	pc.LastStopReason = boxlifecycle.Reported(st.State == pb.ContainerState_CONTAINER_STATE_STOPPED, st.StopReason)
	pc.DeleteAfterStoppedSeconds = st.DeleteAfterStoppedSeconds
	// Delete policy (#284): protected boxes are skipped by the ttlsweeper
	// auto-reap and `containarium prune`. Absent / any non-"protected" value
	// maps to UNSPECIFIED (the default, unprotected).
	if st.DeletePolicy == incus.DeletePolicyProtected {
		pc.DeletePolicy = pb.DeletePolicy_DELETE_POLICY_PROTECTED
	}
	// Tool-access level for platform-started runs (#2944): absent or any
	// unrecognised value reads back as UNSPECIFIED (none recorded).
	pc.ToolAccess = toolaccess.FromConfig(st.ToolAccess)
	return pc
}

// GetManager returns the container manager for reuse by other components
func (s *ContainerServer) GetManager() *container.Manager {
	return s.manager
}

// extractAuthToken extracts the JWT token from gRPC metadata.
func extractAuthToken(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	if vals := md.Get("authorization"); len(vals) > 0 {
		token := vals[0]
		if len(token) > 7 && token[:7] == "Bearer " {
			return token[7:]
		}
		return token
	}
	return ""
}

// SetPeerPool sets the peer pool for multi-backend support
func (s *ContainerServer) SetPeerPool(pool *PeerPool) {
	s.peerPool = pool
}

// SetBackupManager wires the backup core's read side in for the metrics
// export collector's backup-health series (#2294). Called once from
// DualServer setup, after NewBackupServer exists, via its Manager()
// getter — BackupServer depends on ContainerServer, not the reverse, so
// this is the only way the two ever connect.
func (s *ContainerServer) SetBackupManager(mgr *backup.Manager) {
	s.backupMgr = mgr
}

// SetStartTime wires the daemon's process start time so ListBackends can
// report the local backend's uptime. Called once from DualServer setup.
func (s *ContainerServer) SetStartTime(t time.Time) {
	s.startTime = t
}

// SetCapabilityIdentity wires the region this backend serves and its
// self-reported hardware class into the capability profile (#681). Both are
// operator-set: region from --region (falling back to the pool name) and the
// reported class from the pool name. Called once from DualServer setup; either
// may be empty.
func (s *ContainerServer) SetCapabilityIdentity(region, reportedClass string) {
	s.region = region
	s.reportedClass = reportedClass
}

// SetCPUOvercommitPolicy configures create-time CPU capacity admission (#1029
// direction 2). factor is the ceiling multiple of physical cores a host may
// commit (<= 0 disables the gate — the default); enforce=false makes an
// enabled gate advisory (log-only). Called once from DualServer setup. See
// cpu_admission.go.
func (s *ContainerServer) SetCPUOvercommitPolicy(factor float64, enforce bool) {
	s.cpuOvercommitFactor = factor
	s.cpuOvercommitEnforce = enforce
}

// SetManagedBackupKeyConfigured records whether this daemon has a managed
// backup key, for SystemInfo.managed_backup_key_configured (#3213).
func (s *ContainerServer) SetManagedBackupKeyConfigured(configured bool) {
	s.managedBackupKey = configured
}

// withBackupKeyInfo stamps the managed-backup-key report onto info.
func (s *ContainerServer) withBackupKeyInfo(info *pb.SystemInfo) {
	info.ManagedBackupKeyConfigured = s.managedBackupKey
}

// SetSSHHost wires the public SSH host clients dial to reach this daemon's
// containers (the sentinel's SSH endpoint, from --ssh-host). Stamped onto
// Container.ssh_host in the read path. Empty leaves ssh_host empty so clients
// fall back to the container IP. Called once from DualServer setup.
func (s *ContainerServer) SetSSHHost(host string) {
	s.sshHost = host
}

// sshCommandFor builds the ssh_command returned by CreateContainer from the
// reachable target — the daemon-stamped ssh_host (the sentinel this container
// belongs to) when set, falling back to the container IP only for direct /
// no-sentinel deployments. Using the private IP unconditionally produced an
// ssh_command that callers off the backend LAN (notably MCP agents) couldn't
// reach — they'd see `ssh user@10.x.x.x` and give up. See #658.
func sshCommandFor(username, sshHost, ip string) string {
	target := ip
	if sshHost != "" {
		target = sshHost
	}
	return fmt.Sprintf("ssh %s@%s", username, target)
}

// SetAutoUpdater wires the daemon's auto-updater so TriggerUpgrade can run an
// upgrade on demand (vs only on the periodic tick). DualServer calls this when
// a sentinel binary source is configured; nil leaves local TriggerUpgrade
// returning Unavailable. #354.
func (s *ContainerServer) SetAutoUpdater(u *AutoUpdater) {
	s.autoUpdater = u
}

// SetBinaryPath wires this daemon's own executable path so TriggerUpgrade's
// GitHub-direct path (req.GithubTag, #1028) can swap it in place. DualServer
// calls this unconditionally at startup, unlike SetAutoUpdater which is only
// wired when a sentinel URL is configured — the GitHub-direct path has no
// sentinel dependency. Empty leaves that path returning Unavailable.
func (s *ContainerServer) SetBinaryPath(path string) {
	s.binaryPath = path
}

// SetHealthURL wires the URL at which this daemon serves its own /health.
func (s *ContainerServer) SetHealthURL(url string) {
	s.healthURL = url
}

// SetAuditStore wires the audit store so admin-initiated operations like
// TriggerUpgrade are persisted. Nil is safe — ops are still log.Printf'd.
func (s *ContainerServer) SetAuditStore(store *audit.Store) {
	s.auditStore = store
}

// logUpgradeAudit records a TriggerUpgrade outcome. Best-effort — audit must
// never fail the call. No-op until the audit store is wired.
func (s *ContainerServer) logUpgradeAudit(ctx context.Context, subject, backendID, upgradeID, outcome, detail string) {
	if s.auditStore == nil {
		return
	}
	username := subject
	if username == "" {
		username = "_unknown"
	}
	payload, _ := json.Marshal(map[string]string{
		"upgrade_id": upgradeID,
		"backend_id": backendID,
		"outcome":    outcome,
		"detail":     detail,
	})
	if err := s.auditStore.Log(ctx, &audit.AuditEntry{
		Username:     username,
		Action:       "backend.upgrade",
		ResourceType: "backend",
		ResourceID:   backendID,
		Detail:       string(payload),
	}); err != nil {
		log.Printf("[upgrade] audit %s/%s: %v", upgradeID, outcome, err)
	}
}

// SetOTelCollectorEndpoint wires the OTLP/HTTP URL of this daemon's
// core OTel collector LXC. Stamped into containers created with
// monitoring=true. DualServer calls this after the collector
// container is provisioned (or after looking up its IP if it
// already exists). Empty string disables app-monitoring injection
// for new containers — they'll log a warning and skip stamping.
func (s *ContainerServer) SetOTelCollectorEndpoint(endpoint string) {
	s.otelCollectorEndpoint = endpoint
}

// SetCoreServices wires the CoreServices manager used by
// refreshContainerIPMap to push source-IP attribution updates into
// the collector LXC. Called from dual_server.go alongside
// SetOTelCollectorEndpoint after the collector is ensured. Separate
// setter from SetAlertManager because the alerting path is optional
// and we want OTel attribution to work even on daemons started
// without --alert-webhook-url.
func (s *ContainerServer) SetCoreServices(cs *CoreServices) {
	s.coreServices = cs
}

// SetHostAddressResolver wires the host-known box address source the source-IP
// attribution map is keyed on (#3774). Without one, no entries are pushed: the
// map never falls back to guest-reported addresses.
func (s *ContainerServer) SetHostAddressResolver(r HostAddressResolver) {
	s.hostAddr = r
}

// refreshContainerIPMap rebuilds the source-IP → container-name map
// and pushes it into the collector LXC. Best-effort: errors are
// logged but never bubbled up — a stale IP map degrades source-IP
// attribution but does not justify failing a container create/delete.
//
// Skips entirely when coreServices is nil (standalone mode) or the
// collector isn't provisioned yet. Core containers are excluded —
// their telemetry never carries app-emitted resource attributes.
func (s *ContainerServer) refreshContainerIPMap() {
	if s.coreServices == nil || s.coreServices.GetOTelCollectorIP() == "" {
		return
	}
	infos, err := s.manager.List()
	if err != nil {
		log.Printf("Warning: failed to list containers for IP map refresh: %v", err)
		return
	}
	if err := s.coreServices.WriteContainerIPMap(buildContainerIPMap(infos, s.hostAddr)); err != nil {
		log.Printf("Warning: failed to push container IP map to collector: %v", err)
	}
}

// cloudContainerIDLabel is the container label the cloud control plane stamps
// with its container UUID (ossprimary.LabelCloudContainerID on the cloud side).
// The OSS daemon is generic about labels; we read this one by its literal key
// to carry the cloud's join identity into container_ips.json.
const cloudContainerIDLabel = "cloud_container_id"

// HostAddressResolver returns a box's address as the HOST knows it (the NIC's
// static ipv4.address or the bridge's DHCP lease), given the guest-reported one
// for the DHCP cross-check. ok is false when the host knows no address (#3774).
type HostAddressResolver func(name string, guest netip.Addr) (netip.Addr, bool)

// buildContainerIPMap projects the live container list into the source-IP →
// identity map the OTel collector attributes telemetry by. The key is the
// HOST-known address: what a guest reports about itself is never trusted to
// name a box (#3774). A box with no host-known address gets no entry, so its
// telemetry is unattributed rather than attributed to whoever it claims to be.
// Pure given the resolver, so the projection is unit-tested directly. Core
// containers and IP-less boxes (not placed yet) are skipped.
func buildContainerIPMap(infos []incus.ContainerInfo, hostAddr HostAddressResolver) map[string]ContainerIPEntry {
	ipMap := make(map[string]ContainerIPEntry, len(infos))
	if hostAddr == nil {
		return ipMap
	}
	for _, c := range infos {
		if c.Role.IsCoreRole() || c.IPAddress == "" {
			continue
		}
		guest, _ := netip.ParseAddr(c.IPAddress)
		host, ok := hostAddr(c.Name, guest)
		if !ok {
			continue
		}
		ipMap[host.String()] = ContainerIPEntry{
			Name:             c.Name,
			CloudContainerID: c.Labels[cloudContainerIDLabel],
		}
	}
	return ipMap
}

// localBackendID returns this daemon's backend ID for stamping into
// OTEL_RESOURCE_ATTRIBUTES. Falls back to "local" if the peer pool
// isn't configured (single-host deployments) — that way single-host
// metrics still have a well-known label rather than an empty string,
// keeping Grafana queries simpler.
func (s *ContainerServer) localBackendID() string {
	if s.peerPool == nil {
		return "local"
	}
	if id := s.peerPool.LocalBackendID(); id != "" {
		return id
	}
	return "local"
}

// resolvePool returns the pool tag for the given backend_id. The local
// backend's pool comes from the PeerPool's --pool configuration;
// remote backends carry the tag they registered with the sentinel.
// Returns "" when the peer pool isn't configured or the backend is
// unknown.
func (s *ContainerServer) resolvePool(backendID string) string {
	if s.peerPool == nil {
		return ""
	}
	if backendID == "" || backendID == s.peerPool.LocalBackendID() {
		return s.peerPool.LocalPool()
	}
	if peer := s.peerPool.Get(backendID); peer != nil {
		return peer.Pool
	}
	return ""
}

// resolvePoolPlacement validates or assigns req.BackendId based on
// req.Pool. Called only when req.Pool is non-empty. When backend_id
// is already set, it must belong to the requested pool. When empty,
// any healthy backend in the pool (including the local one) is a
// valid placement; the first healthy candidate wins. Returns an
// error if no eligible backend can be found.
func (s *ContainerServer) resolvePoolPlacement(req *pb.CreateContainerRequest) error {
	if s.peerPool == nil {
		return fmt.Errorf("pool=%q requested but peer pool is not configured on this daemon", req.Pool)
	}

	if req.BackendId != "" {
		actual := s.resolvePool(req.BackendId)
		if actual != req.Pool {
			return fmt.Errorf("backend %q is in pool %q, not %q", req.BackendId, actual, req.Pool)
		}
		return nil
	}

	// No explicit backend_id — find a candidate in the requested pool.
	//
	// #920: the local backend used to be chosen here UNCONDITIONALLY,
	// with no health check at all — while the peer branch immediately
	// below has always required peer.Healthy via HealthyPeersInPool. That
	// asymmetry let a wedged local backend (e.g. CPU-starved incusd, #755)
	// keep silently absorbing every no-backend_id create even after it had
	// already dropped out of ListBackends' fleet view, because the two
	// call sites disagreed on what "healthy" means for the SAME backend.
	// localBackendHealthy is now the single source of truth for the local
	// backend's health, shared with ListBackends (see its local entry) —
	// if the local backend fails that check, fall through to the
	// peer-candidate path below exactly as if it weren't in the pool.
	if s.peerPool.LocalPool() == req.Pool && s.localBackendHealthy() {
		req.BackendId = s.peerPool.LocalBackendID()
		return nil
	}
	// Capacity-aware ranking (#1029 direction 2): prefer the least-committed
	// peer instead of an arbitrary (map-order) first-healthy one. Opt-in; when
	// off, or if no peer's capacity is known yet, this falls back to
	// first-healthy. See placement_ranking.go.
	if s.peerPool.CapacityRankingEnabled() {
		if pick := s.peerPool.PickLeastCommittedInPool(req.Pool); pick != nil {
			req.BackendId = pick.ID
			return nil
		}
		return fmt.Errorf("no healthy backend found in pool %q", req.Pool)
	}

	candidates := s.peerPool.HealthyPeersInPool(req.Pool)
	if len(candidates) == 0 {
		return fmt.Errorf("no healthy backend found in pool %q", req.Pool)
	}
	req.BackendId = candidates[0].ID
	return nil
}

// localBackendHealthy reports whether this daemon's own LOCAL backend is
// currently fit to receive newly scheduled work. It is the single source of
// truth shared by ListBackends (the local entry's Healthy field) and
// resolvePoolPlacement's local-backend short-circuit (#920) — previously
// ListBackends hardcoded Healthy=true for local and resolvePoolPlacement
// didn't check health at all, so both were blind to real local health. This
// skips GetSystemInfo's admin-role gate, since it is an internal call made on
// behalf of any caller's placement decision, not a fresh RPC.
//
// The verdict comes from localHealth (local_health.go, #2317): an Incus
// server-info probe whose cost does not grow with the instance count, shared
// by concurrent callers, and debounced so one slow sample on a busy host does
// not make it unplaceable. It still fails closed on a daemon that stays
// unresponsive. CONTAINARIUM_LOCAL_HEALTH_TIMEOUT tunes the per-call budget.
//
// localHealthCheckFn, when set (tests), overrides the real probe.
func (s *ContainerServer) localBackendHealthy() bool {
	if s.localHealthCheckFn != nil {
		return s.localHealthCheckFn()
	}
	if s.manager == nil {
		// No container manager wired (unit-test / non-LXC-runtime
		// construction) — nothing to probe against; treat as healthy so
		// tests that don't exercise this signal are unaffected.
		return true
	}
	s.localHealthOnce.Do(func() {
		timeout := localHealthTimeoutFromEnv()
		s.localHealthState = newLocalHealth(incusLivenessProbe(probeCeilingFactor*timeout), timeout, localHealthGrace)
	})
	return s.localHealthState.Healthy()
}

// SetRouteCleanupDeps wires the route store + proxy manager so
// DeleteContainer can cascade-clean a container's routes + TLS
// subjects. Both may be nil if the daemon was started without
// --app-hosting; the cascade will skip those steps gracefully. The store
// is the live accessor (#3331): one installed after a degraded start is
// read on the next call.
func (s *ContainerServer) SetRouteCleanupDeps(routeStore routeLister, proxyManager *app.ProxyManager) {
	s.routeStore = routeStore
	s.proxyManager = proxyManager
	if live, ok := routeStore.(*liveRouteStore); ok && live != nil {
		live.beforeSave = s.waitOldRoutesListed
	}
}

// SetPassthroughCleanupDep wires the passthrough store so DeleteContainer can
// cascade-clean a container's TCP/UDP passthrough routes (#1462), mirroring
// SetRouteCleanupDeps above. store may be nil if the daemon has no
// Postgres-backed passthrough store configured; the cascade skips gracefully.
// Safe while serving: a late install (#3333) calls it after startup.
func (s *ContainerServer) SetPassthroughCleanupDep(store network.PassthroughStore) {
	s.installPassthroughStore(context.Background(), store)
}

// SetCollaboratorManager sets the collaborator manager for handling
// collaborator operations, then removes the grants of every box deleted while
// it was pending (removeCollaboratorGrants).
func (s *ContainerServer) SetCollaboratorManager(cm *container.CollaboratorManager) {
	if cm != nil {
		cm.SetOldGrants(s.grantRemovals.busy)
	}
	s.collabSkipped.mu.Lock()
	s.collaboratorManager.Store(cm)
	var skipped []skippedGrants
	if cm != nil {
		skipped, s.collabSkipped.boxes = s.collabSkipped.boxes, nil
	}
	s.collabSkipped.mu.Unlock()
	for _, b := range skipped {
		s.dropCollaboratorGrants(cm, b.owner, "[collaborator-replay]")
		b.removed()
	}
}

// loadCollaboratorManager returns the installed collaborator manager, or nil.
func (s *ContainerServer) loadCollaboratorManager() *container.CollaboratorManager {
	return s.collaboratorManager.Load()
}

// collaboratorStoreService is the collaborator family's grpc.health.v1
// readiness entry (#3330, collaborator_store_recovery.go).
const collaboratorStoreService = "containarium.collaborators"

// errCollaboratorsNotInstalled is the collaborator RPCs' answer while the
// late install is pending.
var errCollaboratorsNotInstalled = status.Error(codes.Unavailable,
	"collaborator store is not available yet (Postgres unavailable at startup); it installs in-process once Postgres answers — readiness "+collaboratorStoreService)

// errCollaboratorsNotEnabled is the answer with no collaborator store
// configured (and no peer that has the box).
var errCollaboratorsNotEnabled = errors.New("collaborator management not enabled")

// collaboratorsMissing is the answer when no collaborator manager is
// installed: UNAVAILABLE while the late install is pending (#3330), else
// "not enabled".
func (s *ContainerServer) collaboratorsMissing() error {
	if s.collaboratorsPending.Load() {
		return errCollaboratorsNotInstalled
	}
	return errCollaboratorsNotEnabled
}

// AddCollaborator adds a collaborator to a container
// collaboratorKeysFromRequest resolves the collaborator's SSH keys from
// the request, preferring the repeated ssh_public_keys and falling back
// to the legacy single ssh_public_key for back-compat. Returns nil when
// neither is set. #369.
func collaboratorKeysFromRequest(req *pb.AddCollaboratorRequest) []string {
	if len(req.GetSshPublicKeys()) > 0 {
		return req.GetSshPublicKeys()
	}
	if req.GetSshPublicKey() != "" {
		return []string{req.GetSshPublicKey()}
	}
	return nil
}

func (s *ContainerServer) AddCollaborator(ctx context.Context, req *pb.AddCollaboratorRequest) (*pb.AddCollaboratorResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.OwnerUsername == "" {
		return nil, fmt.Errorf("owner_username is required")
	}
	if req.CollaboratorUsername == "" {
		return nil, fmt.Errorf("collaborator_username is required")
	}
	// Accept either the repeated ssh_public_keys (preferred) or the
	// legacy single ssh_public_key. #369.
	sshKeys := collaboratorKeysFromRequest(req)
	if len(sshKeys) == 0 {
		return nil, fmt.Errorf("at least one of ssh_public_keys or ssh_public_key is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.OwnerUsername); err != nil {
		return nil, err
	}

	collabMgr := s.loadCollaboratorManager()
	if collabMgr == nil {
		// No local collaborator manager — try peer
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			peer, unreachablePeers := s.peerPool.FindContainerPeer(req.OwnerUsername, authToken)
			if peer == nil && len(unreachablePeers) > 0 {
				// #1905: "collaborator management not enabled" would be a
				// false diagnosis when the real cause is an unreachable backend.
				return nil, fmt.Errorf("cannot add collaborator for %q: %d backend(s) unreachable (%q)",
					req.OwnerUsername, len(unreachablePeers), unreachablePeers[0].Reason)
			}
			if peer != nil {
				body, _ := json.Marshal(map[string]interface{}{
					"collaborator_username": req.CollaboratorUsername,
					// ssh_public_key kept for older peers; ssh_public_keys
					// carries the full set for #369-aware peers.
					"ssh_public_key":          sshKeys[0],
					"ssh_public_keys":         sshKeys,
					"grant_sudo":              req.GrantSudo,
					"grant_container_runtime": req.GrantContainerRuntime,
				})
				respBody, statusCode, fwdErr := peer.ForwardRequest("POST", fmt.Sprintf("/v1/containers/%s/collaborators", req.OwnerUsername), authToken, body)
				if fwdErr != nil {
					return nil, fmt.Errorf("failed to add collaborator on peer %s: %w", peer.ID, fwdErr)
				}
				if statusCode >= 400 {
					return nil, fmt.Errorf("peer %s returned status %d: %q", peer.ID, statusCode, string(respBody))
				}
				var peerResp struct {
					Collaborator *pb.Collaborator `json:"collaborator"`
					SshCommand   string           `json:"sshCommand"`
					Message      string           `json:"message"`
				}
				if jsonErr := json.Unmarshal(respBody, &peerResp); jsonErr == nil && peerResp.Collaborator != nil {
					return &pb.AddCollaboratorResponse{
						Message:      peerResp.Message,
						Collaborator: peerResp.Collaborator,
						SshCommand:   peerResp.SshCommand,
					}, nil
				}
				return &pb.AddCollaboratorResponse{
					Message: fmt.Sprintf("Collaborator added on backend %s", peer.ID),
				}, nil
			}
		}
		return nil, s.collaboratorsMissing()
	}

	collab, err := collabMgr.AddCollaborator(req.OwnerUsername, req.CollaboratorUsername, sshKeys, req.GrantSudo, req.GrantContainerRuntime)
	if err != nil {
		if errors.Is(err, container.ErrOldGrants) {
			return nil, status.Errorf(codes.Unavailable, "failed to add collaborator: %v", err)
		}
		return nil, fmt.Errorf("failed to add collaborator: %w", err)
	}
	s.registerCollaboratorKeys(ctx, collab.AccountName, sshKeys)

	return &pb.AddCollaboratorResponse{
		Message:      fmt.Sprintf("Collaborator %s added to %s-container", req.CollaboratorUsername, req.OwnerUsername),
		Collaborator: collaboratorToProto(collab),
		SshCommand:   collabMgr.GenerateSSHCommand(req.OwnerUsername, req.CollaboratorUsername, "jumpserver"),
	}, nil
}

// RemoveCollaborator removes a collaborator from a container
func (s *ContainerServer) RemoveCollaborator(ctx context.Context, req *pb.RemoveCollaboratorRequest) (*pb.RemoveCollaboratorResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	if req.OwnerUsername == "" {
		return nil, fmt.Errorf("owner_username is required")
	}
	if req.CollaboratorUsername == "" {
		return nil, fmt.Errorf("collaborator_username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.OwnerUsername); err != nil {
		return nil, err
	}

	collabMgr := s.loadCollaboratorManager()
	if collabMgr == nil {
		// No local collaborator manager — try peer
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			peer, unreachablePeers := s.peerPool.FindContainerPeer(req.OwnerUsername, authToken)
			if peer == nil && len(unreachablePeers) > 0 {
				// #1905: "collaborator management not enabled" would be a
				// false diagnosis when the real cause is an unreachable backend.
				return nil, fmt.Errorf("cannot remove collaborator for %q: %d backend(s) unreachable (%q)",
					req.OwnerUsername, len(unreachablePeers), unreachablePeers[0].Reason)
			}
			if peer != nil {
				_, statusCode, fwdErr := peer.ForwardRequest("DELETE", fmt.Sprintf("/v1/containers/%s/collaborators/%s", req.OwnerUsername, req.CollaboratorUsername), authToken, nil)
				if fwdErr != nil {
					return nil, fmt.Errorf("failed to remove collaborator on peer %s: %w", peer.ID, fwdErr)
				}
				if statusCode >= 400 {
					return nil, fmt.Errorf("peer %s returned status %d for remove collaborator", peer.ID, statusCode)
				}
				return &pb.RemoveCollaboratorResponse{
					Message: fmt.Sprintf("Collaborator %s removed on backend %s", req.CollaboratorUsername, peer.ID),
				}, nil
			}
		}
		return nil, s.collaboratorsMissing()
	}

	if err := collabMgr.RemoveCollaborator(req.OwnerUsername, req.CollaboratorUsername); err != nil {
		return nil, fmt.Errorf("failed to remove collaborator: %w", err)
	}

	return &pb.RemoveCollaboratorResponse{
		Message: fmt.Sprintf("Collaborator %s removed from %s-container", req.CollaboratorUsername, req.OwnerUsername),
	}, nil
}

// ListCollaborators lists all collaborators for a container
func (s *ContainerServer) ListCollaborators(ctx context.Context, req *pb.ListCollaboratorsRequest) (*pb.ListCollaboratorsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if req.OwnerUsername == "" {
		return nil, fmt.Errorf("owner_username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.OwnerUsername); err != nil {
		return nil, err
	}

	collabMgr := s.loadCollaboratorManager()
	if collabMgr == nil {
		// No local collaborator manager — try peer
		if s.peerPool != nil {
			authToken := extractAuthToken(ctx)
			peer, unreachablePeers := s.peerPool.FindContainerPeer(req.OwnerUsername, authToken)
			if peer == nil && len(unreachablePeers) > 0 {
				// #1905: "collaborator management not enabled" would be a
				// false diagnosis when the real cause is an unreachable backend.
				return nil, fmt.Errorf("cannot list collaborators for %q: %d backend(s) unreachable (%q)",
					req.OwnerUsername, len(unreachablePeers), unreachablePeers[0].Reason)
			}
			if peer != nil {
				respBody, statusCode, fwdErr := peer.ForwardRequest("GET", fmt.Sprintf("/v1/containers/%s/collaborators", req.OwnerUsername), authToken, nil)
				if fwdErr != nil {
					return nil, fmt.Errorf("failed to list collaborators on peer %s: %w", peer.ID, fwdErr)
				}
				if statusCode >= 400 {
					return nil, fmt.Errorf("peer %s returned status %d for list collaborators", peer.ID, statusCode)
				}
				var peerResp pb.ListCollaboratorsResponse
				if jsonErr := json.Unmarshal(respBody, &peerResp); jsonErr == nil {
					return &peerResp, nil
				}
				return &pb.ListCollaboratorsResponse{}, nil
			}
		}
		return nil, s.collaboratorsMissing()
	}

	collaborators, err := collabMgr.ListCollaborators(req.OwnerUsername)
	if err != nil {
		return nil, fmt.Errorf("failed to list collaborators: %w", err)
	}

	var protoCollaborators []*pb.Collaborator
	for _, c := range collaborators {
		protoCollaborators = append(protoCollaborators, collaboratorToProto(c))
	}

	return &pb.ListCollaboratorsResponse{
		Collaborators: protoCollaborators,
		TotalCount:    safecast.I32(len(protoCollaborators)),
	}, nil
}

// SetMonitoringURLs sets the VictoriaMetrics and Grafana URLs for the monitoring info endpoint
func (s *ContainerServer) SetMonitoringURLs(victoriaMetricsURL, grafanaURL string) {
	s.victoriaMetricsURL = victoriaMetricsURL
	s.grafanaURL = grafanaURL
}

// GetMonitoringInfo returns monitoring configuration (Grafana/VictoriaMetrics URLs)
func (s *ContainerServer) GetMonitoringInfo(ctx context.Context, req *pb.GetMonitoringInfoRequest) (*pb.GetMonitoringInfoResponse, error) {
	// Discloses the Grafana/VictoriaMetrics endpoints and whether monitoring is
	// on — reconnaissance value, so it needs some read authority (#1718).
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	return &pb.GetMonitoringInfoResponse{
		Enabled:            s.victoriaMetricsURL != "",
		GrafanaUrl:         s.grafanaURL,
		VictoriaMetricsUrl: s.victoriaMetricsURL,
	}, nil
}

// SetGuacamoleClient sets the Guacamole client for Windows VM RDP registration.
func (s *ContainerServer) SetGuacamoleClient(client *guacamole.Client, adminUser, adminPass string) {
	s.guacamoleClient = client
	s.guacamoleUser = adminUser
	s.guacamolePass = adminPass
}

// registerGuacamoleConnection registers a Windows VM's RDP connection in Guacamole.
// Returns the connection ID, or "" if Guacamole is not configured.
func (s *ContainerServer) registerGuacamoleConnection(containerName, hostname, rdpUser, rdpPassword string) string {
	if s.guacamoleClient == nil {
		return ""
	}

	token, err := s.guacamoleClient.Authenticate(s.guacamoleUser, s.guacamolePass)
	if err != nil {
		log.Printf("Warning: Guacamole auth failed, skipping RDP registration: %v", err)
		return ""
	}

	connID, err := s.guacamoleClient.CreateConnection(token, guacamole.ConnectionConfig{
		Name:     containerName,
		Hostname: hostname,
		Port:     "3389",
		Username: rdpUser,
		Password: rdpPassword,
	})
	if err != nil {
		log.Printf("Warning: Failed to register Guacamole connection for %q: %v", containerName, err)
		return ""
	}

	log.Printf("Guacamole RDP connection registered for %q (id=%s)", containerName, connID)
	return connID
}

// deregisterGuacamoleConnection removes a Windows VM's RDP connection from Guacamole.
func (s *ContainerServer) deregisterGuacamoleConnection(username string) {
	if s.guacamoleClient == nil {
		return
	}

	// Look up the connection ID from container labels
	info, err := s.boxes().Get(context.Background(), box.BoxRef{Tenant: username})
	if err != nil || info == nil {
		return
	}

	connID, ok := info.Labels[container.GuacamoleConnectionIDLabelKey]
	if !ok || connID == "" {
		return
	}

	token, err := s.guacamoleClient.Authenticate(s.guacamoleUser, s.guacamolePass)
	if err != nil {
		log.Printf("Warning: Guacamole auth failed during deregistration: %v", err)
		return
	}

	// The stored ID is only a hint. Remove the connection only if Guacamole
	// says it is the one registered for this box.
	name, err := s.guacamoleClient.ConnectionName(token, connID)
	if err != nil {
		log.Printf("Warning: Leaving Guacamole connection %q in place: %v", connID, err)
		return
	}
	if name != info.Ref.Name {
		log.Printf("Warning: Leaving Guacamole connection %s in place: it is not named for %q", connID, info.Ref.Name)
		return
	}

	if err := s.guacamoleClient.DeleteConnection(token, connID); err != nil {
		log.Printf("Warning: Failed to deregister Guacamole connection %s: %v", connID, err)
		return
	}

	log.Printf("Guacamole RDP connection removed for %q (id=%s)", username, connID)
}

// boxHeld reports whether a box on this backend is under an operator hold.
func (s *ContainerServer) boxHeld(username string) bool {
	if s.manager == nil {
		return false
	}
	info, err := s.manager.Get(username)
	return err == nil && info != nil && info.Held
}

// ReconcileHolds runs once at daemon start (#3721). The hold lives on the
// instance, so it is still there after a daemon or host restart; this pass
// only makes it visible in the daemon log and turns boot.autostart off again
// where an interrupted hold left it on. It never starts, stops or releases a
// box: a held box found running (started outside the daemon) is reported and
// left for the operator.
func (s *ContainerServer) ReconcileHolds() {
	if s.manager == nil {
		return
	}
	held, err := s.manager.ReassertHolds()
	if err != nil {
		log.Printf("[hold] WARNING: startup reconciliation incomplete: %v", err)
	}
	for _, c := range held {
		username := strings.TrimSuffix(c.Name, "-container")
		log.Printf("[hold] box=%q is held (state=%s); it stays stopped until an explicit start", username, c.State)
		if c.State == "Running" {
			log.Printf("[hold] WARNING: box=%q is held but running; it was not started by the daemon and is left as it is", username)
		}
	}
}

// SetBoxStartedHook registers a callback run, in its own goroutine, after a
// box is started by StartContainer on this daemon (#3762). Startup wiring
// only.
func (s *ContainerServer) SetBoxStartedHook(fn func(username string)) { s.boxStarted = fn }
