package threatdetect

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// RuleContext is what a Rule needs to evaluate flows/deny events, without
// talking to Incus or the DB directly — this is what keeps rules pure and
// table-testable, and lets the engine recover a panicking rule without
// touching shared state.
type RuleContext struct {
	// TenantForIP resolves a container IP to its owning tenant id, backed by
	// the network-policy enforcer's ip_tenant cache (refreshed every 10s
	// reconcile — see NetworkPolicyEnforcer.TenantForIP). ok is false for an
	// unrecognized IP; a rule must never guess at an unknown IP's tenant.
	TenantForIP func(ip netip.Addr) (tenantID string, ok bool)
	// ContainerForIP resolves a container IP to the container's name. A
	// tenant is an org and can own several boxes, so a flow-based rule uses
	// this to name the box and to keep two boxes' findings apart. Optional:
	// nil, or ok == false, means the box is unknown and the rule falls back to
	// tenant-level attribution. Never guess a name for an unknown IP.
	ContainerForIP func(ip netip.Addr) (name string, ok bool)
	// Now is injected so time-window rules (deny-burst) are testable with a
	// fake clock instead of wall time.
	Now func() time.Time
	// MiningThresholds returns the operator-tuned mining-behavior thresholds
	// (#2635), read from the daemon config store by the caller. nil means
	// DefaultMiningThresholds.
	MiningThresholds func() MiningThresholds
	// HashExec asks the host to hash the exec'd binary (/proc/<pid>/exe)
	// off the engine's exec path and redeliver ev through OnExec with
	// SHA256 set (#2638). Best effort: the process may be gone, and a full
	// queue drops the request. nil when no hasher is wired.
	HashExec func(ev ExecEvent)
}

// CPUSample is one container's CPU usage over one metrics-collector tick
// (#2635), derived from the collector's cumulative CPUUsageSeconds. IP is
// the container's address, which joins the sample to the flow records whose
// source it is.
type CPUSample struct {
	Container string
	IP        netip.Addr
	// Cores is the mean number of busy cores over the tick (1.0 = one core).
	Cores float64
	// LimitCores is the box's limits.cpu in cores; 0 when unlimited.
	LimitCores float64
	At         time.Time
}

// CPUConsumer is an optional interface a Rule implements to receive CPU
// samples. The engine type-asserts on Register, so rules that do not need
// CPU stay unchanged.
type CPUConsumer interface {
	OnCPU(ctx RuleContext, samples []CPUSample) []RawFinding
}

// ExecEvent is one process exec inside a tenant container, as the host-side
// exec telemetry (#2637) delivers it: the kernel record decoded and
// attributed to its container by the server's ExecWatcher. PID and PPID are
// host-namespace ids. Argv is the argument vector, capped at 512 bytes by
// the kernel program and never containing the environment. SHA256 is
// empty on the first delivery; a rule that needs it asks the watcher to hash
// /proc/<pid>/exe and gets a second OnExec with it filled (#2638).
// StartTime is the watcher's boot-clock stamp at decode, in /proc/<pid>/stat
// field 22 units: an upper bound for the process's start time, 0 when the
// clock could not be read (#2765).
type ExecEvent struct {
	Container string
	TenantID  string
	At        time.Time
	PID       uint32
	StartTime ProcStartTicks
	PPID      uint32
	UID       uint32
	Comm      string
	Filename  string
	// Argv is the real argument vector (netbpf.ExecEvent.Argv, split on
	// NUL), so an argument holding spaces stays one argument: argv markers
	// match argument boundaries, not the joined line (#2768).
	Argv          []string
	ArgvTruncated bool
	SHA256        string
}

// ArgvString joins Argv with single spaces: the display form the finding
// evidence, logs and the CLI carry.
func (e ExecEvent) ArgvString() string { return strings.Join(e.Argv, " ") }

// FileOpenEvent is one attributed sensitive-file open (#3906, #3914): the
// host-side file-open telemetry's record, with the container and tenant the
// daemon resolved from the cgroup. Name and Parent are the file's basename and
// its parent directory NAME, never a path; Comm is the opener's task name,
// which the opening process can set for itself.
type FileOpenEvent struct {
	Container string
	TenantID  string
	At        time.Time
	PID       uint32
	UID       uint32
	Comm      string
	Name      string
	Parent    string
	// Access is "read", "write" or "read-write" (netbpf.OpenAccess.String).
	Access string
}

// FilePolicyEvent is one attributed operation that matched a box's file policy
// (#4014): the kernel's decision, with the container and tenant the daemon
// resolved from the cgroup. PolicyPath is the entry's own path (what the
// operator listed); Comm is the caller's task name, which the caller sets.
type FilePolicyEvent struct {
	Container  string
	TenantID   string
	At         time.Time
	PID        uint32
	Comm       string
	PolicyPath string
	// Op is "open" or "exec"; Decision is "denied" or "logged".
	Op       string
	Decision string
}

// FilePolicyConsumer is an optional interface a Rule implements to receive
// file-policy matches (#4014), the file-policy twin of FileOpenConsumer.
type FilePolicyConsumer interface {
	OnFilePolicy(ctx RuleContext, ev FilePolicyEvent) []RawFinding
}

// FileOpenConsumer is an optional interface a Rule implements to receive
// sensitive-file opens (#3914), the file-open twin of ExecConsumer.
type FileOpenConsumer interface {
	OnFileOpen(ctx RuleContext, ev FileOpenEvent) []RawFinding
}

// ExecConsumer is an optional interface a Rule implements to receive exec
// events (#2637), the exec twin of CPUConsumer: type-asserted on Register,
// fanned out by OnExec with the same per-rule panic recovery.
type ExecConsumer interface {
	OnExec(ctx RuleContext, ev ExecEvent) []RawFinding
}

// RawFinding is what a Rule returns when it fires: enough to build a
// Finding, without the store/lifecycle fields (id, state, count, first/last
// seen) that belong to the engine and the store.
type RawFinding struct {
	Rule      pb.ThreatRuleId
	Severity  pb.ThreatSeverity
	TenantID  string
	Container string
	// Subject is the dedupe scope within (Rule, TenantID) — see the
	// security_findings_open_dedupe index.
	Subject  string
	Evidence Evidence
}

// Rule is one detection rule. Implementations must be pure — no Incus calls,
// no DB access, RuleContext supplies everything needed — which is what keeps
// them table-testable and lets a panicking rule be recovered without
// corrupting shared state.
type Rule interface {
	ID() pb.ThreatRuleId
	OnFlows(ctx RuleContext, flows []netbpf.FlowRecord) []RawFinding
	OnDeny(ctx RuleContext, ev netbpf.DenyEvent) []RawFinding
	// Sweep drives time-window rules (deny-burst) that fire on elapsed time
	// rather than a new signal. Rules with no window state return nil.
	Sweep(ctx RuleContext, now time.Time) []RawFinding
}

// FindingSink is what the engine needs from a finding store: an upsert that
// dedupes an open (rule, tenant, subject) into one row instead of creating a
// duplicate or re-alerting on every repeat. *FindingStore (Postgres) and
// *MemFindingStore (degraded, no Postgres) both satisfy it.
type FindingSink interface {
	Upsert(ctx context.Context, f *Finding) (*Finding, error)
}

// FindingReader is what ThreatDetectionServer's ListFindings/ResolveFinding
// (#1643) need from a finding store — read/lifecycle operations, distinct
// from FindingSink's write path so the two stores' Get/List/Resolve
// implementations (identical contract, Postgres vs. bounded in-memory ring)
// both satisfy it without the engine's hot-path callers depending on it.
type FindingReader interface {
	Get(ctx context.Context, id int64) (*Finding, error)
	List(ctx context.Context, filter ListFilter) ([]*Finding, error)
	Resolve(ctx context.Context, id int64) (*Finding, error)
}

// ruleHealth tracks one rule's panic-recovery state for GetSentryStatus. A
// rule starts healthy; a recovered panic flips it unhealthy until the
// process restarts (there's no auto-recovery — an operator should notice and
// fix the rule, not have the dashboard quietly go green again).
type ruleHealth struct {
	healthy     bool
	lastError   string
	lastErrorAt time.Time
}

// RuleStatusInfo mirrors pb.RuleStatus as a plain Go struct so the engine
// stays independent of the wire type; the gRPC server converts.
type RuleStatusInfo struct {
	Rule        pb.ThreatRuleId
	Healthy     bool
	LastError   string
	LastErrorAt time.Time
}

// Engine fans eBPF flow/deny signals out to registered rules and upserts
// their findings into the sink. See
// docs/architecture/continuous-threat-detection.md. Requires the eBPF object
// loaded (wired via the enforcer's SetFlowHook/SetDenyHook) but NOT
// CONTAINARIUM_NETWORK_POLICY_ENFORCE — it works in observation mode.
type Engine struct {
	sink      FindingSink
	backendID string
	degraded  bool // true when sink has no Postgres-backed persistence

	ruleCtx RuleContext

	mu              sync.Mutex
	rules           []Rule
	cpuRules        []CPUConsumer
	execRules       []ExecConsumer
	fileOpenRules   []FileOpenConsumer
	filePolicyRules []FilePolicyConsumer
	health          map[pb.ThreatRuleId]*ruleHealth
}

// NewEngine builds a detection engine over sink. backendID is stamped onto
// every finding this engine writes. degraded marks the sink as
// non-persistent (no Postgres), surfaced via Status(). tenantForIP resolves
// a flow endpoint's IP to its owning tenant; nil disables resolution (every
// rule sees !ok). now defaults to time.Now.
func NewEngine(sink FindingSink, backendID string, degraded bool, tenantForIP func(netip.Addr) (string, bool), now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	if tenantForIP == nil {
		tenantForIP = func(netip.Addr) (string, bool) { return "", false }
	}
	return &Engine{
		sink:      sink,
		backendID: backendID,
		degraded:  degraded,
		ruleCtx:   RuleContext{TenantForIP: tenantForIP, Now: now},
		health:    make(map[pb.ThreatRuleId]*ruleHealth),
	}
}

// SetBackendID updates the backend id stamped onto every finding this
// engine writes from here on. The daemon's local backend id isn't known at
// construction time (it's resolved once the peer pool starts in Start()),
// so this is called after the fact — same lifecycle SecurityServer.SetPeerPool
// and friends follow for the same reason.
func (e *Engine) SetBackendID(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.backendID = id
}

// Register adds a rule to the registry. Not safe to call concurrently with
// OnFlows/OnDeny/Sweep — register every rule before wiring the engine's
// hooks onto the enforcer and starting the sweep ticker.
func (e *Engine) Register(r Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, r)
	if c, ok := r.(CPUConsumer); ok {
		e.cpuRules = append(e.cpuRules, c)
	}
	if c, ok := r.(ExecConsumer); ok {
		e.execRules = append(e.execRules, c)
	}
	if c, ok := r.(FileOpenConsumer); ok {
		e.fileOpenRules = append(e.fileOpenRules, c)
	}
	if c, ok := r.(FilePolicyConsumer); ok {
		e.filePolicyRules = append(e.filePolicyRules, c)
	}
	e.health[r.ID()] = &ruleHealth{healthy: true}
}

// SetContainerForIP wires RuleContext.ContainerForIP. Like Register, call it
// before wiring hooks.
func (e *Engine) SetContainerForIP(fn func(ip netip.Addr) (string, bool)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ruleCtx.ContainerForIP = fn
}

// SetMiningThresholds wires the source of the mining-behavior thresholds
// into every rule's RuleContext. Like Register, call it before wiring hooks.
func (e *Engine) SetMiningThresholds(fn func() MiningThresholds) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ruleCtx.MiningThresholds = fn
}

// SetExecHasher wires RuleContext.HashExec (#2638). Like Register, call it
// before wiring hooks.
func (e *Engine) SetExecHasher(fn func(ExecEvent)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ruleCtx.HashExec = fn
}

// OnCPU is the metrics collector's CPU hook (via the server's CPUSampler):
// fan the samples out to every rule implementing CPUConsumer, with the same
// panic recovery as the flow and deny paths.
func (e *Engine) OnCPU(samples []CPUSample) {
	e.mu.Lock()
	rules := append([]CPUConsumer(nil), e.cpuRules...)
	e.mu.Unlock()
	for _, r := range rules {
		e.upsertAll(e.evalCPU(r, samples))
	}
}

func (e *Engine) evalCPU(r CPUConsumer, samples []CPUSample) (out []RawFinding) {
	id := pb.ThreatRuleId_THREAT_RULE_ID_UNSPECIFIED
	if rule, ok := r.(Rule); ok {
		id = rule.ID()
	}
	defer e.recoverRule(id)
	return r.OnCPU(e.ruleCtx, samples)
}

// OnExec is the ExecWatcher's hook (#2637): fan one attributed exec event
// out to every rule implementing ExecConsumer, with the same panic recovery
// as the other paths. Runs synchronously on the ring consumer goroutine, so
// a rule must stay cheap here (name/argv matching); anything slower belongs
// off this path.
func (e *Engine) OnExec(ev ExecEvent) {
	e.mu.Lock()
	rules := append([]ExecConsumer(nil), e.execRules...)
	e.mu.Unlock()
	for _, r := range rules {
		e.upsertAll(e.evalExec(r, ev))
	}
}

// OnFileOpen is the FileOpenWatcher's hook (#3914): fan one attributed
// sensitive-file open out to every rule implementing FileOpenConsumer, with
// the same panic recovery as the other paths. Called off the watcher's lock
// (a finding upsert can reach the database).
func (e *Engine) OnFileOpen(ev FileOpenEvent) {
	e.mu.Lock()
	rules := append([]FileOpenConsumer(nil), e.fileOpenRules...)
	e.mu.Unlock()
	for _, r := range rules {
		e.upsertAll(e.evalFileOpen(r, ev))
	}
}

func (e *Engine) evalFileOpen(r FileOpenConsumer, ev FileOpenEvent) (out []RawFinding) {
	id := pb.ThreatRuleId_THREAT_RULE_ID_UNSPECIFIED
	if rule, ok := r.(Rule); ok {
		id = rule.ID()
	}
	defer e.recoverRule(id)
	return r.OnFileOpen(e.ruleCtx, ev)
}

// OnFilePolicy is the file-policy event hub's hook (#4014): fan one attributed
// match out to every rule implementing FilePolicyConsumer, with the same panic
// recovery as the other paths. Called off the hub's lock (a finding upsert can
// reach the database).
func (e *Engine) OnFilePolicy(ev FilePolicyEvent) {
	e.mu.Lock()
	rules := append([]FilePolicyConsumer(nil), e.filePolicyRules...)
	e.mu.Unlock()
	for _, r := range rules {
		e.upsertAll(e.evalFilePolicy(r, ev))
	}
}

func (e *Engine) evalFilePolicy(r FilePolicyConsumer, ev FilePolicyEvent) (out []RawFinding) {
	id := pb.ThreatRuleId_THREAT_RULE_ID_UNSPECIFIED
	if rule, ok := r.(Rule); ok {
		id = rule.ID()
	}
	defer e.recoverRule(id)
	return r.OnFilePolicy(e.ruleCtx, ev)
}

// RedeliverExec hands ev to the one exec rule with id only — the exec
// hasher's path (#2638): a hashed event is a second delivery of an exec
// every consumer has already seen, so it must not fan out again.
func (e *Engine) RedeliverExec(id pb.ThreatRuleId, ev ExecEvent) {
	e.mu.Lock()
	var target ExecConsumer
	for _, c := range e.execRules {
		if r, ok := c.(Rule); ok && r.ID() == id {
			target = c
			break
		}
	}
	e.mu.Unlock()
	if target != nil {
		e.upsertAll(e.evalExec(target, ev))
	}
}

func (e *Engine) evalExec(r ExecConsumer, ev ExecEvent) (out []RawFinding) {
	id := pb.ThreatRuleId_THREAT_RULE_ID_UNSPECIFIED
	if rule, ok := r.(Rule); ok {
		id = rule.ID()
	}
	defer e.recoverRule(id)
	return r.OnExec(e.ruleCtx, ev)
}

// OnFlows is the enforcer's flow-poll hook (SetFlowHook): fan the batch out
// to every registered rule and upsert whatever findings come back. A
// panicking rule is recovered and marked unhealthy; the rest of the batch
// and every other rule are unaffected. Runs synchronously inside the
// enforcer's 15s flow-poll tick, so worst-case detection latency is one poll
// interval — well inside the 60s budget.
func (e *Engine) OnFlows(flows []netbpf.FlowRecord) {
	for _, r := range e.snapshotRules() {
		e.upsertAll(e.evalFlows(r, flows))
	}
}

// OnDeny is the enforcer's deny-event hook (SetDenyHook).
func (e *Engine) OnDeny(ev netbpf.DenyEvent) {
	for _, r := range e.snapshotRules() {
		e.upsertAll(e.evalDeny(r, ev))
	}
}

// Sweep drives every registered rule's time-window logic. Call on a fixed
// tick (design doc: 30s) — independent of flow/deny traffic, so a
// window-only rule (deny-burst) still resolves even during a quiet period.
func (e *Engine) Sweep(now time.Time) {
	for _, r := range e.snapshotRules() {
		e.upsertAll(e.evalSweep(r, now))
	}
}

func (e *Engine) snapshotRules() []Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Rule(nil), e.rules...)
}

func (e *Engine) getBackendID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.backendID
}

func (e *Engine) evalFlows(r Rule, flows []netbpf.FlowRecord) (out []RawFinding) {
	defer e.recoverRule(r.ID())
	return r.OnFlows(e.ruleCtx, flows)
}

func (e *Engine) evalDeny(r Rule, ev netbpf.DenyEvent) (out []RawFinding) {
	defer e.recoverRule(r.ID())
	return r.OnDeny(e.ruleCtx, ev)
}

func (e *Engine) evalSweep(r Rule, now time.Time) (out []RawFinding) {
	defer e.recoverRule(r.ID())
	return r.Sweep(e.ruleCtx, now)
}

// recoverRule is deferred around every rule call: a panic is contained to
// that one rule (marked unhealthy, visible via Status) rather than taking
// down the engine or the enforcer goroutine it's hooked into.
func (e *Engine) recoverRule(id pb.ThreatRuleId) {
	if p := recover(); p != nil {
		e.markUnhealthy(id, fmt.Errorf("panic: %v", p))
	}
}

func (e *Engine) markUnhealthy(id pb.ThreatRuleId, err error) {
	log.Printf("[threatdetect] rule %s recovered from error: %v", id, err)
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.health[id]
	if h == nil {
		h = &ruleHealth{}
		e.health[id] = h
	}
	h.healthy = false
	h.lastError = err.Error()
	h.lastErrorAt = e.ruleCtx.Now()
}

// upsertAll writes every RawFinding a rule returned to the sink. Deliberately
// outside the recover()-guarded eval* methods: a sink failure (e.g. a dead
// DB) is the store's problem, not the rule's, so it surfaces as a log line
// rather than flipping the rule's health.
func (e *Engine) upsertAll(findings []RawFinding) {
	if len(findings) == 0 {
		return
	}
	ctx := context.Background()
	backendID := e.getBackendID()
	for _, rf := range findings {
		f := &Finding{
			Rule:      rf.Rule,
			Severity:  rf.Severity,
			TenantID:  rf.TenantID,
			Container: rf.Container,
			BackendID: backendID,
			Subject:   rf.Subject,
			Evidence:  rf.Evidence,
		}
		if _, err := e.sink.Upsert(ctx, f); err != nil {
			log.Printf("[threatdetect] upsert finding (rule=%s tenant=%s subject=%s): %v", rf.Rule, rf.TenantID, rf.Subject, err)
		}
	}
}

// Status reports the engine's degraded state and every registered rule's
// health, for GetSentryStatus.
func (e *Engine) Status() (degraded bool, rules []RuleStatusInfo) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]RuleStatusInfo, 0, len(e.rules))
	for _, r := range e.rules {
		info := RuleStatusInfo{Rule: r.ID(), Healthy: true}
		if h := e.health[r.ID()]; h != nil {
			info.Healthy = h.healthy
			info.LastError = h.lastError
			info.LastErrorAt = h.lastErrorAt
		}
		out = append(out, info)
	}
	return e.degraded, out
}
