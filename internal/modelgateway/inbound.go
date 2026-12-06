package modelgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrailpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Inbound guardrail enforcement (#2367 slice B2;
// docs/architecture/guardrail-inbound-and-server-policy.md, "Enforcement in
// the gateway"). A model response is scanned when the server policy has at
// least one BLOCK rule for an inbound kind; otherwise the gateway behaves
// exactly as it did before this file existed. In scanned mode the whole
// response is held inside ModifyResponse, scanned once, and then either
// replayed unchanged or replaced by a typed error. Every failure to scan
// (engine down, unsupported kind, coverage gap, compressed or unrecognised
// body, held message over the byte limit) blocks: there is no fail-open
// switch, and the break-glass is an admin clearing the inbound rules.

const (
	// DefaultInboundHoldLimit bounds the held response. Past it the buffer
	// is discarded and the response blocked, so one long or hostile
	// response cannot pin memory per request.
	DefaultInboundHoldLimit = 8 << 20
	// maxBaselineScans bounds the log-mode baseline scans in flight; each
	// holds a copy of one response (up to the hold limit).
	maxBaselineScans = 8

	// DefaultInboundScanTimeout bounds one engine round trip.
	DefaultInboundScanTimeout = 15 * time.Second
	// DefaultInboundPolicyTTL is how long a successful policy read is reused
	// (#2454). A negative Config.InboundPolicyTTL reads on every call.
	DefaultInboundPolicyTTL = 5 * time.Second
	// DefaultInboundAuditQueue bounds the audit entries waiting for the sink.
	// A full queue drops the newest entry and counts it: audit delivery is
	// best-effort by design, because a block is never conditional on it.
	DefaultInboundAuditQueue = 256
	// DefaultInboundAuditTimeout bounds one audit write. It is separate from
	// (and much shorter than) the engine scan timeout: the write happens off
	// the request path, but a wedged sink must not stall the worker forever.
	DefaultInboundAuditTimeout = 3 * time.Second
	// InboundBlockType is the "type" of the error body a blocked response
	// receives, so a client can tell a guardrail block from an upstream error.
	InboundBlockType = "guardrail_inbound_block"
)

// InboundAuditSink receives one entry per blocked response, and one per
// baseline detection (RecordInboundDetection, #2736). Kept an
// interface so the gateway has no dependency on internal/audit; the daemon
// adapts it onto audit.Store.Log. A failing sink never un-blocks a response,
// and it is never called on the request path: entries go through a bounded
// queue to one worker (see inbound.enqueueAudit), so a slow or down store
// cannot delay a block or a refusal.
type InboundAuditSink interface {
	RecordInboundBlock(ctx context.Context, b InboundBlock) error
	RecordInboundDetection(ctx context.Context, d InboundDetection) error
}

// InboundDetection is the audit record of one kind of finding the engine
// reported in one response while no admin policy exists (#2736, #3955):
// attribution, the engine's own id and version, the kind and action, and the
// finding count. Never the matched text.
type InboundDetection struct {
	Tenant, SkillID, Provider, Model string
	EngineID, EngineVersion          string
	Kind                             pb.GuardrailKind
	Action                           guardrail.BaselineAction
	Matches                          int
}

// InboundBlock is the audit record of one block: attribution, the typed
// reason, kinds and counts. Never the flagged text, never the response body.
type InboundBlock struct {
	Tenant, SkillID, Provider, Model string
	Reason                           guardrail.InboundReason
	Kinds                            []pb.GuardrailKind
	Findings                         int
	EngineID                         string
	EngineVersion                    string
	PolicyRevision                   int64
}

// InboundBlockBody is the error body a blocked response carries.
type InboundBlockBody struct {
	Error InboundBlockError `json:"error"`
}

// InboundBlockError names the block; kinds are the enum names without the
// GUARDRAIL_KIND_ prefix. No field carries response text.
type InboundBlockError struct {
	Type    string   `json:"type"`
	Reason  string   `json:"reason"`
	Kinds   []string `json:"kinds,omitempty"`
	Message string   `json:"message"`
}

// InboundStatus is the readout on /__gateway/status and the input a
// `code run` derives its scan status from.
type InboundStatus struct {
	// PolicySource is whether a policy provider is wired at all. False is
	// the standalone gateway: scanning is unavailable, visibly.
	PolicySource bool `json:"policy_source"`
	// Ready is false only while a wired provider has never answered (cold
	// start); the gateway refuses model calls until it has.
	Ready bool `json:"ready"`
	// Scanning is whether the last known policy has an inbound BLOCK rule.
	Scanning       bool  `json:"scanning"`
	PolicyRevision int64 `json:"policy_revision"`
	// AuditQueued is the audit entries waiting for the sink; AuditDropped
	// those discarded because the queue was full; AuditFailed those the sink
	// rejected or timed out on. A block is never conditional on any of them.
	AuditQueued  int    `json:"audit_queued"`
	AuditDropped uint64 `json:"audit_dropped"`
	AuditFailed  uint64 `json:"audit_failed"`
	// UpstreamErrors counts non-2xx responses with an unrecognised content
	// type (a rate limit, a load-balancer page) passed through unchanged.
	// They are not model output and are not counted as blocks.
	UpstreamErrors uint64 `json:"upstream_errors"`
	// HoldSeconds and HoldBytes are histograms over every held response:
	// how long the gateway waited for the upstream to finish, and how much
	// it held. Compare them with the ceilings in the design doc before
	// turning a BLOCK rule on.
	HoldSeconds Histogram `json:"hold_seconds"`
	HoldBytes   Histogram `json:"hold_bytes"`
	// PolicyReads counts reads of the policy provider, to show the cache.
	PolicyReads   uint64            `json:"policy_reads"`
	Blocked       map[string]uint64 `json:"blocked"`         // by reason
	BlockedByKind map[string]uint64 `json:"blocked_by_kind"` // by finding kind
	// BaselineDetections counts the engine's baseline findings by kind while
	// no admin policy exists (#2736, #3955); BaselineUnscanned counts
	// responses the baseline could not scan (no engine configured, over the
	// buffer limit, encoded, the engine failed, or too many scans in flight).
	// Log-only: neither ever blocks.
	BaselineDetections map[string]uint64 `json:"baseline_detections"`
	BaselineUnscanned  uint64            `json:"baseline_unscanned"`
	// BaselineEngine is whether an inbound engine is configured for the
	// baseline to scan through. False means the baseline scans nothing.
	BaselineEngine bool `json:"baseline_engine"`
	// BaselineMode is the last known stored baseline mode, "log" or "block"
	// (#2738). It applies only while no admin policy is configured; in
	// "block" a detection blocks and is counted under Blocked as well.
	BaselineMode string `json:"baseline_mode"`
}

// inboundMode is what one request runs under, resolved from the policy.
type inboundMode struct {
	scan bool
	// baseline is set when the store answered "not configured". In LOG mode
	// the response is teed to the client and scanned at its end (#2736); with
	// baselineBlock (BLOCK mode, #2738) scan is set too, and the response
	// takes the hold-and-block path, scanned by the engine under the baseline policy.
	baseline      bool
	baselineBlock bool
	kinds         []pb.GuardrailKind // inbound kinds with a BLOCK rule
	policy        *pb.GuardrailPolicy
	revision      int64
}

func modeOf(p *pb.ServerGuardrailPolicy, bm pb.GuardrailBaselineMode) inboundMode {
	m := inboundMode{policy: p.GetPolicy(), revision: p.GetRevision(), kinds: guardrail.InboundBlockKinds(p)}
	m.scan = len(m.kinds) > 0
	// Callers only reach here with a nil policy after a read answered
	// ErrNotConfigured; a wired-but-unread or absent provider never does.
	m.baseline = p == nil
	if m.baseline {
		// The baseline is the engine under a fixed policy (#3955).
		m.policy, m.kinds = guardrail.BaselinePolicy(), guardrail.BaselineKinds
		if bm == pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_BLOCK {
			m.baselineBlock, m.scan = true, true
		}
	}
	return m
}

// inbound is the gateway's inbound-scan state: the policy source, the last
// known policy, and the block counters.
type inbound struct {
	provider guardrailpolicy.PolicyProvider
	engine   guardrail.Engine
	audit    InboundAuditSink
	limit    int
	timeout  time.Duration
	logger   *log.Logger

	// auditQ feeds the single audit worker, started on first use. nil when
	// there is no sink.
	auditQ       chan auditJob
	auditTimeout time.Duration
	auditOnce    sync.Once

	// upstreamErrors counts non-2xx responses with an unrecognised content
	// type passed through unscanned (#2453). Kept apart from the block counters.
	upstreamErrors atomic.Uint64

	holdSeconds *histogram
	holdBytes   *histogram

	// baselineModes is the stored baseline mode (#2738); nil reads as LOG.
	baselineModes     guardrailpolicy.BaselineModeProvider
	baselineUnscanned atomic.Uint64
	// scanSem bounds the baseline scans in flight (each holds a copy of a
	// response); scans tracks them so a flush can wait for the audit entries
	// they will queue.
	scanSem chan struct{}
	scans   sync.WaitGroup

	// Policy read cache (#2454). fetchMu serialises refreshes so concurrent
	// calls share one read; mu guards the fields below it.
	ttl         time.Duration
	fetchMu     sync.Mutex
	fetchedAt   time.Time
	policyReads atomic.Uint64

	mu sync.Mutex
	// engineSeen is the engine that last answered a scan (#3951).
	engineSeen EngineSeen
	// gen counts invalidations. A read that started before one may still
	// update the last known state, but it does not mark the cache fresh,
	// so a switch committed during that read applies on the next call.
	gen           uint64
	auditDropped  uint64
	auditFailed   uint64
	loaded        bool                      // a read has succeeded (policy or ErrNotConfigured)
	policy        *pb.ServerGuardrailPolicy // last known; nil = not configured
	baselineMode  pb.GuardrailBaselineMode  // last known; read only while not configured
	blocked       map[guardrail.InboundReason]uint64
	blockedByKind map[pb.GuardrailKind]uint64
	baselineHits  map[pb.GuardrailKind]uint64
}

func newInbound(cfg Config) *inbound {
	in := &inbound{
		provider: cfg.InboundPolicy, engine: cfg.InboundEngine, audit: cfg.InboundAudit,
		limit: cfg.InboundHoldLimit, timeout: cfg.InboundScanTimeout, logger: cfg.Logger,
		blocked: map[guardrail.InboundReason]uint64{}, blockedByKind: map[pb.GuardrailKind]uint64{},
		holdSeconds: newHistogram(holdSecondsBounds), holdBytes: newHistogram(holdBytesBounds),
		ttl: cfg.InboundPolicyTTL, baselineModes: cfg.InboundBaselineMode,
		baselineMode: pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_LOG,
		baselineHits: map[pb.GuardrailKind]uint64{},
		scanSem:      make(chan struct{}, maxBaselineScans),
	}
	if in.ttl == 0 {
		in.ttl = DefaultInboundPolicyTTL
	}
	if cfg.InboundAudit != nil {
		q := cfg.InboundAuditQueue
		if q <= 0 {
			q = DefaultInboundAuditQueue
		}
		in.auditQ = make(chan auditJob, q)
		in.auditTimeout = cfg.InboundAuditTimeout
		if in.auditTimeout <= 0 {
			in.auditTimeout = DefaultInboundAuditTimeout
		}
	}
	if in.limit <= 0 {
		in.limit = DefaultInboundHoldLimit
	}
	if in.timeout <= 0 {
		in.timeout = DefaultInboundScanTimeout
	}
	switch {
	case in.provider == nil:
		in.logger.Printf("model-gateway: inbound guardrail scan unavailable: no policy provider wired; model traffic through this gateway is unscanned (UNSCANNED_NO_POLICY)")
	case in.engine == nil:
		in.logger.Printf("model-gateway: inbound guardrail scan: guardrails not configured (no inbound engine); an inbound BLOCK rule will block every response (engine_error)")
	default:
		in.logger.Printf("model-gateway: inbound guardrail scan: enforced once the server policy carries an inbound BLOCK rule; hold limit %d bytes", in.limit)
	}
	return in
}

// ready is false only on cold start: a provider is wired and has never
// answered, so the gateway cannot know whether any tenant has an active
// rule. The health check attempts the read itself, so readiness turns on
// as soon as the store answers, not on the next model call.
func (in *inbound) ready(ctx context.Context) bool {
	if in.provider == nil {
		return true
	}
	in.mu.Lock()
	loaded := in.loaded
	in.mu.Unlock()
	if loaded {
		return true
	}
	_, ok := in.resolve(ctx)
	return ok
}

// resolve reads the policy for one request. ok=false means the policy is
// unavailable and the call must be refused: cold start, or a read error
// while the last known policy had an active rule. A read error never turns
// an active policy off, and ErrNotConfigured is the only "no policy".
func (in *inbound) resolve(ctx context.Context) (mode inboundMode, ok bool) {
	if in.provider == nil {
		return inboundMode{}, true
	}
	if m, fresh := in.cached(); fresh {
		return m, true
	}
	// One refresh at a time: callers that queue behind it find the result
	// fresh and share it instead of each reading the store.
	in.fetchMu.Lock()
	defer in.fetchMu.Unlock()
	if m, fresh := in.cached(); fresh {
		return m, true
	}
	in.policyReads.Add(1)
	in.mu.Lock()
	gen := in.gen
	in.mu.Unlock()
	p, err := in.provider.Get(ctx)
	// The baseline mode matters only while no policy is configured. A failed
	// mode read is handled like a failed policy read: the last known state
	// decides, so it never loosens a BLOCK mode (#2738).
	notConfigured := errors.Is(err, guardrailpolicy.ErrNotConfigured)
	bm := pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_LOG
	if notConfigured {
		bm, err = in.readBaselineMode(ctx)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	switch {
	case err == nil && !notConfigured:
		in.loaded, in.policy = true, p
		in.markFresh(gen)
	case err == nil:
		in.loaded, in.policy, in.baselineMode = true, nil, bm
		in.markFresh(gen)
	default:
		// fetchedAt is untouched, so the next call reads again.
		in.logger.Printf("model-gateway: inbound guardrail policy read failed (last known revision kept): %v", err)
		if !in.loaded {
			return inboundMode{}, false
		}
		m := modeOf(in.policy, in.baselineMode)
		return m, !m.scan
	}
	return modeOf(in.policy, in.baselineMode), true
}

// readBaselineMode reads the stored baseline mode; no provider is LOG. A
// mode other than LOG or BLOCK is an error, never a silent default.
func (in *inbound) readBaselineMode(ctx context.Context) (pb.GuardrailBaselineMode, error) {
	if in.baselineModes == nil {
		return pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_LOG, nil
	}
	s, err := in.baselineModes.GetBaselineMode(ctx)
	if err != nil {
		return 0, fmt.Errorf("baseline mode: %w", err)
	}
	if !guardrailpolicy.ValidBaselineMode(s.GetMode()) {
		return 0, fmt.Errorf("baseline mode: stored mode %v is not LOG or BLOCK", s.GetMode())
	}
	return s.GetMode(), nil
}

// cached returns the mode from the last successful read while it is within
// the TTL. A TTL below zero disables the cache.
func (in *inbound) cached() (inboundMode, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.ttl < 0 || !in.loaded || in.fetchedAt.IsZero() || time.Since(in.fetchedAt) >= in.ttl {
		return inboundMode{}, false
	}
	return modeOf(in.policy, in.baselineMode), true
}

// invalidate forgets the cached read so the next call goes to the store. The
// last known policy is kept: a failing read still falls back to it.
func (in *inbound) invalidate() {
	in.mu.Lock()
	in.fetchedAt = time.Time{}
	in.gen++
	in.mu.Unlock()
}

// markFresh starts the cache TTL for a read that began at generation gen,
// unless an invalidation happened since. Called with mu held.
func (in *inbound) markFresh(gen uint64) {
	if in.gen == gen {
		in.fetchedAt = time.Now()
	}
}

// EngineSeen is the engine that last answered an inbound scan, as it named
// itself, and when (#3951). The zero value means none has answered since the
// gateway started. The gateway's own baseline scan is not an engine and is
// never recorded here.
type EngineSeen struct {
	ID, Version string
	At          time.Time
}

// noteEngine records an engine's answer. An answer that names no engine is
// not recorded: a missing label is never filled in.
func (in *inbound) noteEngine(id, version string) {
	if id == "" {
		return
	}
	in.mu.Lock()
	in.engineSeen = EngineSeen{ID: id, Version: version, At: time.Now()}
	in.mu.Unlock()
}

func (in *inbound) lastEngine() EngineSeen {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.engineSeen
}

func (in *inbound) status() InboundStatus {
	st := InboundStatus{PolicySource: in.provider != nil, Blocked: map[string]uint64{}, BlockedByKind: map[string]uint64{}, BaselineDetections: map[string]uint64{}}
	in.mu.Lock()
	defer in.mu.Unlock()
	st.Ready = in.provider == nil || in.loaded
	m := modeOf(in.policy, in.baselineMode)
	st.Scanning, st.PolicyRevision = m.scan, m.revision
	st.BaselineMode = strings.ToLower(strings.TrimPrefix(in.baselineMode.String(), "GUARDRAIL_BASELINE_MODE_"))
	st.AuditDropped, st.AuditFailed = in.auditDropped, in.auditFailed
	st.UpstreamErrors = in.upstreamErrors.Load()
	st.HoldSeconds, st.HoldBytes = in.holdSeconds.snapshot(), in.holdBytes.snapshot()
	st.PolicyReads = in.policyReads.Load()
	if in.auditQ != nil {
		st.AuditQueued = len(in.auditQ)
	}
	for r, n := range in.blocked {
		st.Blocked[r.String()] = n
	}
	for k, n := range in.blockedByKind {
		st.BlockedByKind[kindName(k)] = n
	}
	for k, n := range in.baselineHits {
		st.BaselineDetections[kindName(k)] = n
	}
	st.BaselineEngine = in.engine != nil
	st.BaselineUnscanned = in.baselineUnscanned.Load()
	return st
}

// inboundSubject is who a block is attributed to.
type inboundSubject struct {
	tenant, skill, provider, model string
}

// block records one block: log line, counters, and a queued audit entry. It
// returns the typed error the response is replaced with. The audit write
// happens off the request path and failing is logged and counted, never a
// reason to let the response through or to delay it.
func (in *inbound) block(sub inboundSubject, dec guardrail.InboundDecision, revision int64) *inboundBlockError {
	in.logger.Printf("model-gateway: INBOUND-BLOCK tenant=%q skill=%q provider=%s model=%q reason=%s kinds=%v findings=%d gaps=%d engine=%q engine_version=%q revision=%d",
		sub.tenant, sub.skill, sub.provider, sub.model, dec.Reason, kindNames(dec.Kinds), dec.Findings, dec.Gaps, dec.EngineID, dec.EngineVersion, revision)
	in.mu.Lock()
	in.blocked[dec.Reason]++
	for _, k := range dec.Kinds {
		in.blockedByKind[k]++
	}
	in.mu.Unlock()
	in.enqueueAudit(auditJob{b: &InboundBlock{
		Tenant: sub.tenant, SkillID: sub.skill, Provider: sub.provider, Model: sub.model,
		Reason: dec.Reason, Kinds: dec.Kinds, Findings: dec.Findings, EngineID: dec.EngineID, EngineVersion: dec.EngineVersion, PolicyRevision: revision,
	}})
	return &inboundBlockError{dec: dec}
}

// auditJob is one queued audit entry (a block or a baseline detection), or
// (done != nil) a flush marker.
type auditJob struct {
	b    *InboundBlock
	d    *InboundDetection
	done chan struct{}
}

// enqueueAudit hands an audit entry to the worker without ever
// waiting: the request path must not depend on the audit store, whose outage
// is also the likeliest reason for the policy-unavailable refusals this runs
// for. A full queue drops the entry and counts it.
func (in *inbound) enqueueAudit(job auditJob) {
	if in.audit == nil {
		return
	}
	in.startAuditWorker()
	select {
	case in.auditQ <- job:
	default:
		in.mu.Lock()
		in.auditDropped++
		n := in.auditDropped
		in.mu.Unlock()
		// First drop and every thousandth: an outage must not also flood the log.
		if n%1000 == 1 {
			in.logger.Printf("model-gateway: inbound audit queue full; entry dropped (%d dropped so far); a blocked response stays blocked", n)
		}
	}
}

func (in *inbound) startAuditWorker() {
	in.auditOnce.Do(func() { go in.auditWorker() })
}

// auditWorker delivers queued entries one at a time, each under its own
// short timeout. It runs for the life of the process.
func (in *inbound) auditWorker() {
	for job := range in.auditQ {
		if job.done != nil {
			close(job.done)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), in.auditTimeout)
		var err error
		if job.d != nil {
			err = in.audit.RecordInboundDetection(ctx, *job.d)
		} else {
			err = in.audit.RecordInboundBlock(ctx, *job.b)
		}
		cancel()
		if err != nil {
			in.mu.Lock()
			in.auditFailed++
			in.mu.Unlock()
			in.logger.Printf("model-gateway: inbound audit write failed (a blocked response stays blocked): %v", err)
		}
	}
}

// flushAudit waits until every entry queued before the call has been handed
// to the sink (delivered, failed or timed out), or ctx ends. For a clean
// daemon shutdown and for tests; the request path never calls it.
func (in *inbound) flushAudit(ctx context.Context) error {
	if in.audit == nil {
		return nil
	}
	// A baseline scan still in flight will queue an entry of its own.
	scansDone := make(chan struct{})
	go func() { in.scans.Wait(); close(scansDone) }()
	select {
	case <-scansDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	in.startAuditWorker()
	done := make(chan struct{})
	select {
	case in.auditQ <- auditJob{done: done}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// inboundBlockError is returned from ModifyResponse so the proxy's
// ErrorHandler writes the typed body instead of the model output.
type inboundBlockError struct{ dec guardrail.InboundDecision }

func (e *inboundBlockError) Error() string {
	return "guardrail inbound block: " + e.dec.Reason.String()
}

func writeInboundBlock(w http.ResponseWriter, status int, dec guardrail.InboundDecision) {
	body := InboundBlockBody{Error: InboundBlockError{
		Type: InboundBlockType, Reason: dec.Reason.String(), Kinds: kindNames(dec.Kinds),
		Message: fmt.Sprintf("model response blocked by the inbound guardrail (%s); no model output was delivered", dec.Reason),
	}}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func kindName(k pb.GuardrailKind) string { return strings.TrimPrefix(k.String(), "GUARDRAIL_KIND_") }

func kindNames(ks []pb.GuardrailKind) []string {
	if len(ks) == 0 {
		return nil
	}
	out := make([]string, 0, len(ks))
	for _, k := range ks {
		out = append(out, kindName(k))
	}
	return out
}

// inboundRequest is one scanned request: the mode it resolved and who to
// attribute a block to.
type inboundRequest struct {
	in   *inbound
	mode inboundMode
	sub  inboundSubject
	// onBlocked meters a response the scan blocked, from the bytes already
	// held (#2452). Nil skips metering. It is not called when the hold hit
	// its limit: the body is truncated, so any usage in it would be invented.
	onBlocked func(held []byte, streaming bool)
	// passedThrough is set when enforce let the response through unscanned
	// (an upstream error). Under the baseline's BLOCK mode the gateway then
	// tees it like LOG mode, so BLOCK never records less than LOG (#2738).
	passedThrough bool
}

// enforce is the ModifyResponse pre-stage in scanned mode. It holds the
// whole response (JSON or event stream) to its end, scans it once, and on a
// clean result restores the held bytes unchanged for the existing path to
// meter and normalise as today. Any other outcome returns the block error.
// Because the hold completes before ModifyResponse returns, the proxy has
// committed nothing to the client, so a block is a real error status and a
// stream is never half-opened.
func (ir *inboundRequest) enforce(resp *http.Response) error {
	fail := func(dec guardrail.InboundDecision) error {
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(nil))
		return ir.in.block(ir.sub, dec, ir.mode.revision)
	}
	ct := resp.Header.Get("Content-Type")
	streaming := strings.Contains(ct, "text/event-stream")
	recognised := streaming || strings.Contains(ct, "application/json")
	// A non-2xx response in a shape we do not scan is an upstream or
	// intermediary error (rate limit, proxy page), not model output: pass it
	// through with its status and headers. A 2xx of that shape stays blocked.
	if !recognised && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		ir.in.upstreamErrors.Add(1)
		ir.passedThrough = true
		return nil
	}
	// An unscannable body cannot pass a gate that claims to scan. The
	// transport already decodes gzip the upstream chose on its own; a
	// Content-Encoding still present means the bytes are opaque to us.
	if resp.Header.Get("Content-Encoding") != "" {
		return fail(guardrail.InboundBlocked(guardrail.InboundReasonCoverageGap))
	}
	if !recognised {
		return fail(guardrail.InboundBlocked(guardrail.InboundReasonCoverageGap))
	}
	holdStart := time.Now()
	held, err := io.ReadAll(io.LimitReader(resp.Body, int64(ir.in.limit)+1))
	ir.in.holdSeconds.observe(time.Since(holdStart).Seconds())
	ir.in.holdBytes.observe(float64(len(held)))
	if err != nil {
		return fail(guardrail.InboundBlocked(guardrail.InboundReasonEngineError))
	}
	if len(held) > ir.in.limit {
		// The buffer is dropped with this frame; none of it is released.
		return fail(guardrail.InboundBlocked(guardrail.InboundReasonOverLimit))
	}
	var units []*pb.GuardrailTextUnit
	if streaming {
		units = inboundUnitsSSE(held)
	} else {
		units = inboundUnitsJSON(held)
	}
	if dec := ir.scan(resp.Request.Context(), units); dec.Blocked {
		if ir.onBlocked != nil {
			ir.onBlocked(held, streaming)
		}
		return fail(dec)
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(held))
	return nil
}

// scan runs the engine over the units under the resolved policy. A unit
// that is not valid UTF-8 is a coverage gap, as in guardrail.LoadUnits: a
// lenient decode would hand the engine quietly corrupted text.
func (ir *inboundRequest) scan(ctx context.Context, units []*pb.GuardrailTextUnit) guardrail.InboundDecision {
	if ir.in.engine == nil {
		return guardrail.InboundBlocked(guardrail.InboundReasonEngineError)
	}
	for _, u := range units {
		if !utf8.ValidString(u.GetText()) {
			return guardrail.InboundBlocked(guardrail.InboundReasonCoverageGap)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, ir.in.timeout)
	defer cancel()
	resp, err := ir.in.engine.Scan(ctx, &pb.GuardrailScanRequest{Units: units, Kinds: ir.mode.kinds, TenantId: ir.sub.tenant})
	if err == nil {
		ir.in.noteEngine(resp.GetEngineId(), resp.GetEngineVersion())
	}
	dec := guardrail.DecideInbound(resp, err, ir.mode.policy)
	if ir.mode.baselineBlock && err == nil {
		// BLOCK-mode baseline (#2738): each kind the engine found is a
		// detection with action block, and the block itself is recorded by
		// enforce as usual.
		for _, d := range guardrail.BaselineDetections(resp) {
			ir.in.detect(ir.sub, resp, d, guardrail.BaselineActionBlock)
		}
	}
	return dec
}
