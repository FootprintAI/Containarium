package modelgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/footprintai/containarium/internal/limitio"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrailpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// UsageSink receives every metered model call so token usage can be forwarded
// to a durable/billing plane, in ADDITION to the in-memory Meter (which backs
// /__gateway/usage). The daemon wires an OTLP sink that emits per-tenant counters
// into the metrics pipeline (→ VictoriaMetrics → billing); standalone/test runs
// leave it nil. Kept an interface here so modelgateway stays free of an OTel
// dependency (the design's "metering plane writer", decoupled).
type UsageSink interface {
	RecordUsage(tenant, skill, provider string, u Usage)
}

// Config configures a Gateway.
type Config struct {
	Secret       []byte               // shared HMAC secret (the daemon's jwt.secret)
	Providers    map[string]*Provider // provider registry (see DefaultProviders)
	ProviderKeys map[string]string    // provider name -> REAL API key, held here only
	Sink         UsageSink            // optional: durable/billing usage writer (nil = in-memory only)
	Logger       *log.Logger
	// OutputFilter enables prompt-exfiltration redaction on the streaming chat
	// path (a hold-back window over the assistant text; #670 layer 2). Streaming
	// token metering is independent and always on. Fail-open regardless.
	OutputFilter bool

	// KeyResolver resolves the REAL upstream key per KEY OWNER for tokens that
	// carry a key_owner claim, so one daemon can broker many owners who each pay
	// for their own upstream (see keyowner.go). Nil — the pre-existing shape —
	// means every call resolves through ProviderKeys alone.
	//
	// ProviderKeys stays the daemon-global fallback either way: a token with no
	// key_owner never reaches the resolver.
	KeyResolver KeyResolver

	// DisableGlobalKeyFallback stops a token that carries a key_owner claim
	// from ever spending a ProviderKeys entry: an owner with no key of its own
	// is refused instead of billed to the operator (keyowner.go resolveKey,
	// case 3). Tokens WITHOUT a key_owner are unaffected. Off by default, which
	// is right for a self-hosted operator who runs everything on their own
	// global key; a hosted multi-tenant daemon turns it on so a stray
	// daemon-global key can never silently pay for tenants' inference.
	DisableGlobalKeyFallback bool

	// Revocations is the kill-switch for issued gateway tokens (see
	// revocation.go). Nil disables the check, which is the pre-existing
	// behavior — a standalone daemon with no Postgres has no revocation store
	// to consult. Production wires the same store used for platform JWTs.
	Revocations RevocationChecker

	// OwnerRevocations is the kill-switch for every token issued for ONE KEY
	// OWNER — "the customer removed their key" — as opposed to Revocations,
	// which kills one token by jti (see keyowner.go). Nil disables the check,
	// which is the pre-existing behavior.
	OwnerRevocations OwnerRevocationChecker

	// RevocationFailClosed refuses a call (503) when either revocation check
	// cannot be made: the lookup fails, or there is no store to ask. Off by
	// default, where such a call is allowed with a warning: on a daemon that
	// serves many tenants a store outage should not stop all model traffic. An
	// operator who would rather stop turns it on.
	RevocationFailClosed bool

	// Policy configures per-tenant quota enforcement and the graduated response
	// ladder (see policy.go). Nil leaves the gateway metering-only: every tenant
	// stays in StateObserve and nothing is ever denied, which is the behavior
	// every existing deployment already has.
	Policy *PolicyConfig

	// AdminToken gates POST /__gateway/revoke (see admin.go). Empty (the
	// default) means the route is not registered at all — a request to it
	// 404s exactly like any other unregistered path, so an existing operator
	// who never sets this sees no change in the gateway's surface. Non-empty
	// requires "Authorization: Bearer <AdminToken>", compared in constant
	// time (#1820).
	AdminToken string

	// Inbound guardrail scan (#2367; see inbound.go). InboundPolicy is the
	// server policy source; nil (the standalone binary) means no policy
	// source exists, scanning is unavailable, and the gateway says so at
	// startup. With a provider wired, responses are scanned by InboundEngine
	// whenever the policy carries an inbound BLOCK rule, and every failure
	// to scan blocks. When the provider answers "not configured", responses
	// are instead scanned log-only through the engine under the fixed
	// baseline policy, never held (inbound_baseline.go). InboundAudit receives one entry per block or
	// baseline detection (nil = log only). InboundHoldLimit (bytes; also
	// the baseline's scan buffer) and InboundScanTimeout take the Default*
	// constants when zero.
	InboundPolicy guardrailpolicy.PolicyProvider
	// InboundBaselineMode is the stored baseline mode (#2738), read with the
	// policy while none is configured. nil = always LOG. In BLOCK the
	// baseline takes the hold-and-block path instead of the tee.
	InboundBaselineMode guardrailpolicy.BaselineModeProvider
	InboundEngine       guardrail.Engine
	InboundAudit        InboundAuditSink
	InboundHoldLimit    int
	InboundScanTimeout  time.Duration
	// InboundPolicyTTL is how long a successful policy read is reused
	// (default DefaultInboundPolicyTTL; negative = read every call). Call
	// Gateway.InvalidateInboundPolicy when the policy changes so a new rule
	// does not wait for the TTL.
	InboundPolicyTTL time.Duration
	// InboundAuditQueue bounds entries waiting for InboundAudit (default
	// DefaultInboundAuditQueue; a full queue drops and counts) and
	// InboundAuditTimeout bounds one sink write (default
	// DefaultInboundAuditTimeout). Sink writes never run on the request path.
	InboundAuditQueue   int
	InboundAuditTimeout time.Duration

	// Calls receives one typed event per proxied model call, keyed by the
	// token's run id, so a failure at the gateway can be shown with the run
	// (#2928; see calls.go). Nil records nothing.
	Calls CallRecorder
}

// Gateway brokers every agent box's model calls: it authenticates the box's
// scoped gateway token, injects the real provider key (which never leaves the
// gateway), proxies to the provider, and meters per-tenant token usage.
type Gateway struct {
	cfg     Config
	meter   *Meter
	policy  *Policy
	inbound *inbound

	// Request-lifecycle observability: a monotonic request id, a live
	// in-flight gauge, and lifetime completed/failed counters. These make
	// "did the gateway finish this request or is it still running/hung?"
	// answerable — from the START/END log pair per request and the live
	// counts on /__gateway/status.
	reqSeq    atomic.Uint64
	inflight  atomic.Int64
	completed atomic.Uint64
	failed    atomic.Uint64

	// pathRefusals counts calls refused by a provider's allow list (allow.go)
	// over the gateway's lifetime, for /__gateway/status.
	pathRefusals atomic.Uint64
}

// Status is the /__gateway/status readout.
type Status struct {
	Inflight     int64         `json:"inflight"`
	Completed    uint64        `json:"completed"`
	Failed       uint64        `json:"failed"`
	PathRefusals uint64        `json:"path_refusals"`
	Inbound      InboundStatus `json:"inbound"`
}

// maxLogField caps a request-derived string in a log line.
const maxLogField = 256

// capForLog cuts s to maxLogField bytes, marking the cut, so a request cannot
// write a header-sized log line. The caller still quotes the result with %q.
func capForLog(s string) string {
	if len(s) <= maxLogField {
		return s
	}
	return s[:maxLogField] + "...(truncated)"
}

// methodOverrideHeaders are dropped before forwarding: an upstream that honours
// one would run a method other than the one the allow list matched.
var methodOverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// New builds a Gateway.
func New(cfg Config) *Gateway {
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	pc := PolicyConfig{}
	if cfg.Policy != nil {
		pc = *cfg.Policy
	}
	return &Gateway{cfg: cfg, meter: NewMeter(), policy: NewPolicy(pc), inbound: newInbound(cfg)}
}

// InboundStatus exposes the inbound scan state: whether a policy source is
// wired, whether the first read has happened, whether the last known policy
// scans, and the block counters.
func (g *Gateway) InboundStatus() InboundStatus { return g.inbound.status() }

// InboundEngineSeen is the engine that last answered an inbound scan (#3951).
func (g *Gateway) InboundEngineSeen() EngineSeen { return g.inbound.lastEngine() }

// InboundEngineConfigured is whether an inbound engine is wired: without one
// the baseline scans nothing (#3955).
func (g *Gateway) InboundEngineConfigured() bool { return g.inbound.engine != nil }

// FlushInboundAudit waits until every inbound-block audit entry queued so far
// has been handed to the sink, or ctx ends. Call it before shutting the daemon
// down; the request path never does.
func (g *Gateway) FlushInboundAudit(ctx context.Context) error { return g.inbound.flushAudit(ctx) }

// InvalidateInboundPolicy makes the next model call re-read the inbound
// policy instead of waiting out the cache TTL.
func (g *Gateway) InvalidateInboundPolicy() { g.inbound.invalidate() }

// Meter exposes the usage rollups (for tests / the usage endpoint).
func (g *Gateway) Meter() *Meter { return g.meter }

// Policy exposes the enforcement ladder so the daemon can drive the operator
// verbs (revoke / clear) and read tenant state.
func (g *Gateway) Policy() *Policy { return g.policy }

const modelPrefix = "/v1/model/"

// Handler returns the gateway's HTTP mux: the model data plane plus a usage
// readout and a health check.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(modelPrefix, g.handleModel)
	mux.HandleFunc("/__gateway/usage", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.meter.Snapshot())
	})
	// Per-tenant enforcement state: which rung each tenant is on, what put it
	// there, and its consumption against budget. The readout an operator needs
	// before deciding whether a throttled tenant is a runaway or a false
	// positive.
	mux.HandleFunc("/__gateway/policy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.policy.Status())
	})
	mux.HandleFunc("/__gateway/healthz", func(w http.ResponseWriter, r *http.Request) {
		// Cold start with a policy provider wired: until the first policy
		// read succeeds the gateway cannot know whether to scan, so it is
		// not ready rather than guessing in either direction.
		if !g.inbound.ready(r.Context()) {
			http.Error(w, "inbound guardrail policy not yet read", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// Admin kill-switch (#1820). Registered ONLY when an operator opts in by
	// setting AdminToken — an unregistered path 404s on ServeMux's own
	// default, which is how a standalone gateway with no admin token stays
	// byte-for-byte unchanged from before this route existed. See admin.go.
	if g.cfg.AdminToken != "" {
		mux.HandleFunc("/__gateway/revoke", g.handleAdminRevoke)
	}
	// Live request-lifecycle gauge: how many model calls are in flight right
	// now, and how many have completed/failed over the gateway's lifetime.
	// `inflight` stuck above zero with no new completions is the "hung request"
	// signal the per-request START/END logs let you drill into.
	mux.HandleFunc("/__gateway/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Status{
			Inflight:     g.inflight.Load(),
			Completed:    g.completed.Load(),
			Failed:       g.failed.Load(),
			PathRefusals: g.pathRefusals.Load(),
			Inbound:      g.inbound.status(),
		})
	})
	return mux
}

// bearer pulls the gateway token from the request, accepting the three shapes
// the provider SDKs use when pointed at a proxy base URL: Authorization Bearer
// (Anthropic ANTHROPIC_AUTH_TOKEN / OpenAI), x-api-key (Anthropic raw), and
// x-goog-api-key (Gemini).
func bearer(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	if v := r.Header.Get("x-api-key"); v != "" {
		return v
	}
	if v := r.Header.Get("x-goog-api-key"); v != "" {
		return v
	}
	return ""
}

func (g *Gateway) handleModel(w http.ResponseWriter, r *http.Request) {
	// path: /v1/model/<provider>/<upstream path...>
	rest := strings.TrimPrefix(r.URL.Path, modelPrefix)
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		http.Error(w, "missing provider in path", http.StatusNotFound)
		return
	}
	provName := rest[:slash]
	upstreamPath := rest[slash:] // includes leading '/'
	prov := g.cfg.Providers[provName]
	if prov == nil {
		http.Error(w, "unknown provider: "+provName, http.StatusNotFound)
		return
	}

	tok := bearer(r)
	if tok == "" {
		http.Error(w, "missing gateway token", http.StatusUnauthorized)
		return
	}
	claims, err := VerifyToken(g.cfg.Secret, tok)
	if err != nil {
		http.Error(w, "invalid gateway token: "+err.Error(), http.StatusUnauthorized)
		return
	}
	if claims.Provider != provName {
		// A token presented against a provider it isn't scoped for is a probe,
		// not a misconfiguration — the box is seeded with exactly one base URL.
		// Recorded so the auth-failure-ratio signal can see it.
		g.policy.RecordDenial(claims.Tenant)
		http.Error(w, "token not valid for provider "+provName, http.StatusForbidden)
		return
	}

	// Only calls an agent needs to run a model go upstream. Refused here, ahead
	// of the key lookup, so a refused call never touches the real key. The
	// refusal is logged and counted on its own: it is not an authentication
	// denial, so it stays out of the auth-failure signal (RecordDenial).
	// Also counted on the gateway itself (/__gateway/status), which is the
	// readout the embedded daemon routes; /__gateway/policy is standalone-only.
	// Logged ahead of the rate ladder, so the box-controlled path is capped.
	if prov.allow != nil && !prov.allow.permits(r.Method, upstreamPath) {
		g.policy.RecordPathRefusal(claims.Tenant)
		g.pathRefusals.Add(1)
		g.cfg.Logger.Printf("model-gateway: REFUSED tenant=%q skill=%q provider=%s method=%q path=%q",
			claims.Tenant, claims.SkillID, provName, capForLog(r.Method), capForLog(upstreamPath))
		http.Error(w, "this call is not available through the model gateway", http.StatusForbidden)
		return
	}

	// Kill-switch. Deliberately ahead of the key lookup and the Director, so a
	// revoked token never causes the real provider key to be touched.
	revoked, unknown := g.isRevoked(r.Context(), claims.ID)
	if unknown {
		g.refuseUnknownRevocation(w, claims, provName)
		return
	}
	if revoked {
		g.cfg.Logger.Printf("model-gateway: REVOKED tenant=%q skill=%q provider=%s jti=%s",
			claims.Tenant, claims.SkillID, provName, claims.ID)
		http.Error(w, "gateway token revoked", http.StatusUnauthorized)
		return
	}

	// Owner kill-switch: every token issued for this key owner before the
	// recorded cutoff is dead (the "customer removed their key" case). Sits
	// beside the per-jti check and ahead of the key lookup for the same reason
	// — a revoked token must never cause a real provider key to be touched.
	ownerRevoked, unknown := g.isOwnerRevoked(r.Context(), claims)
	if unknown {
		g.refuseUnknownRevocation(w, claims, provName)
		return
	}
	if ownerRevoked {
		g.cfg.Logger.Printf("model-gateway: REVOKED-OWNER tenant=%q key_owner=%q provider=%s jti=%s",
			claims.Tenant, claims.KeyOwner, provName, claims.ID)
		http.Error(w, OwnerRevokedMessage, http.StatusUnauthorized)
		return
	}

	// Whose key this call spends: the token's key_owner if it has one and a
	// resolver can answer for it, else the daemon-global key (keyowner.go).
	key, ok, keyOwner := g.resolveKeyOwner(r.Context(), claims, provName)
	if !ok {
		g.recordCall(claims, newCall(claims, provName, "", pb.GatewayKeyOwner_GATEWAY_KEY_OWNER_UNSPECIFIED, int32(http.StatusBadGateway),
			pb.GatewayTransportError_GATEWAY_TRANSPORT_ERROR_NO_KEY, time.Now(), time.Now()))
		http.Error(w, "gateway holds no key for provider "+provName, http.StatusBadGateway)
		return
	}

	// pathModel: for Gemini the model is in the URL path. Other providers
	// carry it in the request body (reqModel, extracted below) — pathModel
	// stays "" for them and is only ever a fallback for logModel.
	pathModel := ""
	if provName == "gemini" {
		pathModel = geminiModelFromPath(upstreamPath)
	}

	upstream, err := url.Parse(prov.UpstreamURL)
	if err != nil {
		http.Error(w, "bad upstream url", http.StatusInternalServerError)
		return
	}

	// For OpenAI-shaped providers, buffer the request body so we can (a) extract
	// the system prompt (skill persona) for streaming output-filtering and (b)
	// enable a final usage event so the SSE path is metered. Fail-open: any read
	// error leaves the original body in place.
	sysPrompt, reqModel := "", ""
	// Anthropic carries the model in the request body and nowhere else — not in
	// the path like Gemini, and it isn't OpenAI-shaped so it misses the branch
	// below. Without this the model-switch signal is silent for the provider
	// that skill boxes are provisioned for by default, and the lifecycle logs
	// report an empty model for it. Read-only: no body rewriting, since
	// ensureStreamUsage and extractSystemPrompt are OpenAI shapes.
	if provName == "anthropic" {
		if raw, rerr := limitio.ReadAll(r.Body, limitio.MaxHTTPResponseBytes); rerr == nil {
			_ = r.Body.Close()
			reqModel = requestModel(raw)
			// The OpenAI compatibility layer emits stream usage only on request.
			if upstreamPath == "/v1/chat/completions" {
				raw, _ = ensureStreamUsage(raw)
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
			r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		}
	}
	// Every OpenAI-shaped provider, including one an operator registered at
	// runtime (ProvidersFromEnv) — keyed off the provider's own trait rather
	// than a list of names, so a new OpenAI-compatible upstream is metered on
	// the streaming path from the moment it is registered.
	if prov.openAIShaped {
		if raw, rerr := limitio.ReadAll(r.Body, limitio.MaxHTTPResponseBytes); rerr == nil {
			_ = r.Body.Close()
			sysPrompt = extractSystemPrompt(raw)
			reqModel = requestModel(raw)
			body := raw
			if takesStreamUsageOption(upstreamPath) {
				body, _ = ensureStreamUsage(raw)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	if !g.cfg.OutputFilter {
		sysPrompt = "" // redaction disabled → meter-only (filterSSEStream skips it)
	}

	logModel := reqModel
	if logModel == "" {
		logModel = pathModel
	}

	// Model ceiling (basic tiering), enforced against whichever model was
	// actually resolved — never just pathModel. The original gate only
	// ever compared AllowedModels to pathModel, which only Gemini sets;
	// Anthropic, OpenAI, and Gemini-OpenAI all carry their model in the
	// body (reqModel, above) and got a free pass regardless of what the
	// token was scoped to. A request whose model this gateway couldn't
	// resolve at all (logModel == "") is refused open when the token is
	// scoped, rather than treated as ceiling-exempt: an unresolvable
	// model is exactly the case a restricted token must not get a bypass
	// from.
	if len(claims.AllowedModels) > 0 && !contains(claims.AllowedModels, logModel) {
		g.policy.RecordDenial(claims.Tenant)
		http.Error(w, "model not allowed by token: "+logModel, http.StatusForbidden)
		return
	}

	// Inbound guardrail policy (#2367). Resolved per call, before the ladder
	// and the Director: a call refused because the policy is unavailable
	// (cold start, or a read error while the last known policy scanned)
	// never reaches the provider. ir is nil when this call is not scanned.
	inSub := inboundSubject{tenant: claims.Tenant, skill: claims.SkillID, provider: provName, model: logModel}
	inMode, inOK := g.inbound.resolve(r.Context())
	if !inOK {
		dec := guardrail.InboundBlocked(guardrail.InboundReasonPolicyUnavailable)
		// block's returned error is what ModifyResponse hands the proxy; here
		// the response is written directly, so only its side effects
		// (log, counters, audit) are wanted.
		_ = g.inbound.block(inSub, dec, inMode.revision)
		g.failed.Add(1)
		writeInboundBlock(w, http.StatusServiceUnavailable, dec)
		return
	}
	// No admin policy: the baseline scan. LOG mode is never held (#2736);
	// BLOCK mode is scanned below through the hold path (#2738), and uses bl
	// only for an upstream error the hold path passes through unscanned.
	var bl *baselineRequest
	if inMode.baseline {
		bl = &baselineRequest{in: g.inbound, sub: inSub}
	}
	var ir *inboundRequest
	if inMode.scan {
		ir = &inboundRequest{in: g.inbound, mode: inMode, sub: inSub}
		ir.onBlocked = func(held []byte, streaming bool) {
			m := reqModel
			if m == "" {
				m = pathModel
			}
			var u Usage
			var ok bool
			if streaming {
				u, ok = usageFromSSE(held, func(b map[string]any) Usage { return prov.parseUsage(b, m) })
				if ok && u.Model == "" {
					u.Model = m
				}
			} else {
				var decoded map[string]any
				if json.Unmarshal(held, &decoded) == nil {
					u, ok = prov.parseUsage(decoded, pathModel), true
					if u.Model == "" {
						u.Model = m
					}
				}
			}
			if !ok {
				return // no usage in the held bytes; record nothing rather than guess
			}
			g.meter.recordBlocked(claims.Tenant, claims.SkillID, provName, u)
			g.policy.RecordUsage(claims.Tenant, u)
			if g.cfg.Sink != nil {
				g.cfg.Sink.RecordUsage(claims.Tenant, claims.SkillID, provName, u)
			}
		}
	}

	// Enforcement ladder. Deliberately the last gate before proxying: a denied
	// request never reaches the Director, so the real provider key is never
	// injected and never leaves the gateway on a call we refused.
	if dec := g.policy.Check(RequestInfo{
		Tenant:     claims.Tenant,
		Skill:      claims.SkillID,
		Provider:   provName,
		Model:      logModel,
		Endpoint:   upstreamPath,
		RemoteAddr: r.RemoteAddr,
	}); !dec.Allow {
		if dec.RetryAfter > 0 {
			// Round UP, and floor at 1. Truncating 59.4s to 59 tells a
			// well-behaved client to come back while the circuit is still
			// open, so it gets denied again — and a Retry-After of 0 invites
			// an immediate retry, which is the opposite of a throttle.
			secs := int(math.Ceil(dec.RetryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		g.cfg.Logger.Printf("model-gateway: DENY tenant=%q skill=%q provider=%s model=%s state=%s reason=%q",
			claims.Tenant, claims.SkillID, provName, logModel, dec.State, dec.Reason)
		http.Error(w, "model gateway: "+dec.Reason, dec.Status)
		return
	}
	// Request-lifecycle capture, read after ServeHTTP returns. Mutex-guarded
	// because the streaming usage callback runs in filterSSEStream's goroutine
	// (the non-streaming path sets them inline in ModifyResponse).
	var (
		mu        sync.Mutex
		streamed  bool
		metered   bool
		lastU     Usage
		proxyErr  error     // set when the upstream round trip itself failed
		headersAt time.Time // when the upstream's response headers arrived
	)
	markStreamed := func() { mu.Lock(); streamed = true; mu.Unlock() }
	captureUsage := func(u Usage) { mu.Lock(); metered = true; lastU = u; mu.Unlock() }

	proxy := &httputil.ReverseProxy{
		// Flush streamed (SSE) responses promptly so chat tokens aren't buffered.
		FlushInterval: -1,
		Director: func(req *http.Request) { //nolint:staticcheck // SA1019: Director to Rewrite changes header handling; separate change
			req.URL.Scheme = upstream.Scheme
			req.URL.Host = upstream.Host
			req.Host = upstream.Host
			req.URL.Path = upstreamPath
			prov.inject(req.Header, key) // strip gateway token, inject real key
			for _, h := range methodOverrideHeaders {
				req.Header.Del(h)
			}
			// Drop the client's Accept-Encoding so the upstream returns identity
			// (and Go's transport transparently decompresses any gzip). Otherwise a
			// client that asks for gzip (e.g. LibreChat/undici) makes the provider
			// gzip the SSE stream, and the streaming filter below reads raw
			// compressed bytes as text — corrupting tool_call chunks so the agent
			// client gets garbage and aborts ("terminated"). The non-streaming path
			// already skips compressed bodies; this keeps the streaming path safe.
			req.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(resp *http.Response) error {
			mu.Lock()
			headersAt = time.Now()
			mu.Unlock()
			// Baseline (#2736): tee the final body, whatever the steps below
			// make of it, and scan it once the proxy has written it all.
			if bl != nil && !inMode.baselineBlock {
				defer bl.watch(resp)
			}
			// Scanned mode (#2367): hold the whole response here, scan it,
			// and either block (typed error via ErrorHandler, nothing
			// committed to the client yet) or restore the held bytes for the
			// unchanged metering/filter path below. See inbound.go.
			if ir != nil {
				if err := ir.enforce(resp); err != nil {
					return err
				}
				if bl != nil && ir.passedThrough {
					defer bl.watch(resp)
				}
			}
			// The request's model name is the client's own text until the
			// upstream accepts the call. On a failed one it is not metered:
			// each new name would add a meter row and metric series.
			ok := resp.StatusCode >= 200 && resp.StatusCode <= 299
			answeredPath, answeredLog := pathModel, logModel
			if !ok {
				answeredPath, answeredLog = "", ""
			}
			// Streaming (SSE): intercept to meter usage + redact prompt leakage.
			if strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
				meterModel := answeredLog
				markStreamed()
				onUsage := func(u Usage) {
					if u.Model == "" {
						u.Model = meterModel
					}
					g.meter.record(claims.Tenant, claims.SkillID, provName, u)
					g.policy.RecordUsage(claims.Tenant, u)
					if g.cfg.Sink != nil {
						g.cfg.Sink.RecordUsage(claims.Tenant, claims.SkillID, provName, u)
					}
					captureUsage(u) // folded into the END lifecycle log
				}
				pr, pw := io.Pipe()
				go filterSSEStream(pw, resp.Body, sysPrompt,
					func(b map[string]any) Usage { return prov.parseUsage(b, meterModel) }, onUsage)
				resp.Body = pr
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
				return nil
			}
			// Metering on non-streaming, uncompressed JSON. Compressed bodies
			// pass through unmetered.
			if resp.Header.Get("Content-Encoding") != "" {
				return nil
			}
			if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
				return nil
			}
			body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
			_ = resp.Body.Close()
			if err != nil {
				return err
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			resp.ContentLength = int64(len(body))
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))

			var decoded map[string]any
			if json.Unmarshal(body, &decoded) == nil {
				u := prov.parseUsage(decoded, answeredPath)
				// Compaction and media results carry no model.
				if u.Model == "" {
					u.Model = answeredLog
				}
				g.meter.record(claims.Tenant, claims.SkillID, provName, u)
				g.policy.RecordUsage(claims.Tenant, u)
				if g.cfg.Sink != nil {
					g.cfg.Sink.RecordUsage(claims.Tenant, claims.SkillID, provName, u)
				}
				captureUsage(u) // folded into the END lifecycle log

				// Normalize Gemini's non-conformant tool-call finish_reason
				// ("stop" -> "tool_calls") on the OpenAI-shaped surface, so an
				// agent client runs the tool instead of hanging. Only rewrites
				// when a tool call is actually present; normal responses untouched.
				if prov.openAIShaped && normalizeNonStreamToolFinish(decoded) {
					if nb, merr := json.Marshal(decoded); merr == nil {
						resp.Body = io.NopCloser(bytes.NewReader(nb))
						resp.ContentLength = int64(len(nb))
						resp.Header.Set("Content-Length", strconv.Itoa(len(nb)))
					}
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var blocked *inboundBlockError
			if errors.As(err, &blocked) {
				writeInboundBlock(w, http.StatusBadGateway, blocked.dec)
				return
			}
			mu.Lock()
			proxyErr = err
			mu.Unlock()
			// err can name the upstream's address, which a box has no need to
			// know, so the text goes to the operator's log only.
			g.cfg.Logger.Printf("model-gateway: upstream call failed tenant=%q provider=%s: %v", claims.Tenant, provName, err)
			http.Error(w, "upstream error: "+UpstreamFailureText(err), http.StatusBadGateway)
		},
	}

	// --- request lifecycle: START → serve → END ---
	// Every accepted request gets a START and a matching END line keyed by a
	// monotonic req id, plus the live inflight gauge. For a streaming response
	// ServeHTTP blocks until the piped SSE stream is fully drained, so END marks
	// the true end of generation — turning "is it done or hung?" into a fact.
	reqID := g.reqSeq.Add(1)
	start := time.Now()
	inflight := g.inflight.Add(1)
	g.cfg.Logger.Printf("model-gateway: req=%d START tenant=%q skill=%q provider=%s model=%s inflight=%d",
		reqID, claims.Tenant, claims.SkillID, provName, logModel, inflight)

	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	// ReverseProxy panics with http.ErrAbortHandler when it cannot copy the
	// whole body, for example because the client went away. The END side is
	// deferred so that it runs then too, and the panic goes on to net/http,
	// which closes the connection.
	aborted := true
	defer func() {
		mu.Lock()
		st, md, lu, perr, hdrAt := streamed, metered, lastU, proxyErr, headersAt
		mu.Unlock()
		dur := time.Since(start)
		callStatus, terr := int32(sw.status), pb.GatewayTransportError_GATEWAY_TRANSPORT_ERROR_UNSPECIFIED // #nosec G115 -- an HTTP status code
		switch {
		case perr != nil:
			callStatus, terr = 0, classifyTransportError(perr)
		case aborted && r.Context().Err() != nil:
			terr = pb.GatewayTransportError_GATEWAY_TRANSPORT_ERROR_CANCELED
		case aborted:
			terr = pb.GatewayTransportError_GATEWAY_TRANSPORT_ERROR_OTHER
		}
		callEnd := time.Now()
		if !hdrAt.IsZero() {
			callEnd = hdrAt // latency is the time to the response headers, not the whole stream
		}
		g.recordCall(claims, newCall(claims, provName, logModel, keyOwner, callStatus, terr, start, callEnd))
		status := "ok"
		switch {
		case aborted:
			status = "aborted"
			g.failed.Add(1)
		case sw.status >= 400:
			status = "error"
			g.failed.Add(1)
		default:
			g.completed.Add(1)
		}
		warn := ""
		if st && !md {
			// A streaming response that ended without ever emitting a usage event:
			// the upstream stream was cut/abandoned — the classic "looks hung" case.
			warn = " warn=stream-ended-without-usage"
		}
		g.cfg.Logger.Printf("model-gateway: req=%d END status=%s http=%d stream=%t dur=%s in=%d out=%d cached=%d inflight=%d%s",
			reqID, status, sw.status, st, dur.Round(time.Millisecond),
			lu.InputTokens, lu.OutputTokens, lu.CachedTokens, g.inflight.Add(-1), warn)
	}()
	proxy.ServeHTTP(sw, r)
	aborted = false
}

// refuseUnknownRevocation answers a call refused because RevocationFailClosed is
// on and the revocation check could not be made.
func (g *Gateway) refuseUnknownRevocation(w http.ResponseWriter, claims *GatewayClaims, provider string) {
	g.cfg.Logger.Printf("model-gateway: REFUSED tenant=%q skill=%q provider=%s jti=%s: cannot check revocation and fail-closed is on",
		claims.Tenant, claims.SkillID, provider, claims.ID)
	w.Header().Set("Retry-After", "5")
	http.Error(w, revocationUnknownMessage, http.StatusServiceUnavailable)
}

// statusWriter wraps http.ResponseWriter to capture the response status code for
// the END lifecycle log. It deliberately does NOT implement http.Flusher:
// httputil.ReverseProxy flushes through http.NewResponseController, which
// checks for a Flusher before it follows Unwrap, so a Flush method here would
// shadow Unwrap and silently no-op whenever this writer sits above another
// wrapper (the #2773 class of bug — SSE token streams buffer until the
// upstream closes). Unwrap alone lets the controller reach the real Flusher
// however many wrappers sit in between.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wrote {
		s.status = code
		s.wrote = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	s.wrote = true // an implicit 200 if WriteHeader was never called
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.NewResponseController reach the underlying writer's
// Flusher, Hijacker and deadline setters.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// recordCall hands a finished call to the configured recorder, if any.
func (g *Gateway) recordCall(claims *GatewayClaims, c *pb.GatewayCall) {
	if g.cfg.Calls != nil {
		g.cfg.Calls.RecordCall(claims.RunID, c)
	}
}
