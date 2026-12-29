package server

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ThreatDetectionServer implements ThreatDetectionService. GetSentryStatus
// ships with #1640 (background detection loop); ListBadDestinations/
// AddBadDestination/RemoveBadDestination ship with #1641 (known-bad
// destination rule); ListFindings/ResolveFinding ship with #1643 (findings
// delivery + triage) — see docs/architecture/continuous-threat-detection.md.
type ThreatDetectionServer struct {
	pb.UnimplementedThreatDetectionServiceServer

	// engine is nil whenever sentryEnabled or ebpfAvailable is false — a
	// disabled or unavailable sentry never constructs one.
	engine *threatdetect.Engine

	sentryEnabled bool // CONTAINARIUM_THREAT_SENTRY=1

	// badDestRule is constructed independent of sentryEnabled/ebpfAvailable
	// — an operator can curate the known-bad-destination list before ever
	// flipping CONTAINARIUM_THREAT_SENTRY on. nil only if construction
	// itself failed (malformed embedded baseline list — a build-time bug,
	// not a runtime condition).
	badDestRule *threatdetect.BadDestinationRule

	// store backs ListFindings/ResolveFinding (#1643). Independent of
	// sentryEnabled/ebpfAvailable — an operator can triage findings a
	// now-disabled sentry already recorded. nil (both Postgres and the
	// in-memory fallback failed to construct) reports Unavailable rather
	// than panicking, same as badDestRule.
	store threatdetect.FindingReader

	// flowLog backs QueryFlowHistory (#3709). nil when the operator has not
	// opted in (CONTAINARIUM_THREAT_FLOWLOG_HOURS): the RPC then reports
	// FailedPrecondition rather than an empty answer that would read as
	// "no box contacted it".
	flowLog *threatdetect.FlowLog

	// policies and responder back the process-policy RPCs (#2636); see
	// threatdetect_policy_server.go. Either may be nil.
	policies *threatdetect.ProcessPolicyStore
	// filePolicies backs the file-policy RPCs (#4005, design #4002).
	execPinner   execAllowPinner
	filePolicies *threatdetect.FilePolicyStore
	// filePolicyEvents is the kernel decision stream behind
	// StreamFilePolicyEvents (#4014); nil until wired.
	filePolicyEvents filePolicyEventSource
	// workspaceWatches backs Get/SetWorkspaceWatch (#4377); nil without a database.
	workspaceWatches workspaceWatchStore
	miningCfg        *threatdetect.MiningThresholdsConfig
	responder        *ProcessResponder

	// minerSigRule backs the miner-signature RPCs (#2638); like badDestRule
	// it exists whether or not the sentry is armed. See
	// threatdetect_minersig_server.go.
	minerSigRule *threatdetect.MinerSignatureRule

	mu                sync.Mutex // guards the fields below — SetUnavailable / SetCPUSamplerStatus run after Start()
	ebpfAvailable     bool       // eBPF object loaded (networkPolicyEnforcer != nil) AND still running
	unavailableReason string
	cpuSamplerStatus  string                  // GetSentryStatus.cpu_sampler (#2645); "" until wired
	execTelemetry     execTelemetrySource     // exec telemetry (#2637); nil until wired
	fileOpenTelemetry fileOpenTelemetrySource // file-open telemetry (#3913); nil until wired
	execHash          execHashSource          // miner-signature exec hasher (#2768); nil until wired

	// responderDegradedReason is why the process responder is ALERT-only
	// ("" when it can apply THROTTLE/FREEZE). Reported as DEGRADED even when
	// the finding store itself is persisted (#2719).
	responderDegradedReason string
}

// execTelemetrySource is what the server needs from the ExecWatcher (#2637):
// its status line, the kernel's lost count, and a subscription for
// StreamExecEvents. An interface so the handler is testable with a fake.
type execTelemetrySource interface {
	Status() string
	Lost() int64
	Subscribe(container string, since time.Duration, buffer int) (replay []ExecEventRecord, ch <-chan ExecEventRecord, cancel func())
}

// execHashSource is what the server reads from the exec hasher (#2768): the
// count of hash requests dropped on a full queue.
type execHashSource interface {
	Dropped() int64
}

// SetExecHashSource wires the exec hasher: GetSentryStatus reports its
// Dropped as exec_hashes_dropped.
func (s *ThreatDetectionServer) SetExecHashSource(src execHashSource) {
	s.mu.Lock()
	s.execHash = src
	s.mu.Unlock()
}

// NewThreatDetectionServer builds the server. engine must be non-nil iff
// sentryEnabled && ebpfAvailable — the constructor doesn't re-derive that
// invariant, the daemon wiring (dual_server.go) is the one place that
// decides whether to construct an Engine at all. unavailableReason is
// surfaced verbatim on GetSentryStatus when !ebpfAvailable; it's ignored
// otherwise.
func NewThreatDetectionServer(engine *threatdetect.Engine, sentryEnabled, ebpfAvailable bool, unavailableReason string) *ThreatDetectionServer {
	return &ThreatDetectionServer{
		engine:            engine,
		sentryEnabled:     sentryEnabled,
		ebpfAvailable:     ebpfAvailable,
		unavailableReason: unavailableReason,
	}
}

// SetFlowLog wires the opt-in flow log (#3709). nil leaves QueryFlowHistory
// reporting that the log is off.
func (s *ThreatDetectionServer) SetFlowLog(l *threatdetect.FlowLog) {
	s.mu.Lock()
	s.flowLog = l
	s.mu.Unlock()
}

// SetCPUSamplerStatus records which source feeds the mining-behavior
// rule's CPU samples (#2645) — "metrics-collector", "standalone (30s)" or
// "unavailable (<reason>)" — surfaced as GetSentryStatus.cpu_sampler.
func (s *ThreatDetectionServer) SetCPUSamplerStatus(status string) {
	s.mu.Lock()
	s.cpuSamplerStatus = status
	s.mu.Unlock()
}

// SetExecTelemetry wires the exec watcher (#2637): GetSentryStatus reports
// its Status as exec_telemetry and its Lost as exec_events_lost, and
// StreamExecEvents subscribes to it. nil (never constructed) reads as
// "unavailable (not started)".
func (s *ThreatDetectionServer) SetExecTelemetry(src execTelemetrySource) {
	s.mu.Lock()
	s.execTelemetry = src
	s.mu.Unlock()
}

// SetBadDestinationRule wires the known-bad-destination rule (#1641) into
// the server's List/Add/RemoveBadDestination handlers. Separate from
// NewThreatDetectionServer's constructor args because the rule is
// constructed independent of whether the sentry itself is enabled — an
// operator can curate the list before ever setting
// CONTAINARIUM_THREAT_SENTRY. nil is valid (construction failure); the
// three handlers report that explicitly rather than panicking.
func (s *ThreatDetectionServer) SetBadDestinationRule(r *threatdetect.BadDestinationRule) {
	s.badDestRule = r
}

// SetFindingStore wires the finding store (#1643) into ListFindings and
// ResolveFinding — *threatdetect.FindingStore (Postgres) or
// *threatdetect.MemFindingStore (degraded) both satisfy FindingReader. nil
// is valid (neither store could be constructed); the two handlers report
// that explicitly rather than panicking.
func (s *ThreatDetectionServer) SetFindingStore(store threatdetect.FindingReader) {
	s.store = store
}

// SetUnavailable flips the server to UNAVAILABLE after construction — for
// when the enforcer that was present at construction time (ebpfAvailable
// was computed true) later fails to actually start. Without this, a daemon
// that logged "enforcer failed to start, continuing without it" would still
// report sentry status OK: exactly the "silently detecting nothing" gap the
// design doc says to never allow.
func (s *ThreatDetectionServer) SetUnavailable(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ebpfAvailable = false
	s.unavailableReason = reason
}

// SetResponderDegraded records why the process responder (#2636) will not
// apply a response — it runs ALERT-only — or "" when it can. A non-empty
// reason turns an otherwise-OK status DEGRADED, so an operator who set
// THROTTLE or FREEZE sees that the policy is inert, and the sentry-health
// loop raises a finding for it (#2719). The reason becomes part of the
// finding subject, so it must be stable: name the fault, not the error text.
func (s *ThreatDetectionServer) SetResponderDegraded(reason string) {
	s.mu.Lock()
	s.responderDegradedReason = reason
	s.mu.Unlock()
}

// processResponderDegradedReason derives SetResponderDegraded's reason from
// the daemon wiring: findingsPersisted is the finding store on Postgres,
// actionsPersisted the security_actions store on Postgres, disabledReason
// non-empty when the responder could not be constructed at all. Every
// condition that leaves the responder ALERT-only (or absent) has a reason.
//
// The !findingsPersisted cause never reaches an operator: the engine is then
// degraded too, and sentryStatus's engine-degraded branch takes precedence
// with degradedNoPersistenceReason. It is kept so this function stays a
// complete account of why the responder cannot act.
func processResponderDegradedReason(findingsPersisted, actionsPersisted bool, disabledReason string) string {
	switch {
	case disabledReason != "":
		return responderCauseDisabledPrefix + disabledReason
	case !findingsPersisted:
		return responderCauseNoFindingPersistence
	case !actionsPersisted:
		return responderCauseActionStoreUnavailable
	}
	return ""
}

// Causes processResponderDegradedReason reports; each is stable because it
// becomes part of the sentry-health finding subject.
const (
	responderCauseDisabledPrefix         = "process responder disabled: "
	responderCauseNoFindingPersistence   = "finding store has no persistence"
	responderCauseActionStoreUnavailable = "security_actions store unavailable"
)

// degradedNoPersistenceReason is the GetSentryStatus reason when findings
// (and therefore process-policy responses) have no Postgres persistence.
const degradedNoPersistenceReason = "DEGRADED (no persistence): responses disabled"

// GetSentryStatus reports the detection engine's on/off state and every
// registered rule's health. Never silently reports "no findings" for a
// backend that can't detect anything — DISABLED and UNAVAILABLE are
// distinct, explicit states from OK/DEGRADED (design doc).
func (s *ThreatDetectionServer) GetSentryStatus(ctx context.Context, _ *pb.GetSentryStatusRequest) (*pb.GetSentryStatusResponse, error) {
	// Reveals whether the eBPF threat sentry is enabled and, if not, why —
	// telling an attacker which detection is off (#1718).
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil { // host-wide
		return nil, err
	}
	return s.sentryStatus(), nil
}

// ListBadDestinations returns the merged baseline + operator-added
// known-bad-destination list the bad-destination rule (#1641) matches
// against.
func (s *ThreatDetectionServer) ListBadDestinations(ctx context.Context, _ *pb.ListBadDestinationsRequest) (*pb.ListBadDestinationsResponse, error) {
	// The blocklist's current entries. Reading is far less damaging than the
	// mutations gated in #1717, but it still shows what is being watched for.
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil { // host-wide
		return nil, err
	}
	if s.badDestRule == nil {
		return nil, status.Errorf(codes.Unavailable, "bad-destination rule not available")
	}
	entries := s.badDestRule.ListDestinations()
	out := make([]*pb.BadDestinationEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, &pb.BadDestinationEntry{Cidr: e.CIDR, Label: e.Label, Source: e.Source})
	}
	return &pb.ListBadDestinationsResponse{Entries: out}, nil
}

// AddBadDestination adds an operator-supplied entry, effective immediately
// and (when a DaemonConfigStore is configured) persisted across restarts —
// no daemon rebuild required.
func (s *ThreatDetectionServer) AddBadDestination(ctx context.Context, req *pb.AddBadDestinationRequest) (*pb.AddBadDestinationResponse, error) {
	// Platform-wide security control, so BOTH gates (#1717). security:write
	// matches this file's own neighbours (ListFindings/ResolveFinding); the
	// admin role is the additional one, because unlike a finding this is not
	// tenant data — the blocklist protects the whole fleet, and a scoped
	// non-admin token has no business editing it.
	//
	// Removing an entry is the dangerous direction: adding a bad CIDR is a
	// nuisance a tenant would notice immediately, while deleting one silently
	// disables a detection rule and nothing looks wrong afterwards.
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if s.badDestRule == nil {
		return nil, status.Errorf(codes.Unavailable, "bad-destination rule not available")
	}
	if req.GetCidr() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "cidr is required")
	}
	entry, err := s.badDestRule.AddDestination(ctx, req.GetCidr(), req.GetLabel())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return &pb.AddBadDestinationResponse{
		Entry: &pb.BadDestinationEntry{Cidr: entry.CIDR, Label: entry.Label, Source: entry.Source},
	}, nil
}

// RemoveBadDestination removes a previously operator-added entry. Baseline
// entries cannot be removed — see BadDestinationRule.RemoveDestination.
func (s *ThreatDetectionServer) RemoveBadDestination(ctx context.Context, req *pb.RemoveBadDestinationRequest) (*pb.RemoveBadDestinationResponse, error) {
	// Platform-wide security control, so BOTH gates (#1717). security:write
	// matches this file's own neighbours (ListFindings/ResolveFinding); the
	// admin role is the additional one, because unlike a finding this is not
	// tenant data — the blocklist protects the whole fleet, and a scoped
	// non-admin token has no business editing it.
	//
	// Removing an entry is the dangerous direction: adding a bad CIDR is a
	// nuisance a tenant would notice immediately, while deleting one silently
	// disables a detection rule and nothing looks wrong afterwards.
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if s.badDestRule == nil {
		return nil, status.Errorf(codes.Unavailable, "bad-destination rule not available")
	}
	if req.GetCidr() == "" {
		return nil, status.Errorf(codes.InvalidArgument, "cidr is required")
	}
	if err := s.badDestRule.RemoveDestination(ctx, req.GetCidr()); err != nil {
		if isBadDestNotFound(err) {
			return nil, status.Errorf(codes.NotFound, "%v", err)
		}
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return &pb.RemoveBadDestinationResponse{}, nil
}

// ListFindings lists security findings, most recently seen first, one page
// at a time: a full read follows next_page_token until it comes back empty
// (#3937). Tenant-scoped the same way ContainerServer.ListContainers scopes
// by username: a non-admin caller's tenant_id filter is forced to their own
// subject, and an explicit different tenant_id is denied — findings are the
// same "who can see whose stuff" boundary as containers. The page token is
// only a position, so every page is scoped again.
func (s *ThreatDetectionServer) ListFindings(ctx context.Context, req *pb.ListFindingsRequest) (*pb.ListFindingsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, status.Errorf(codes.Unavailable, "finding store not available")
	}
	subject, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject")
	}
	tenantID := req.GetTenantId()
	if !auth.HasRole(roles, auth.RoleAdmin) {
		if tenantID != "" && tenantID != subject {
			return nil, status.Error(codes.PermissionDenied, "not authorized for this tenant")
		}
		tenantID = subject
	}

	filter := threatdetect.ListFilter{
		Severity: req.GetSeverity(),
		TenantID: tenantID,
		Limit:    int(req.GetLimit()),
	}
	if req.GetState() != pb.FindingState_FINDING_STATE_UNSPECIFIED {
		filter.State = findingStateFromProto(req.GetState())
	}
	if req.GetSince() != nil {
		filter.Since = req.GetSince().AsTime()
	}
	if token := req.GetPageToken(); token != "" {
		after, err := threatdetect.DecodePageToken(token)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "page_token: %v", err)
		}
		filter.After = &after
	}

	findings, next, err := threatdetect.ListPage(ctx, s.store, filter)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list findings: %v", err)
	}
	out := make([]*pb.Finding, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.ToProto())
	}
	resp := &pb.ListFindingsResponse{Findings: out}
	if next != nil {
		resp.NextPageToken = threatdetect.EncodePageToken(*next)
	}
	return resp, nil
}

// maxFlowHistoryLimit and defaultFlowHistoryLimit bound QueryFlowHistory.
const (
	defaultFlowHistoryLimit = 100
	maxFlowHistoryLimit     = 500
)

// QueryFlowHistory answers "which box contacted this destination, and when"
// from the opt-in flow log (#3709). Tenant-scoped exactly like ListFindings: a
// non-admin caller's tenant is forced to their own subject, and asking for
// another tenant's is denied.
func (s *ThreatDetectionServer) QueryFlowHistory(ctx context.Context, req *pb.QueryFlowHistoryRequest) (*pb.QueryFlowHistoryResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	s.mu.Lock()
	fl := s.flowLog
	s.mu.Unlock()
	if fl == nil {
		return nil, status.Errorf(codes.FailedPrecondition,
			"the flow log is not enabled; set CONTAINARIUM_THREAT_FLOWLOG_HOURS on the daemon and restart")
	}
	subject, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject")
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(req.GetDstIp()))
	if err != nil || !dst.Is4() {
		return nil, status.Errorf(codes.InvalidArgument, "dst_ip must be an IPv4 address, got %q", req.GetDstIp())
	}
	if req.GetDstPort() > 65535 {
		return nil, status.Errorf(codes.InvalidArgument, "dst_port %d is out of range", req.GetDstPort())
	}
	tenantID := req.GetTenantId()
	if !auth.HasRole(roles, auth.RoleAdmin) {
		if tenantID != "" && tenantID != subject {
			return nil, status.Error(codes.PermissionDenied, "not authorized for this tenant")
		}
		tenantID = subject
	}
	limit := int(req.GetLimit())
	if limit <= 0 || limit > maxFlowHistoryLimit {
		limit = defaultFlowHistoryLimit
	}
	q := threatdetect.FlowLogQuery{Dst: dst, Dport: uint16(req.GetDstPort()), TenantID: tenantID, Limit: limit} // #nosec G115 -- bounded above
	if req.GetSince() != nil {
		q.Since = req.GetSince().AsTime()
	}
	if req.GetUntil() != nil {
		q.Until = req.GetUntil().AsTime()
	}
	entries, covered := fl.Query(time.Now(), q)
	if covered.IsZero() {
		// The log is on but has not received a single flow poll (the enforcer
		// failed to start, or no flow source is wired), so it can vouch for
		// nothing. An empty answer here would read as "no box did it".
		return nil, status.Errorf(codes.FailedPrecondition,
			"the flow log is enabled but has not received any flow data yet; check that the network-policy enforcer is running")
	}
	out := &pb.QueryFlowHistoryResponse{
		CoveredSince:     timestamppb.New(covered),
		RetentionSeconds: int64(fl.Retention() / time.Second),
		Entries:          make([]*pb.FlowHistoryEntry, 0, len(entries)),
	}
	for _, e := range entries {
		out.Entries = append(out.Entries, &pb.FlowHistoryEntry{
			Container:   e.Container,
			TenantId:    e.TenantID,
			SrcIp:       e.Src.String(),
			DstIp:       e.Dst.String(),
			DstPort:     uint32(e.Dport),
			Protocol:    flowLogProtocol(e.Proto),
			FirstSeen:   timestamppb.New(e.FirstSeen),
			LastSeen:    timestamppb.New(e.LastSeen),
			Bytes:       int64(e.Bytes),   // #nosec G115 -- one flow's counters
			Packets:     int64(e.Packets), // #nosec G115 -- one flow's counters
			LikelyReply: e.LikelyReply(),
		})
	}
	return out, nil
}

// flowLogProtocol maps an IP protocol number to the wire enum;
// FLOW_PROTOCOL_UNSPECIFIED for one that is not TCP, UDP or ICMP.
func flowLogProtocol(p uint8) pb.FlowProtocol {
	switch p {
	case 1:
		return pb.FlowProtocol_FLOW_PROTOCOL_ICMP
	case 6:
		return pb.FlowProtocol_FLOW_PROTOCOL_TCP
	case 17:
		return pb.FlowProtocol_FLOW_PROTOCOL_UDP
	}
	return pb.FlowProtocol_FLOW_PROTOCOL_UNSPECIFIED
}

// ResolveFinding transitions an open finding to resolved. Scoped like
// ListFindings: an admin may resolve any finding, any other caller only a
// finding of their own tenant. A finding that is not theirs (another tenant's,
// or a host-level one with no tenant) is reported as not found, exactly as an
// id that does not exist, so the call reveals nothing about it and the store
// is never asked to change it.
func (s *ThreatDetectionServer) ResolveFinding(ctx context.Context, req *pb.ResolveFindingRequest) (*pb.ResolveFindingResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, status.Errorf(codes.Unavailable, "finding store not available")
	}
	if req.GetId() <= 0 {
		return nil, status.Errorf(codes.InvalidArgument, "id is required")
	}
	subject, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject")
	}
	if !auth.HasRole(roles, auth.RoleAdmin) {
		existing, err := s.store.Get(ctx, req.GetId())
		switch {
		case err == nil && existing != nil && existing.TenantID == subject:
			// Their own finding: carry on.
		case err == nil || errors.Is(err, threatdetect.ErrFindingNotFound):
			return nil, status.Errorf(codes.NotFound, "%v", threatdetect.ErrFindingNotFound)
		default:
			return nil, status.Errorf(codes.Internal, "resolve finding: %v", err)
		}
	}
	f, err := s.store.Resolve(ctx, req.GetId())
	if err != nil {
		switch {
		case errors.Is(err, threatdetect.ErrFindingNotFound):
			return nil, status.Errorf(codes.NotFound, "%v", err)
		case errors.Is(err, threatdetect.ErrFindingNotOpen):
			return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
		default:
			return nil, status.Errorf(codes.Internal, "resolve finding: %v", err)
		}
	}
	return &pb.ResolveFindingResponse{Finding: f.ToProto()}, nil
}

// findingStateFromProto converts the wire enum to the store's string-typed
// state — the store's FindingState is a Go string type (matches the
// security_findings.state column), not the proto enum.
func findingStateFromProto(s pb.FindingState) threatdetect.FindingState {
	switch s {
	case pb.FindingState_FINDING_STATE_OPEN:
		return threatdetect.FindingStateOpen
	case pb.FindingState_FINDING_STATE_RESOLVED:
		return threatdetect.FindingStateResolved
	default:
		return ""
	}
}

// isBadDestNotFound reports whether err is BadDestinationRule.RemoveDestination's
// "not found among operator-added entries" case, so RemoveBadDestination can
// map it to codes.NotFound instead of InvalidArgument. Matched by message
// content rather than a sentinel error: threatdetect intentionally returns
// plain fmt.Errorf here (see rule_baddest.go) since this is the only caller
// that needs to distinguish it.
func isBadDestNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not found among operator-added entries")
}

// sentryStatus computes GetSentryStatus's response without the auth gate,
// for in-process callers: the sentry-health loop (#2634) reads it every tick
// and uses Reason verbatim as its finding's subject, so the finding and
// `containarium security sentry status` always name the same fault.
func (s *ThreatDetectionServer) sentryStatus() *pb.GetSentryStatusResponse {
	s.mu.Lock()
	ebpfAvailable, unavailableReason := s.ebpfAvailable, s.unavailableReason
	s.mu.Unlock()

	switch {
	case !s.sentryEnabled:
		return &pb.GetSentryStatusResponse{
			State:  pb.SentryState_SENTRY_STATE_DISABLED,
			Reason: "CONTAINARIUM_THREAT_SENTRY is not set",
		}
	case !ebpfAvailable:
		reason := unavailableReason
		if reason == "" {
			reason = "eBPF object not loaded"
		}
		return &pb.GetSentryStatusResponse{
			State:  pb.SentryState_SENTRY_STATE_UNAVAILABLE,
			Reason: reason,
		}
	case s.engine == nil:
		// Enabled + available implies an engine was constructed; this is a
		// wiring bug in dual_server.go, not a runtime condition an operator
		// caused — surfaced as UNAVAILABLE rather than a 500, since it's the
		// same "nothing is watching" fact from the operator's point of view.
		return &pb.GetSentryStatusResponse{
			State:  pb.SentryState_SENTRY_STATE_UNAVAILABLE,
			Reason: "sentry engine not constructed",
		}
	}

	s.mu.Lock()
	cpuSampler := s.cpuSamplerStatus
	execSrc := s.execTelemetry
	fileOpenSrc := s.fileOpenTelemetry
	filePolicySrc := s.filePolicyEvents
	hashSrc := s.execHash
	responderReason := s.responderDegradedReason
	s.mu.Unlock()
	var hashesDropped int64
	if hashSrc != nil {
		hashesDropped = hashSrc.Dropped()
	}
	if cpuSampler == "" {
		cpuSampler = cpuSamplerNotStartedStatus
	}
	execStatus, execLost := execTelemetryNotStartedStatus, int64(0)
	if execSrc != nil {
		execStatus, execLost = execSrc.Status(), execSrc.Lost()
	}
	fileOpenStatus, fileOpenLost := fileOpenTelemetryNotStartedStatus, int64(0)
	if fileOpenSrc != nil {
		fileOpenStatus, fileOpenLost = fileOpenSrc.Status(), fileOpenSrc.Lost()
	}
	var wsLost, wsUnresolved int64
	if ws, ok := fileOpenSrc.(workspaceLossSource); ok {
		wsLost, wsUnresolved = ws.WorkspaceLost()
	}

	filePolicyStatus := "unavailable (not started)"
	var filePolicyCounters *pb.FilePolicyCounters
	var filePolicyHook pb.FilePolicyHookPath
	var filePolicyUnavailable []*pb.FilePolicyUnavailableBox
	if filePolicySrc != nil {
		filePolicyStatus = filePolicySrc.Status()
		if filePolicyStatus == "ok" {
			filePolicyHook = filePolicySrc.HookPath()
			filePolicyUnavailable = filePolicySrc.UnavailableBoxes()
		}
		if c, ok := filePolicySrc.Counters(); ok && filePolicyStatus == "ok" {
			filePolicyCounters = &pb.FilePolicyCounters{
				Decisions: int64(c.Decisions), Emitted: int64(c.Emitted), Suppressed: int64(c.Suppressed), // #nosec G115 -- counters stay far below 2^63
				RingFull: int64(c.RingFull), Allowed: int64(c.Allowed), // #nosec G115 -- same
			}
		}
	}

	degraded, ruleStatus := s.engine.Status()
	state := pb.SentryState_SENTRY_STATE_OK
	reason := ""
	if degraded {
		state = pb.SentryState_SENTRY_STATE_DEGRADED
		// The process responder (#2636) shares this condition: with no
		// persistence it cannot record what it changed, so it is ALERT-only.
		reason = degradedNoPersistenceReason
	} else if responderReason != "" {
		// Findings persist, but the responder is ALERT-only for another
		// reason (security_actions store failed, responder not built):
		// a THROTTLE/FREEZE policy is inert, which is not OK (#2719).
		state = pb.SentryState_SENTRY_STATE_DEGRADED
		reason = "DEGRADED (" + responderReason + "): responses disabled"
	}
	rules := make([]*pb.RuleStatus, 0, len(ruleStatus))
	reasons := []string{}
	if reason != "" {
		reasons = append(reasons, reason)
	}
	for _, r := range ruleStatus {
		rs := &pb.RuleStatus{Rule: r.Rule, Healthy: r.Healthy, LastError: r.LastError}
		if !r.LastErrorAt.IsZero() {
			rs.LastErrorAt = timestamppb.New(r.LastErrorAt)
		}
		rules = append(rules, rs)
		if !r.Healthy {
			// A panicking rule leaves the state OK (the others keep running)
			// but must still show up in the reason, or the status reads clean
			// while the sentry-health loop holds a finding open (#2634). The
			// loop's finding subject drops the ": <last_error>" tail.
			reasons = append(reasons, ruleUnhealthyPrefix(r.Rule)+": "+r.LastError)
		}
	}
	return &pb.GetSentryStatusResponse{
		State:              state,
		Reason:             strings.Join(reasons, "; "),
		Rules:              rules,
		CpuSampler:         cpuSampler,
		ExecTelemetry:      execStatus,
		ExecEventsLost:     execLost,
		ExecHashesDropped:  hashesDropped,
		FileOpenTelemetry:  fileOpenStatus,
		FileOpenEventsLost: fileOpenLost,
		FilePolicy:         filePolicyStatus,
		FilePolicyCounters: filePolicyCounters,
		FilePolicyHookPath: filePolicyHook,

		FilePolicyUnavailableBoxes: filePolicyUnavailable,

		WorkspaceOpenEventsLost:      wsLost,
		WorkspaceOpenPathsUnresolved: wsUnresolved,
	}
}

// workspaceLossSource is the workspace watch's half of the file-open
// watcher (#4377): the kernel's ring-full and unresolved-path counts.
type workspaceLossSource interface {
	WorkspaceLost() (lost, unresolved int64)
}

// StreamExecEvents streams attributed exec events from the host-side exec
// telemetry (#2637): a replay of the watcher's in-memory ring for `since`,
// then — with `follow` — live events until the client goes away. Admin +
// security:read, like the other fleet-wide security verbs: an exec stream
// shows every tenant's process names and arguments. UNAVAILABLE when exec
// telemetry is not running here (the reason is the status line); a
// subscriber that falls behind is disconnected with RESOURCE_EXHAUSTED
// rather than ever stalling the kernel ring consumer. When exec telemetry
// stops (daemon shutdown) or its consumer fails, an open --follow stream
// ends with UNAVAILABLE instead of holding up GracefulStop.
func (s *ThreatDetectionServer) StreamExecEvents(req *pb.StreamExecEventsRequest, stream pb.ThreatDetectionService_StreamExecEventsServer) error {
	ctx := stream.Context()
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return err
	}
	s.mu.Lock()
	src := s.execTelemetry
	s.mu.Unlock()
	if src == nil {
		return status.Errorf(codes.Unavailable, "exec telemetry %s", execTelemetryNotStartedStatus)
	}
	if st := src.Status(); st != execTelemetryOK {
		return status.Errorf(codes.Unavailable, "exec telemetry %s", st)
	}
	var since time.Duration
	if req.GetSince() != nil {
		since = req.GetSince().AsDuration()
	}
	replay, ch, cancel := src.Subscribe(req.GetContainer(), since, execSubscriberBuffer)
	defer cancel()
	for _, rec := range replay {
		if err := stream.Send(&pb.StreamExecEventsResponse{Event: execEventProto(rec)}); err != nil {
			return err
		}
	}
	if !req.GetFollow() {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case rec, ok := <-ch:
			if !ok {
				// The watcher closes a subscription for two reasons: exec
				// telemetry stopped (daemon shutdown, consumer failure — the
				// status has left "ok" first) or this subscriber fell behind.
				if st := src.Status(); st != execTelemetryOK {
					return status.Errorf(codes.Unavailable, "exec telemetry %s", st)
				}
				return status.Error(codes.ResourceExhausted, "exec-events subscriber fell behind and was dropped (the ring consumer never waits); reconnect")
			}
			if err := stream.Send(&pb.StreamExecEventsResponse{Event: execEventProto(rec)}); err != nil {
				return err
			}
		}
	}
}

// execEventProto renders one attributed exec record as the wire message.
func execEventProto(rec ExecEventRecord) *pb.ExecEvent {
	return &pb.ExecEvent{
		Container: rec.Container,
		TenantId:  rec.TenantID,
		At:        timestamppb.New(rec.At),
		Exec: &pb.ExecEvidence{
			Pid:           rec.Event.HostPID,
			Ppid:          rec.Event.PPID,
			Uid:           rec.Event.UID,
			Comm:          rec.Event.Comm,
			Filename:      rec.Event.Filename,
			Argv:          rec.Event.ArgvString(),
			ArgvTruncated: rec.Event.ArgvTruncated,
		},
	}
}
