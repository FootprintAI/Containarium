package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync/atomic"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/guardraildropin"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// guardrailHookSetAction is the audit action every successful switch writes.
const guardrailHookSetAction = "guardrail.hook.set"

type guardrailHookAuditDetail struct {
	Enabled  bool   `json:"enabled"`
	Coverage string `json:"coverage"`
}

// guardrailHookManager is the slice of *guardraildropin.Manager served here.
type guardrailHookManager interface {
	SetEnabled(username string, enabled bool) (guardraildropin.BoxCoverage, error)
	SetTraceMode(username string, oneSession bool) (guardraildropin.BoxCoverage, error)
	Coverage(username string) (guardraildropin.BoxCoverage, error)
	List() ([]guardraildropin.BoxCoverage, error)
	Redact(ctx context.Context, req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error)
}

// GuardrailHookServer serves the per-box switch of the managed guardrail
// hook drop-in and its coverage (#3762), and redaction with a box's engine
// (#3969, guardrail_redact_server.go). Set and List are admin-only: the
// switch is the operator's, and a box's own tenant must not be able to turn
// it off. Get and RedactBoxText are open to the box's tenant. A scoped token
// also needs security:write (Set) or security:read (Get, List,
// RedactBoxText).
type GuardrailHookServer struct {
	pb.UnimplementedGuardrailHookServiceServer
	// mgr is set once the daemon has an Incus client; nil on a runtime with
	// no root path into a box.
	mgr   atomic.Pointer[guardrailHookManager]
	audit auditLogger
}

func NewGuardrailHookServer() *GuardrailHookServer { return &GuardrailHookServer{} }

func (s *GuardrailHookServer) SetManager(m guardrailHookManager) { s.mgr.Store(&m) }

// SetAuditStore wires the audit store once the Postgres pool exists. The nil
// check keeps a nil *audit.Store from becoming a non-nil interface.
func (s *GuardrailHookServer) SetAuditStore(store *audit.Store) {
	if store != nil {
		s.audit = store
	}
}

func (s *GuardrailHookServer) manager() (guardrailHookManager, error) {
	if m := s.mgr.Load(); m != nil {
		return *m, nil
	}
	return nil, status.Error(codes.Unavailable, "the guardrail hook drop-in needs the daemon's root path into a box, which this runtime does not have")
}

// guardrailHookNotStaticMessage is what a caller is told when this daemon can
// never install the hook (#3823). Fixed text: the wrapped error names a host
// path, and Get is open to a box's tenant.
const guardrailHookNotStaticMessage = "guardrail hook: this daemon cannot pin its hook binary into a box because the binary is not a static Linux executable; " +
	"build the daemon with CGO_ENABLED=0 or start it with --guardrail-hook-binary pointing at a static containarium binary"

// guardrailHookError maps a manager error. The cause goes to the daemon's
// log only: Get is open to a box's tenant, and an internal error can name
// host paths.
func guardrailHookError(err error) error {
	if errors.Is(err, guardraildropin.ErrBoxNotFound) {
		return status.Error(codes.NotFound, "box not found")
	}
	log.Printf("[guardrail-hook] request failed: %v", err)
	if errors.Is(err, guardraildropin.ErrHookBinaryNotStatic) {
		// Permanent until the operator changes the daemon: a precondition,
		// so a caller does not retry it as if it were transient.
		return status.Error(codes.FailedPrecondition, guardrailHookNotStaticMessage)
	}
	return status.Error(codes.Internal, "guardrail hook: internal error; see the daemon log")
}

func toProtoGuardrailHookBox(b guardraildropin.BoxCoverage) *pb.GuardrailHookBoxCoverage {
	out := &pb.GuardrailHookBoxCoverage{
		Username: b.Username, Enabled: b.Enabled, Coverage: b.Coverage, Detail: b.Detail, ClientVersion: b.ClientVersion,
		ClientInstalled: b.ClientInstalled, EngineNotConfigured: b.EngineNotConfigured, TraceMode: b.TraceMode,
		Cause: b.Cause, SurfacesSeen: b.Surfaces,
	}
	if !b.CheckedAt.IsZero() {
		out.CheckedAt = timestamppb.New(b.CheckedAt)
	}
	return out
}

func (s *GuardrailHookServer) SetGuardrailHook(ctx context.Context, req *pb.SetGuardrailHookRequest) (*pb.SetGuardrailHookResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if req.GetUsername() == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	mgr, err := s.manager()
	if err != nil {
		return nil, err
	}
	box, err := mgr.SetEnabled(req.GetUsername(), req.GetEnabled())
	if err != nil {
		return nil, guardrailHookError(err)
	}
	s.auditSet(ctx, box)
	return &pb.SetGuardrailHookResponse{Box: toProtoGuardrailHookBox(box)}, nil
}

// guardrailTraceSetAction is the audit action every successful trace switch
// writes.
const guardrailTraceSetAction = "guardrail.trace.set"

type guardrailTraceAuditDetail struct {
	Mode string `json:"mode"`
}

// SetBoxTraceMode switches a box's agent task trace (#4383). Admin only, like
// the hook's own switch: it decides what is recorded about a box.
func (s *GuardrailHookServer) SetBoxTraceMode(ctx context.Context, req *pb.SetBoxTraceModeRequest) (*pb.SetBoxTraceModeResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if req.GetUsername() == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	mode := req.GetMode()
	if mode != pb.BoxTraceMode_BOX_TRACE_MODE_OFF && mode != pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION {
		return nil, status.Error(codes.InvalidArgument, "mode must be BOX_TRACE_MODE_OFF or BOX_TRACE_MODE_ONE_SESSION")
	}
	mgr, err := s.manager()
	if err != nil {
		return nil, err
	}
	box, err := mgr.SetTraceMode(req.GetUsername(), mode == pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION)
	if errors.Is(err, guardraildropin.ErrHookOff) {
		return nil, status.Error(codes.FailedPrecondition, "the guardrail hook is switched off for this box, so nothing would record a trace; switch it on first")
	}
	if err != nil {
		return nil, guardrailHookError(err)
	}
	subject, _, _ := auth.SubjectFromGRPCContext(ctx)
	log.Printf("[guardrail-hook] %q set trace mode %s for %q", subject, box.TraceMode, box.Username)
	if s.audit != nil {
		if payload, err := json.Marshal(guardrailTraceAuditDetail{Mode: box.TraceMode.String()}); err == nil {
			if err := s.audit.Log(ctx, &audit.AuditEntry{
				Username: subject, Action: guardrailTraceSetAction, ResourceType: "container", ResourceID: box.Username, Detail: string(payload),
			}); err != nil {
				log.Printf("[guardrail-hook] audit %s for %q: %v", guardrailTraceSetAction, box.Username, err)
			}
		}
	}
	return &pb.SetBoxTraceModeResponse{Box: toProtoGuardrailHookBox(box)}, nil
}

// auditSet records the switch. Best-effort, like guardrail.policy.set: the
// switch is already applied.
func (s *GuardrailHookServer) auditSet(ctx context.Context, box guardraildropin.BoxCoverage) {
	subject, _, _ := auth.SubjectFromGRPCContext(ctx)
	log.Printf("[guardrail-hook] %q set enabled=%t for %q: %s", subject, box.Enabled, box.Username, box.Coverage)
	if s.audit == nil {
		return
	}
	payload, err := json.Marshal(guardrailHookAuditDetail{Enabled: box.Enabled, Coverage: box.Coverage.String()})
	if err != nil {
		return
	}
	if err := s.audit.Log(ctx, &audit.AuditEntry{
		Username: subject, Action: guardrailHookSetAction, ResourceType: "container", ResourceID: box.Username, Detail: string(payload),
	}); err != nil {
		log.Printf("[guardrail-hook] audit %s for %q: %v", guardrailHookSetAction, box.Username, err)
	}
}

func (s *GuardrailHookServer) GetGuardrailHookCoverage(ctx context.Context, req *pb.GetGuardrailHookCoverageRequest) (*pb.GetGuardrailHookCoverageResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if req.GetUsername() == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.GetUsername()); err != nil {
		return nil, err
	}
	mgr, err := s.manager()
	if err != nil {
		return nil, err
	}
	box, err := mgr.Coverage(req.GetUsername())
	if err != nil {
		return nil, guardrailHookError(err)
	}
	return &pb.GetGuardrailHookCoverageResponse{Box: toProtoGuardrailHookBox(box)}, nil
}

func (s *GuardrailHookServer) ListGuardrailHookCoverage(ctx context.Context, _ *pb.ListGuardrailHookCoverageRequest) (*pb.ListGuardrailHookCoverageResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	mgr, err := s.manager()
	if err != nil {
		return nil, err
	}
	boxes, err := mgr.List()
	if err != nil {
		return nil, guardrailHookError(err)
	}
	out := &pb.ListGuardrailHookCoverageResponse{}
	for _, b := range boxes {
		out.Boxes = append(out.Boxes, toProtoGuardrailHookBox(b))
	}
	return out, nil
}
