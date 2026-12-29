package server

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Get/SetFilePolicy and StreamFilePolicyEvents (#4003, #4005, design and
// decisions in #4002). Get and Set run over FilePolicyStore. The event stream is
// still a stub (Unavailable) until an event source is wired; its gates are final
// and must not be loosened.

// SetFilePolicyStore wires the policy store. nil is valid (no store): the two
// policy handlers then report Unavailable.
func (s *ThreatDetectionServer) SetFilePolicyStore(store *threatdetect.FilePolicyStore) {
	s.filePolicies = store
}

// GetFilePolicy returns the file policy stored at one level (backend default,
// or one container's override) and the effective policy there. Same gate as
// GetProcessPolicy.
func (s *ThreatDetectionServer) GetFilePolicy(ctx context.Context, req *pb.GetFilePolicyRequest) (*pb.GetFilePolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if err := authorizeContainerRead(ctx, req.GetContainer()); err != nil {
		return nil, err
	}
	if s.filePolicies == nil {
		return nil, status.Errorf(codes.Unavailable, "file policy store not available")
	}
	container := req.GetContainer()
	var stored *pb.FilePolicy
	var err error
	if container == "" {
		stored, err = s.filePolicies.Default(ctx)
	} else {
		stored, err = s.filePolicies.Override(ctx, container)
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read file policy: %v", err)
	}
	effective, err := s.filePolicies.Effective(ctx, container)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "resolve file policy: %v", err)
	}
	return &pb.GetFilePolicyResponse{
		Policy:     stored,
		IsOverride: container != "" && stored != nil,
		Effective:  effective,
	}, nil
}

// SetFilePolicy writes the backend default or one container's override,
// replacing it wholesale. Both gates, like SetProcessPolicy: the policy decides
// what a tenant's box may open or run, so a scoped non-admin token may not set
// it. A policy with more entries than the kernel map can hold is refused whole
// with a typed FilePolicyErrorDetail (KEY_MAP_FULL), never truncated.
func (s *ThreatDetectionServer) SetFilePolicy(ctx context.Context, req *pb.SetFilePolicyRequest) (*pb.SetFilePolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if s.filePolicies == nil {
		return nil, status.Errorf(codes.Unavailable, "file policy store not available")
	}
	container := req.GetContainer()
	if req.GetClearOverride() {
		if container == "" {
			return nil, status.Errorf(codes.InvalidArgument, "clear_override requires container")
		}
		if err := s.filePolicies.ClearOverride(ctx, container); err != nil {
			return nil, status.Errorf(codes.Internal, "clear file policy override: %v", err)
		}
	} else {
		// Validate first, so everything the store returns afterwards is a
		// persistence failure (Internal), never a bad request.
		if err := threatdetect.ValidateFilePolicy(req.GetPolicy()); err != nil {
			if errors.Is(err, threatdetect.ErrFilePolicyTooLarge) {
				return nil, keyMapFullStatus(err)
			}
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
		policy := req.GetPolicy()
		if policy.GetExecMode() == pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST {
			pinned, err := s.pinExecAllow(ctx, container, policy)
			if err != nil {
				return nil, err
			}
			policy = pinned
		}
		var err error
		if container == "" {
			err = s.filePolicies.SetDefault(ctx, policy)
		} else {
			err = s.filePolicies.SetOverride(ctx, container, policy)
		}
		if err != nil {
			return nil, status.Errorf(codes.Internal, "set file policy: %v", err)
		}
	}
	effective, err := s.filePolicies.Effective(ctx, container)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "resolve file policy: %v", err)
	}
	return &pb.SetFilePolicyResponse{Effective: effective}, nil
}

// execAllowPinner turns the programs an operator names into pinned files, as
// the box holds them now (#4009).
type execAllowPinner interface {
	Pin(ctx context.Context, container string, admit []*pb.FilePolicyExecAdmit) ([]*pb.FilePolicyExecAdmit, error)
}

// SetExecAllowPinner wires the pinner; without one an allow list is refused.
func (s *ThreatDetectionServer) SetExecAllowPinner(p execAllowPinner) { s.execPinner = p }

func (s *ThreatDetectionServer) pinExecAllow(ctx context.Context, container string, policy *pb.FilePolicy) (*pb.FilePolicy, error) {
	if container == "" {
		return nil, status.Error(codes.InvalidArgument, "an exec allow list is set per container, not as the backend default")
	}
	if s.execPinner == nil {
		return nil, status.Error(codes.Unavailable, "this daemon cannot read box files, so it cannot pin an exec allow list")
	}
	admit, err := s.execPinner.Pin(ctx, container, policy.GetExecAllow())
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "pin the exec allow list of %q: %v", container, err)
	}
	out := proto.Clone(policy).(*pb.FilePolicy)
	out.ExecAllow = admit
	if err := threatdetect.ValidateFilePolicy(out); err != nil {
		if errors.Is(err, threatdetect.ErrFilePolicyTooLarge) {
			return nil, keyMapFullStatus(err)
		}
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return out, nil
}

// keyMapFullStatus is the typed refusal for a policy that does not fit.
func keyMapFullStatus(err error) error {
	st := status.New(codes.ResourceExhausted, err.Error())
	if withDetail, derr := st.WithDetails(&pb.FilePolicyErrorDetail{
		Reason:  pb.FilePolicyError_FILE_POLICY_ERROR_KEY_MAP_FULL,
		Message: err.Error(),
	}); derr == nil {
		st = withDetail
	}
	return st.Err()
}

// filePolicyEventSource is what the stream needs from FilePolicyEvents (#4014);
// an interface so the handler is testable with a fake.
type filePolicyEventSource interface {
	Status() string
	Counters() (netbpf.FileStats, bool)
	HookPath() pb.FilePolicyHookPath
	UnavailableBoxes() []*pb.FilePolicyUnavailableBox
	Subscribe(container string, since time.Time, buffer int) (replay []FilePolicyRecord, ch <-chan FilePolicyRecord, cancel func())
}

// SetFilePolicyEvents wires the decision stream. nil (never wired) reads as
// "not started".
func (s *ThreatDetectionServer) SetFilePolicyEvents(src filePolicyEventSource) {
	s.mu.Lock()
	s.filePolicyEvents = src
	s.mu.Unlock()
}

// StreamFilePolicyEvents streams matched operations: a replay of the daemon's
// in-memory ring from `since`, then, with `follow`, live events until the client
// goes away. Same gate as StreamFileOpenEvents (security:read + admin: a stream
// shows every tenant's matched files). UNAVAILABLE when the kernel side is not
// running; a subscriber that falls behind is ended with RESOURCE_EXHAUSTED
// rather than ever stalling the ring consumer.
func (s *ThreatDetectionServer) StreamFilePolicyEvents(req *pb.StreamFilePolicyEventsRequest, stream pb.ThreatDetectionService_StreamFilePolicyEventsServer) error {
	ctx := stream.Context()
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return err
	}
	s.mu.Lock()
	src := s.filePolicyEvents
	s.mu.Unlock()
	if src == nil {
		return status.Error(codes.Unavailable, "file policy events unavailable (not started)")
	}
	if st := src.Status(); st != "ok" {
		return status.Errorf(codes.Unavailable, "file policy events %s", st)
	}
	var since time.Time
	if req.GetSince() != nil {
		since = req.GetSince().AsTime()
	}
	replay, ch, cancel := src.Subscribe(req.GetContainer(), since, filePolicySubscriberBuffer)
	defer cancel()
	for _, rec := range replay {
		if err := stream.Send(&pb.StreamFilePolicyEventsResponse{Event: filePolicyEventProto(rec)}); err != nil {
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
				if st := src.Status(); st != "ok" {
					return status.Errorf(codes.Unavailable, "file policy events %s", st)
				}
				return status.Error(codes.ResourceExhausted, "file-policy subscriber fell behind and was dropped (the ring consumer never waits); reconnect")
			}
			if err := stream.Send(&pb.StreamFilePolicyEventsResponse{Event: filePolicyEventProto(rec)}); err != nil {
				return err
			}
		}
	}
}

func filePolicyEventProto(r FilePolicyRecord) *pb.FilePolicyEvent {
	return &pb.FilePolicyEvent{
		Container: r.Container, TenantId: r.TenantID, At: timestamppb.New(r.At), Op: r.Op,
		Decision: r.Decision, PolicyPath: r.PolicyPath, Pid: r.PID, Comm: r.Comm, Inode: r.Inode,
	}
}
