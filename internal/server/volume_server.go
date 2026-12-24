package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/volume"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// VolumeServer implements the gRPC VolumeService. Incus uses CephFS custom
// volumes; Kubernetes uses RWX PVCs in the authenticated tenant namespace.
type VolumeServer struct {
	pb.UnimplementedVolumeServiceServer
	backend volume.Backend
	runtime string
}

// NewVolumeServer builds the backend for the selected box runtime. If the
// runtime dependencies are unavailable it still registers and returns clear
// errors rather than exposing a partially working service.
func NewVolumeServer(runtime string) *VolumeServer {
	if runtime == RuntimeK8s {
		backend, err := newK8sBackend()
		if err != nil {
			log.Printf("[volume] Kubernetes backend unavailable (%v); shared-volume calls will error", err)
			return &VolumeServer{backend: unavailableVolumeBackend{err}, runtime: runtime}
		}
		volumeBackend, ok := backend.(volume.Backend)
		if !ok {
			err := fmt.Errorf("kubernetes backend does not implement VolumeService")
			log.Printf("[volume] %v", err)
			return &VolumeServer{backend: unavailableVolumeBackend{err}, runtime: runtime}
		}
		return &VolumeServer{backend: volumeBackend, runtime: runtime}
	}
	runner, err := volume.NewCLIRunner()
	if err != nil {
		log.Printf("[volume] incus CLI unavailable (%v); shared-volume calls will error", err)
		return &VolumeServer{backend: volume.IncusBackend{Manager: volume.NewManager(unavailableRunner{err})}, runtime: runtime}
	}
	return &VolumeServer{backend: volume.IncusBackend{Manager: volume.NewManager(runner)}, runtime: runtime}
}

type unavailableVolumeBackend struct{ err error }

func (u unavailableVolumeBackend) SharedVolumesSupported(context.Context, string) (string, bool, string) {
	return "", false, fmt.Sprintf("shared-volume backend unavailable: %v", u.err)
}
func (u unavailableVolumeBackend) CreateVolume(context.Context, string, string, int64, string) (*volume.Volume, error) {
	return nil, u.err
}
func (u unavailableVolumeBackend) ListVolumes(context.Context, string, string) ([]volume.Volume, error) {
	return nil, u.err
}
func (u unavailableVolumeBackend) GetVolume(context.Context, string, string, string) (*volume.Volume, error) {
	return nil, u.err
}
func (u unavailableVolumeBackend) DeleteVolume(context.Context, string, string, string, bool) error {
	return u.err
}
func (u unavailableVolumeBackend) AttachVolume(context.Context, string, string, string, string, string, bool) error {
	return u.err
}
func (u unavailableVolumeBackend) DetachVolume(context.Context, string, string, string) error {
	return u.err
}

// unavailableRunner makes every Manager call fail with a stable message
// when incus isn't installed, rather than nil-panicking.
type unavailableRunner struct{ err error }

func (u unavailableRunner) Run(args ...string) (string, error) { return "", u.err }

func (s *VolumeServer) CreateVolume(ctx context.Context, req *pb.CreateVolumeRequest) (*pb.CreateVolumeResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeVolumesWrite); err != nil {
		return nil, err
	}
	tenant, _, _ := auth.SubjectFromGRPCContext(ctx)
	v, err := s.backend.CreateVolume(ctx, tenant, req.Name, req.SizeBytes, req.Pool)
	if err != nil {
		return nil, volumeStatus(err, codes.FailedPrecondition)
	}
	log.Printf("[volume] created name=%q pool=%q size=%d", v.Name, v.Pool, v.SizeBytes)
	return &pb.CreateVolumeResponse{Volume: volumeToProto(v), Message: "volume created: " + v.Name}, nil
}

func (s *VolumeServer) ListVolumes(ctx context.Context, req *pb.ListVolumesRequest) (*pb.ListVolumesResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeVolumesRead); err != nil {
		return nil, err
	}
	tenant, _, _ := auth.SubjectFromGRPCContext(ctx)
	pool, ok, detail := s.backend.SharedVolumesSupported(ctx, tenant)
	resp := &pb.ListVolumesResponse{SharedVolumesSupported: ok, CapabilityDetail: detail}
	if !ok {
		return resp, nil // not supported → empty list + capability detail, not an error
	}
	filter := req.Pool
	if filter == "" {
		filter = pool
	}
	vols, err := s.backend.ListVolumes(ctx, tenant, filter)
	if err != nil {
		return nil, volumeStatus(err, codes.Internal)
	}
	for i := range vols {
		resp.Volumes = append(resp.Volumes, volumeToProto(&vols[i]))
	}
	return resp, nil
}

func (s *VolumeServer) GetVolume(ctx context.Context, req *pb.GetVolumeRequest) (*pb.GetVolumeResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeVolumesRead); err != nil {
		return nil, err
	}
	tenant, _, _ := auth.SubjectFromGRPCContext(ctx)
	v, err := s.backend.GetVolume(ctx, tenant, req.Name, req.Pool)
	if err != nil {
		return nil, volumeStatus(err, codes.NotFound)
	}
	return &pb.GetVolumeResponse{Volume: volumeToProto(v)}, nil
}

func (s *VolumeServer) DeleteVolume(ctx context.Context, req *pb.DeleteVolumeRequest) (*pb.DeleteVolumeResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeVolumesWrite); err != nil {
		return nil, err
	}
	tenant, _, _ := auth.SubjectFromGRPCContext(ctx)
	if err := s.backend.DeleteVolume(ctx, tenant, req.Name, req.Pool, req.Force); err != nil {
		return nil, volumeStatus(err, codes.FailedPrecondition)
	}
	log.Printf("[volume] deleted name=%q force=%t", req.Name, req.Force)
	return &pb.DeleteVolumeResponse{Message: "volume deleted: " + req.Name}, nil
}

func (s *VolumeServer) AttachVolume(ctx context.Context, req *pb.AttachVolumeRequest) (*pb.AttachVolumeResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeVolumesWrite); err != nil {
		return nil, err
	}
	tenant, _, _ := auth.SubjectFromGRPCContext(ctx)
	box, err := s.targetBox(ctx, tenant, req.Container)
	if err != nil {
		return nil, err
	}
	if err := s.backend.AttachVolume(ctx, tenant, req.Volume, req.Pool, box, req.MountPath, req.ReadOnly); err != nil {
		return nil, volumeStatus(err, codes.FailedPrecondition)
	}
	log.Printf("[volume] attached vol=%q container=%q path=%q ro=%t", req.Volume, req.Container, req.MountPath, req.ReadOnly)
	return &pb.AttachVolumeResponse{Message: "volume attached to " + req.Container}, nil
}

func (s *VolumeServer) DetachVolume(ctx context.Context, req *pb.DetachVolumeRequest) (*pb.DetachVolumeResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeVolumesWrite); err != nil {
		return nil, err
	}
	tenant, _, _ := auth.SubjectFromGRPCContext(ctx)
	box, err := s.targetBox(ctx, tenant, req.Container)
	if err != nil {
		return nil, err
	}
	if err := s.backend.DetachVolume(ctx, tenant, req.Volume, box); err != nil {
		return nil, volumeStatus(err, codes.Internal)
	}
	log.Printf("[volume] detached vol=%q container=%q", req.Volume, req.Container)
	return &pb.DetachVolumeResponse{Message: "volume detached from " + req.Container}, nil
}

// targetBox returns the box an attach or detach acts on. On Kubernetes the
// backend scopes the pod to the tenant's namespace. On Incus, where volumes
// are scoped to the caller's own subject, the box must be the caller's own:
// container may name it as "<tenant>" or "<tenant>-container", and the Incus
// instance is "<tenant>-container". An admin is no exception — its volumes
// are its own, so letting it name another tenant's box would mount its volume
// there (#4565).
func (s *VolumeServer) targetBox(ctx context.Context, tenant, container string) (string, error) {
	if s.runtime == RuntimeK8s {
		if err := auth.AuthorizeTenant(ctx, tenant); err != nil {
			return "", err
		}
		return container, nil
	}
	if owner := strings.TrimSuffix(container, "-container"); tenant == "" || owner != tenant {
		return "", status.Errorf(codes.PermissionDenied, "shared volumes attach only to your own box (%q)", tenant+"-container")
	}
	return tenant + "-container", nil
}

// volumeStatus maps a backend error to its gRPC status: a refused name is
// InvalidArgument, a volume the tenant does not own is NotFound, anything else
// is fallback.
func volumeStatus(err error, fallback codes.Code) error {
	switch {
	case errors.Is(err, volume.ErrInvalidName):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, volume.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	}
	return status.Error(fallback, err.Error())
}

func volumeToProto(v *volume.Volume) *pb.Volume {
	out := &pb.Volume{
		Name:        v.Name,
		Pool:        v.Pool,
		SizeBytes:   v.SizeBytes,
		ContentType: v.ContentType,
	}
	for _, a := range v.Attachments {
		out.Attachments = append(out.Attachments, &pb.VolumeAttachment{
			Container: a.Container,
			MountPath: a.MountPath,
			ReadOnly:  a.ReadOnly,
		})
	}
	return out
}
