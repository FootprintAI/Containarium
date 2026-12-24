package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/volume"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// recordingVolumeBackend records the tenant and container each call got.
type recordingVolumeBackend struct {
	tenants    []string
	containers []string
	err        error
}

func (r *recordingVolumeBackend) SharedVolumesSupported(_ context.Context, tenant string) (string, bool, string) {
	r.tenants = append(r.tenants, tenant)
	return "shared", true, ""
}
func (r *recordingVolumeBackend) CreateVolume(_ context.Context, tenant, name string, size int64, pool string) (*volume.Volume, error) {
	r.tenants = append(r.tenants, tenant)
	return &volume.Volume{Name: name, Pool: pool}, r.err
}
func (r *recordingVolumeBackend) ListVolumes(_ context.Context, tenant, _ string) ([]volume.Volume, error) {
	r.tenants = append(r.tenants, tenant)
	return nil, r.err
}
func (r *recordingVolumeBackend) GetVolume(_ context.Context, tenant, name, _ string) (*volume.Volume, error) {
	r.tenants = append(r.tenants, tenant)
	return &volume.Volume{Name: name}, r.err
}
func (r *recordingVolumeBackend) DeleteVolume(_ context.Context, tenant, _, _ string, _ bool) error {
	r.tenants = append(r.tenants, tenant)
	return r.err
}
func (r *recordingVolumeBackend) AttachVolume(_ context.Context, tenant, _, _, container, _ string, _ bool) error {
	r.tenants = append(r.tenants, tenant)
	r.containers = append(r.containers, container)
	return r.err
}
func (r *recordingVolumeBackend) DetachVolume(_ context.Context, tenant, _, container string) error {
	r.tenants = append(r.tenants, tenant)
	r.containers = append(r.containers, container)
	return r.err
}

// asSubject is the context the REST gateway forwards for a verified JWT.
func asSubject(user string, roles ...string) context.Context {
	md := metadata.Pairs(auth.MDKeyUsername, user)
	if len(roles) > 0 {
		md.Set(auth.MDKeyRoles, roles[0])
	}
	return metadata.NewIncomingContext(context.Background(), md)
}

// callAll runs every volume RPC with request fields that all name "bob".
func callAll(ctx context.Context, s *VolumeServer, box string) []error {
	var errs []error
	_, err := s.CreateVolume(ctx, &pb.CreateVolumeRequest{Name: "bob", SizeBytes: 1, Pool: "bob"})
	errs = append(errs, err)
	_, err = s.ListVolumes(ctx, &pb.ListVolumesRequest{Pool: "bob"})
	errs = append(errs, err)
	_, err = s.GetVolume(ctx, &pb.GetVolumeRequest{Name: "bob", Pool: "bob"})
	errs = append(errs, err)
	_, err = s.DeleteVolume(ctx, &pb.DeleteVolumeRequest{Name: "bob", Pool: "bob"})
	errs = append(errs, err)
	_, err = s.AttachVolume(ctx, &pb.AttachVolumeRequest{Volume: "bob", Container: box, MountPath: "/m", Pool: "bob"})
	errs = append(errs, err)
	_, err = s.DetachVolume(ctx, &pb.DetachVolumeRequest{Volume: "bob", Container: box})
	errs = append(errs, err)
	return errs
}

// B2: every volume RPC takes the tenant from the authenticated subject, never
// from a request field.
func TestVolumeServerTenantIsTheSubject(t *testing.T) {
	for _, rt := range []string{RuntimeLXC, RuntimeK8s} {
		for _, box := range []string{"alice", "alice-container"} {
			rec := &recordingVolumeBackend{}
			s := &VolumeServer{backend: rec, runtime: rt}
			for i, err := range callAll(asSubject("alice"), s, box) {
				if err != nil {
					t.Fatalf("%s box %q: call %d: %v", rt, box, i, err)
				}
			}
			for _, got := range rec.tenants {
				if got != "alice" {
					t.Fatalf("%s: backend got tenant %q; want the subject", rt, got)
				}
			}
			if rt == RuntimeLXC {
				for _, c := range rec.containers {
					if c != "alice-container" {
						t.Errorf("box %q resolved to instance %q, want alice-container", box, c)
					}
				}
			}
		}
	}
}

// S3: on Incus a caller attaches and detaches only on its own box, and an
// admin is no exception: its tenant is its own subject, so letting it name
// another tenant's box would mount the admin's volume there.
func TestVolumeServerAttachOnlyOwnBox(t *testing.T) {
	for _, ctx := range []context.Context{asSubject("alice"), asSubject("alice", auth.RoleAdmin)} {
		for _, box := range []string{"bob", "bob-container", "alice-container-bob", "bob-container-alice"} {
			rec := &recordingVolumeBackend{}
			s := &VolumeServer{backend: rec, runtime: RuntimeLXC}
			_, err := s.AttachVolume(ctx, &pb.AttachVolumeRequest{Volume: "data", Container: box, MountPath: "/m"})
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("attach to %q = %v, want PermissionDenied", box, err)
			}
			_, err = s.DetachVolume(ctx, &pb.DetachVolumeRequest{Volume: "data", Container: box})
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("detach from %q = %v, want PermissionDenied", box, err)
			}
			if len(rec.tenants) != 0 {
				t.Errorf("box %q reached the backend: %v", box, rec.containers)
			}
		}
	}
}

// B2, spoofing: a client on an mTLS connection that sends its own identity
// metadata gets the certificate's identity; the forged username never reaches
// the backend.
func TestVolumeServerIgnoresSpoofedIdentityMetadata(t *testing.T) {
	rec := &recordingVolumeBackend{}
	s := &VolumeServer{backend: rec, runtime: RuntimeLXC}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "svc"}}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}},
	}})
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(auth.MDKeyUsername, "bob", auth.MDKeyRoles, auth.RoleAdmin))
	ic := auth.TransportIdentityUnaryInterceptor()
	run := func(name string, call func(context.Context) error) {
		_, err := ic(ctx, nil, &grpc.UnaryServerInfo{FullMethod: name}, func(c context.Context, _ interface{}) (interface{}, error) {
			return nil, call(c)
		})
		_ = err
	}
	run("Create", func(c context.Context) error {
		_, err := s.CreateVolume(c, &pb.CreateVolumeRequest{Name: "data", SizeBytes: 1})
		return err
	})
	run("Delete", func(c context.Context) error {
		_, err := s.DeleteVolume(c, &pb.DeleteVolumeRequest{Name: "data"})
		return err
	})
	run("Attach", func(c context.Context) error {
		_, err := s.AttachVolume(c, &pb.AttachVolumeRequest{Volume: "data", Container: "bob-container", MountPath: "/m"})
		return err
	})
	if len(rec.tenants) == 0 {
		t.Fatal("no call reached the backend; the test proves nothing")
	}
	for _, got := range rec.tenants {
		if got == "bob" {
			t.Fatalf("a spoofed username reached the backend as the tenant")
		}
		if got != "mtls:svc" {
			t.Errorf("tenant %q, want the certificate identity", got)
		}
	}
	for _, c := range rec.containers {
		t.Errorf("attach with a spoofed admin role reached box %q", c)
	}
}

// Nit: a refused name is InvalidArgument; a volume the tenant does not own is
// NotFound.
func TestVolumeServerErrorCodes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want codes.Code
	}{
		{fmt.Errorf("%w: x", volume.ErrInvalidName), codes.InvalidArgument},
		{fmt.Errorf("%w: x", volume.ErrNotFound), codes.NotFound},
	} {
		s := &VolumeServer{backend: &recordingVolumeBackend{err: tc.err}, runtime: RuntimeLXC}
		for i, err := range callAll(asSubject("alice"), s, "alice-container") {
			if i == 1 && tc.want == codes.NotFound {
				continue // list has no single volume to miss
			}
			if status.Code(err) != tc.want {
				t.Errorf("%v: call %d = %v, want %v", tc.err, i, err, tc.want)
			}
		}
	}
}
