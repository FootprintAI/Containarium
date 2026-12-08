//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/pentest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// vpFixture is a VirtualPatchServer over fakes: a host offering the ingress
// WAF, one finding, and routes.
type vpFixture struct {
	srv      *VirtualPatchServer
	now      time.Time
	edge     wafEdge
	findings map[int64]*pentest.FindingRecord
	routes   map[string]*app.RouteRecord
	policies *MemWafPolicyStore
}

const (
	vpHost      = "shop.example.com"
	vpContainer = "alice-container"
)

func newVPFixture(t *testing.T) *vpFixture {
	t.Helper()
	f := &vpFixture{
		now:  time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		edge: wafEdge{offered: true},
		findings: map[int64]*pentest.FindingRecord{
			7: {ID: 7, CVEIDs: "CVE-2021-44228", ScanTarget: "container:" + vpContainer},
		},
		routes: map[string]*app.RouteRecord{
			vpHost: {FullDomain: vpHost, ContainerName: vpContainer, Protocol: "http", Active: true},
		},
		policies: NewMemWafPolicyStore(),
	}
	f.srv = NewVirtualPatchServer(NewMemVirtualPatchStore())
	f.srv.now = func() time.Time { return f.now }
	f.srv.SetHostArmed(true)
	f.srv.setFindings(func(_ context.Context, id int64) (*pentest.FindingRecord, error) {
		if r, ok := f.findings[id]; ok {
			return r, nil
		}
		return nil, errFindingNotFound
	})
	f.srv.setIngress(func(_ context.Context, host string) (*app.RouteRecord, string, error) {
		r := f.routes[host]
		if r == nil {
			return nil, "", nil
		}
		return r, resolveTenant("", "", r.ContainerName), nil
	}, func() wafEdge { return f.edge }, func() WafPolicyStore { return f.policies })
	return f
}

// applied makes the last route sync report the patch on its host.
func (f *vpFixture) applied(id string, applied bool, reason string) {
	f.edge.reconciled = true
	f.edge.report.Patches = append(f.edge.report.Patches, app.PatchOutcome{
		Host: vpHost, IDs: []string{id}, Applied: applied, Block: f.srv.hostArmed, Reason: reason,
	})
}

func vpAdmin() context.Context {
	return auth.ContextWithTestSubject(context.Background(), "root-admin", auth.RoleAdmin)
}

func (f *vpFixture) create(t *testing.T, req *pb.CreateVirtualPatchRequest) *pb.VirtualPatch {
	t.Helper()
	resp, err := f.srv.CreateVirtualPatch(vpAdmin(), req)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return resp.GetPatch()
}

func (f *vpFixture) get(t *testing.T, id string) *pb.VirtualPatch {
	t.Helper()
	resp, err := f.srv.GetVirtualPatch(vpAdmin(), &pb.GetVirtualPatchRequest{Id: id})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	return resp.GetPatch()
}

// Every RPC refuses anyone but an admin holding the right scope.
func TestVirtualPatchService_AdminOnly(t *testing.T) {
	s := newVPFixture(t).srv
	calls := map[string]struct {
		write bool
		call  func(context.Context) error
	}{
		"create": {true, func(ctx context.Context) error {
			_, err := s.CreateVirtualPatch(ctx, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
			return err
		}},
		"list": {false, func(ctx context.Context) error {
			_, err := s.ListVirtualPatches(ctx, &pb.ListVirtualPatchesRequest{})
			return err
		}},
		"get": {false, func(ctx context.Context) error {
			_, err := s.GetVirtualPatch(ctx, &pb.GetVirtualPatchRequest{Id: "p1"})
			return err
		}},
		"delete": {true, func(ctx context.Context) error {
			_, err := s.DeleteVirtualPatch(ctx, &pb.DeleteVirtualPatchRequest{Id: "p1"})
			return err
		}},
	}
	user := auth.ContextWithTestSubjectScopes(context.Background(), "alice", []string{"user"},
		[]string{auth.ScopeNetworkPolicyRead, auth.ScopeNetworkPolicyWrite})
	reader := auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin},
		[]string{auth.ScopeNetworkPolicyRead})
	for name, c := range calls {
		if got := status.Code(c.call(user)); got != codes.PermissionDenied {
			t.Errorf("%s as non-admin: %v, want PermissionDenied", name, got)
		}
		if got := status.Code(c.call(reader)); c.write && got != codes.PermissionDenied {
			t.Errorf("%s with a read-only scope: %v, want PermissionDenied", name, got)
		}
		if got := status.Code(c.call(vpAdmin())); got == codes.PermissionDenied || got == codes.Unimplemented {
			t.Errorf("%s as admin: %v", name, got)
		}
	}
}

// Expiry is mandatory: 14 days by default, 90 at most.
func TestVirtualPatchService_Expiry(t *testing.T) {
	f := newVPFixture(t)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	if got := p.GetExpiresAt().AsTime().Sub(p.GetCreatedAt().AsTime()); got != 14*24*time.Hour {
		t.Errorf("default lifetime = %v", got)
	}
	if !p.GetReleaseOnFix() || p.GetCveId() != "CVE-2021-44228" || p.GetTenant() != "alice" ||
		p.GetContainerName() != vpContainer || p.GetCreatedBy() != "root-admin" || p.GetHost() != vpHost || p.GetFindingId() != 7 {
		t.Errorf("patch = %v", p)
	}
	p = f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(90 * 24 * time.Hour), KeepUntilExpiry: true})
	if got := p.GetExpiresAt().AsTime().Sub(p.GetCreatedAt().AsTime()); got != 90*24*time.Hour || p.GetReleaseOnFix() {
		t.Errorf("90 days, keep: lifetime %v, release_on_fix %v", got, p.GetReleaseOnFix())
	}
	for name, ttl := range map[string]time.Duration{"over 90 days": 90*24*time.Hour + time.Second, "zero": 0, "negative": -time.Hour} {
		_, err := f.srv.CreateVirtualPatch(vpAdmin(), &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(ttl)})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}
	// A client need not use our parser: seconds too large for a time.Duration
	// saturate rather than wrap into range (#4126). 18446744074s would wrap to
	// 0.29s.
	for _, secs := range []int64{18446744074, 213504 * 86400, math.MaxInt64, math.MinInt64} {
		_, err := f.srv.CreateVirtualPatch(vpAdmin(), &pb.CreateVirtualPatchRequest{
			FindingId: 7, Host: vpHost, Ttl: &durationpb.Duration{Seconds: secs},
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%d seconds: %v, want InvalidArgument", secs, err)
		}
	}
}

// Create refuses rather than pretends: each case of the design, with the reason.
// conflictingPatchStore loses every create to a concurrent one, as Postgres
// does when two creates for one host and CVE commit together.
type conflictingPatchStore struct{ VirtualPatchStore }

func (conflictingPatchStore) Create(context.Context, *pb.VirtualPatch) (*pb.VirtualPatch, error) {
	return nil, fmt.Errorf("save virtual patch: %w", ErrVirtualPatchConflict)
}

func TestVirtualPatchService_CreateRefusals(t *testing.T) {
	cases := map[string]struct {
		setup  func(*vpFixture)
		code   codes.Code
		reason string
	}{
		"host without the ingress WAF": {func(f *vpFixture) { f.edge.offered = false }, codes.FailedPrecondition, "CONTAINARIUM_WAF_INGRESS"},
		"no ingress proxy at all": {func(f *vpFixture) {
			f.srv.setIngress(nil, nil, func() WafPolicyStore { return f.policies })
		}, codes.FailedPrecondition, "ingress"},
		"edge Caddy without the WAF module": {func(f *vpFixture) { f.edge.moduleAbsent = true }, codes.FailedPrecondition, "WAF module"},
		"TLS passthrough route": {func(f *vpFixture) {
			f.routes[vpHost].Protocol = string(app.RouteProtocolTLSPassthrough)
		}, codes.FailedPrecondition, "passthrough"},
		"gRPC route": {func(f *vpFixture) {
			f.routes[vpHost].Protocol = string(app.RouteProtocolGRPC)
		}, codes.FailedPrecondition, "gRPC route"},
		"pentest store not installed yet": {func(f *vpFixture) {
			f.srv.setFindings(func(context.Context, int64) (*pentest.FindingRecord, error) {
				return nil, status.Error(codes.Unavailable, "pentest store is not installed yet")
			})
		}, codes.Unavailable, "pentest store is not installed yet"},
		"pentest store fails": {func(f *vpFixture) {
			f.srv.setFindings(func(context.Context, int64) (*pentest.FindingRecord, error) {
				return nil, errors.New("connection reset")
			})
		}, codes.Internal, "connection reset"},
		"host exempt from the tenant's ingress WAF": {func(f *vpFixture) {
			_ = f.policies.Set(context.Background(), &pb.TenantWafPolicy{Tenant: "alice", IngressExemptHosts: []string{vpHost}})
		}, codes.FailedPrecondition, "ingress_exempt_hosts"},
		"finding without a CVE id": {func(f *vpFixture) { f.findings[7].CVEIDs = "" }, codes.FailedPrecondition, "no CVE id"},
		"CVE without a catalog entry": {func(f *vpFixture) { f.findings[7].CVEIDs = "CVE-1999-0001, CVE-1999-0002" },
			codes.FailedPrecondition, `no virtual patch available for "CVE-1999-0001, CVE-1999-0002"`},
		"host routes to another container": {func(f *vpFixture) { f.routes[vpHost].ContainerName = "bob-container" },
			codes.FailedPrecondition, "bob-container"},
		"no route for the host":             {func(f *vpFixture) { delete(f.routes, vpHost) }, codes.FailedPrecondition, "no route"},
		"unknown finding":                   {func(f *vpFixture) { delete(f.findings, 7) }, codes.NotFound, "finding 7"},
		"pentest store not available":       {func(f *vpFixture) { f.srv.setFindings(nil) }, codes.Unavailable, "pentest"},
		"virtual patch store not installed": {func(f *vpFixture) { f.srv.store.Store(nil) }, codes.Unavailable, "store"},
		"a concurrent create for the same host and CVE": {func(f *vpFixture) {
			f.srv.store.Store(conflictingPatchStore{NewMemVirtualPatchStore()})
		}, codes.Aborted, "retry"},
	}
	for name, c := range cases {
		f := newVPFixture(t)
		c.setup(f)
		_, err := f.srv.CreateVirtualPatch(vpAdmin(), &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		if status.Code(err) != c.code || !strings.Contains(status.Convert(err).Message(), c.reason) {
			t.Errorf("%s: %v, want %s containing %q", name, err, c.code, c.reason)
		}
		if list, _ := f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{IncludeInactive: true}); len(list.GetPatches()) != 0 {
			t.Errorf("%s: a refused create stored %v", name, list.GetPatches())
		}
	}
	for name, req := range map[string]*pb.CreateVirtualPatchRequest{
		"no finding": {Host: vpHost},
		"no host":    {FindingId: 7},
	} {
		f := newVPFixture(t)
		if _, err := f.srv.CreateVirtualPatch(vpAdmin(), req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}
}

// A finding with several CVEs: the one with a catalog entry is used; never a
// silent pick between several.
func TestVirtualPatchService_SeveralCVEs(t *testing.T) {
	f := newVPFixture(t)
	f.findings[7].CVEIDs = "CVE-1999-0001,cve-2021-44228 , CVE-1999-0002"
	if p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost}); p.GetCveId() != "CVE-2021-44228" {
		t.Errorf("cve = %q", p.GetCveId())
	}

	// Two with an entry: refused with the list, and nothing stored.
	if _, err := chooseCatalogCVE("CVE-2021-44228, CVE-2021-44228"); err != nil {
		t.Errorf("a repeated CVE is one CVE: %v", err)
	}
	f = newVPFixture(t)
	f.findings[7].CVEIDs = "CVE-2021-44228, CVE-1999-0001, cve-2022-22965"
	_, err := f.srv.CreateVirtualPatch(vpAdmin(), &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "CVE-2021-44228, CVE-2022-22965") {
		t.Errorf("a finding with two patchable CVEs: %v, want FailedPrecondition naming both", err)
	}
	if list, lerr := f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{IncludeInactive: true}); lerr != nil || len(list.GetPatches()) != 0 {
		t.Errorf("refused create stored %v (%v)", list.GetPatches(), lerr)
	}
	_, err = chooseCatalogCVEFrom("CVE-A, CVE-B, CVE-C", func(cve string) bool { return cve != "CVE-C" })
	if err == nil || !strings.Contains(err.Error(), "CVE-A, CVE-B") {
		t.Errorf("two candidates: %v", err)
	}
}

// A host that routes to the named container passes; a finding naming no
// container (one saved before scan_target existed, or a route target) does not
// constrain the host.
func TestVirtualPatchService_ContainerCheck(t *testing.T) {
	for _, target := range []string{"", "route:" + vpHost} {
		f := newVPFixture(t)
		f.findings[7].ScanTarget = target
		f.routes[vpHost].ContainerName = "bob-container"
		if p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost}); p.GetTenant() != "bob" {
			t.Errorf("scan target %q: tenant %q", target, p.GetTenant())
		}
	}
}

// What a read reports for an active patch.
func TestVirtualPatchService_States(t *testing.T) {
	t.Run("armed, before the route sync", func(t *testing.T) {
		f := newVPFixture(t)
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		if p.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED || !strings.Contains(p.GetStateReason(), "route sync") {
			t.Errorf("state = %s %q", p.GetState(), p.GetStateReason())
		}
	})
	t.Run("armed, applied", func(t *testing.T) {
		f := newVPFixture(t)
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		f.applied(p.GetId(), true, "")
		if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING {
			t.Errorf("state = %s", got.GetState())
		}
	})
	t.Run("unarmed host", func(t *testing.T) {
		f := newVPFixture(t)
		f.srv.SetHostArmed(false)
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		// Nothing is on the route until a sync applies it, armed or not.
		if p.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED || !strings.Contains(p.GetStateReason(), "route sync") {
			t.Errorf("created as %s %q", p.GetState(), p.GetStateReason())
		}
		f.applied(p.GetId(), true, "")
		if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_DETECTING ||
			!strings.Contains(got.GetStateReason(), "CONTAINARIUM_NETWORK_POLICY_ENFORCE") {
			t.Errorf("applied: %s %q", got.GetState(), got.GetStateReason())
		}
	})
	t.Run("unarmed host, the sync stopped planning it", func(t *testing.T) {
		f := newVPFixture(t)
		f.srv.SetHostArmed(false)
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		f.edge.reconciled = true // a sync ran, and did not plan the patch
		if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED {
			t.Errorf("state = %s %q", got.GetState(), got.GetStateReason())
		}
	})
	t.Run("the sync's block bit decides", func(t *testing.T) {
		for _, c := range []struct {
			armed, block bool
			want         pb.VirtualPatchState
		}{
			{true, false, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_DETECTING},
			{false, true, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING},
		} {
			f := newVPFixture(t)
			f.srv.SetHostArmed(c.armed)
			p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
			f.edge.reconciled = true
			f.edge.report.Patches = []app.PatchOutcome{{Host: vpHost, IDs: []string{p.GetId()}, Applied: true, Block: c.block}}
			if got := f.get(t, p.GetId()); got.GetState() != c.want {
				t.Errorf("armed=%v block=%v: state = %s, want %s", c.armed, c.block, got.GetState(), c.want)
			}
		}
	})
	t.Run("rejected by Caddy", func(t *testing.T) {
		f := newVPFixture(t)
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		f.applied(p.GetId(), false, "Caddy rejected the patch config: boom")
		if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED ||
			got.GetStateReason() != "Caddy rejected the patch config: boom" {
			t.Errorf("state = %s %q", got.GetState(), got.GetStateReason())
		}
	})
	t.Run("expired, no sweeper", func(t *testing.T) {
		f := newVPFixture(t)
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
		f.applied(p.GetId(), true, "")
		f.now = f.now.Add(time.Hour)
		if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
			t.Errorf("state = %s", got.GetState())
		}
		list, _ := f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{})
		if len(list.GetPatches()) != 0 {
			t.Errorf("an expired patch is listed as active: %v", list.GetPatches())
		}
		list, _ = f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{IncludeInactive: true})
		if len(list.GetPatches()) != 1 {
			t.Errorf("with inactive: %v", list.GetPatches())
		}
	})
}

// Replacing extends: the old patch is kept as REMOVED; delete ends a patch once;
// list filters by tenant.
func TestVirtualPatchService_ReplaceDeleteList(t *testing.T) {
	f := newVPFixture(t)
	first := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	f.now = f.now.Add(time.Minute)
	second := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: strings.ToUpper(vpHost)})
	if second.GetHost() != vpHost {
		t.Errorf("host not lower-cased: %q", second.GetHost())
	}
	if got := f.get(t, first.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED ||
		!strings.Contains(got.GetStateReason(), second.GetId()) {
		t.Errorf("replaced patch = %s %q", got.GetState(), got.GetStateReason())
	}

	resp, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{Id: second.GetId()})
	if err != nil || resp.GetPatch().GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED {
		t.Fatalf("delete: %v, %v", resp, err)
	}
	if _, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{Id: second.GetId()}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("second delete: %v", err)
	}
	for name, err := range map[string]error{
		"get missing": func() error {
			_, err := f.srv.GetVirtualPatch(vpAdmin(), &pb.GetVirtualPatchRequest{Id: "nope"})
			return err
		}(),
		"delete missing": func() error {
			_, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{Id: "nope"})
			return err
		}(),
	} {
		if status.Code(err) != codes.NotFound {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"get empty id": func() error { _, err := f.srv.GetVirtualPatch(vpAdmin(), &pb.GetVirtualPatchRequest{}); return err }(),
		"delete empty id": func() error {
			_, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{})
			return err
		}(),
	} {
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}

	all, _ := f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{IncludeInactive: true})
	if len(all.GetPatches()) != 2 || all.GetPatches()[0].GetId() != second.GetId() {
		t.Errorf("list all = %v", all.GetPatches())
	}
	if other, _ := f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{Tenant: "bob", IncludeInactive: true}); len(other.GetPatches()) != 0 {
		t.Errorf("tenant filter: %v", other.GetPatches())
	}
}

// The same service through the generated gRPC client.
func TestVirtualPatchService_GeneratedClient(t *testing.T) {
	f := newVPFixture(t)
	listener := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(auth.ContextWithTestSubject(ctx, "root-admin", auth.RoleAdmin), req)
	}))
	pb.RegisterVirtualPatchServiceServer(srv, f.srv)
	go func() { _ = srv.Serve(listener) }()
	defer srv.Stop()
	conn, err := grpc.NewClient("passthrough:///vpatch", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c := pb.NewVirtualPatchServiceClient(conn)
	ctx := context.Background()

	created, err := c.CreateVirtualPatch(ctx, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	id := created.GetPatch().GetId()
	if got, err := c.GetVirtualPatch(ctx, &pb.GetVirtualPatchRequest{Id: id}); err != nil || got.GetPatch().GetCveId() != "CVE-2021-44228" {
		t.Errorf("get: %v, %v", got, err)
	}
	if list, err := c.ListVirtualPatches(ctx, &pb.ListVirtualPatchesRequest{}); err != nil || len(list.GetPatches()) != 1 {
		t.Errorf("list: %v, %v", list, err)
	}
	if _, err := c.DeleteVirtualPatch(ctx, &pb.DeleteVirtualPatchRequest{Id: id}); err != nil {
		t.Errorf("delete: %v", err)
	}
	f.findings[7].CVEIDs = ""
	if _, err := c.CreateVirtualPatch(ctx, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("refusal over the wire: %v", err)
	}
}
