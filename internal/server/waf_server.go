//go:build !containarium_client

package server

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// WafServer serves the per-tenant WAF policy (Tier 3, #662). Admin-only.
// Nothing here programs a proxy: the route sync reads the store (see
// waf_ingress.go), and the status RPC reports what it did.
type WafServer struct {
	pb.UnimplementedWafServiceServer
	// store holds nil while Postgres is configured but its store is not
	// installed, so every RPC fails UNAVAILABLE instead of answering "no
	// policy" from an empty stand-in and dropping writes at restart.
	store *storeSlot[WafPolicyStore]
	// hostArmed is the host's enforce switch
	// (CONTAINARIUM_NETWORK_POLICY_ENFORCE). Startup only.
	hostArmed bool
	// ingress reports the ingress plane. Startup only.
	ingress *wafIngressReporter
	// intraTenant reports the box-to-box plane. Startup only.
	intraTenant func(tenant string, p *pb.TenantWafPolicy) pb.WafPlaneState
}

// NewWafServer serves from store; nil makes every RPC answer UNAVAILABLE until
// a store is installed.
func NewWafServer(store WafPolicyStore) *WafServer {
	return &WafServer{store: newStoreSlot(store)}
}

// setIngressReporter wires the status of the ingress plane. Startup only.
func (s *WafServer) setIngressReporter(r *wafIngressReporter) { s.ingress = r }

// setIntraTenantReporter wires the status of the box-to-box plane. Startup only.
func (s *WafServer) setIntraTenantReporter(f func(string, *pb.TenantWafPolicy) pb.WafPlaneState) {
	s.intraTenant = f
}

// SetHostArmed records the host's enforce switch. Startup only.
func (s *WafServer) SetHostArmed(armed bool) { s.hostArmed = armed }

const (
	// wafPolicyStoreService is the store family's grpc.health.v1 readiness
	// entry (#3326).
	wafPolicyStoreService = "containarium.waf_policy"
	wafPolicyStoreDisplay = "WAF policy store"
)

// wafPolicyStoreFamily installs the Postgres store at startup or, after a
// degraded start, in-process once Postgres answers.
func wafPolicyStoreFamily(s *WafServer, open func(context.Context, *pgxpool.Pool) (WafPolicyStore, error)) storeFamily {
	return storeFamily{
		Service: wafPolicyStoreService,
		Display: wafPolicyStoreDisplay,
		Install: installInto(s.store, open),
	}
}

// openPostgresWafPolicyStore is the family's opener. It returns a nil
// interface, never a nil pointer inside one, on failure.
func openPostgresWafPolicyStore(ctx context.Context, pool *pgxpool.Pool) (WafPolicyStore, error) {
	st, err := NewPostgresWafPolicyStore(ctx, pool)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (s *WafServer) loadStore() (WafPolicyStore, error) {
	if st := s.store.Load(); st != nil {
		return st, nil
	}
	return nil, status.Error(codes.Unavailable, "WAF policy store unavailable: Postgres is configured but its store is not installed yet (the daemon retries until Postgres answers)")
}

// Every RPC checks the scope, which narrows an admin token, and then the admin
// role, which is required whatever the scopes.

func (s *WafServer) SetTenantWafPolicy(ctx context.Context, req *pb.SetTenantWafPolicyRequest) (*pb.SetTenantWafPolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeNetworkPolicyWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	norm, err := wafpolicy.Normalize(req.GetPolicy())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	if err := store.Set(ctx, norm); err != nil {
		return nil, status.Errorf(codes.Internal, "store waf policy: %v", err)
	}
	return &pb.SetTenantWafPolicyResponse{Policy: norm}, nil
}

func (s *WafServer) GetTenantWafPolicy(ctx context.Context, req *pb.GetTenantWafPolicyRequest) (*pb.GetTenantWafPolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeNetworkPolicyRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	tenant, err := wafpolicy.Tenant(req.GetTenant())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	p, err := store.Get(ctx, tenant)
	if errors.Is(err, ErrWafPolicyNotFound) {
		return nil, status.Errorf(codes.NotFound, "no waf policy for tenant %q", tenant)
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get waf policy: %v", err)
	}
	return &pb.GetTenantWafPolicyResponse{Policy: p}, nil
}

func (s *WafServer) ListTenantWafPolicies(ctx context.Context, _ *pb.ListTenantWafPoliciesRequest) (*pb.ListTenantWafPoliciesResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeNetworkPolicyRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	policies, err := store.List(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list waf policies: %v", err)
	}
	return &pb.ListTenantWafPoliciesResponse{Policies: policies}, nil
}

func (s *WafServer) DeleteTenantWafPolicy(ctx context.Context, req *pb.DeleteTenantWafPolicyRequest) (*pb.DeleteTenantWafPolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeNetworkPolicyWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	tenant, err := wafpolicy.Tenant(req.GetTenant())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	if err := store.Delete(ctx, tenant); err != nil {
		return nil, status.Errorf(codes.Internal, "delete waf policy: %v", err)
	}
	return &pb.DeleteTenantWafPolicyResponse{}, nil
}

func (s *WafServer) GetTenantWafStatus(ctx context.Context, req *pb.GetTenantWafStatusRequest) (*pb.GetTenantWafStatusResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeNetworkPolicyRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	tenant, err := wafpolicy.Tenant(req.GetTenant())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	p, err := store.Get(ctx, tenant)
	if err != nil && !errors.Is(err, ErrWafPolicyNotFound) {
		return nil, status.Errorf(codes.Internal, "get waf policy: %v", err)
	}
	// p is nil for a tenant with no policy, which reads as OFF.
	var ingress *wafpolicy.Ingress
	if s.ingress != nil {
		ingress = s.ingress.Ingress(ctx, tenant, p)
	}
	st := wafpolicy.Status(tenant, p, s.hostArmed, ingress)
	if s.intraTenant != nil {
		wafpolicy.ApplyIntraTenant(st, s.intraTenant(tenant, p))
	}
	return &pb.GetTenantWafStatusResponse{Status: st}, nil
}
