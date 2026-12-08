//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/pentest"
	"github.com/footprintai/containarium/internal/waf/vpatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	// defaultPatchTTL and maxPatchTTL bound a patch's lifetime (design V4).
	defaultPatchTTL = 14 * 24 * time.Hour
	maxPatchTTL     = 90 * 24 * time.Hour
)

// errFindingNotFound is what a finding lookup returns for an unknown id.
var errFindingNotFound = errors.New("finding not found")

// patchRouteLookup returns the active route of host and its tenant; a nil
// record when the host has no route.
type patchRouteLookup func(ctx context.Context, host string) (*app.RouteRecord, string, error)

// VirtualPatchServer serves virtual patches (#4105): temporary ingress WAF
// rules for one CVE on one route hostname. Admin-only. It programs no proxy:
// the route sync reads the store (wafIngressSource) and reports what it did,
// which reads turn into the patch's state.
type VirtualPatchServer struct {
	pb.UnimplementedVirtualPatchServiceServer
	// store holds nil while Postgres is configured but its store is not
	// installed, so every RPC fails UNAVAILABLE.
	store *storeSlot[VirtualPatchStore]

	// The rest is set at startup only.
	hostArmed bool
	now       func() time.Time
	// findings is nil when this daemon has no pentest store.
	findings func(ctx context.Context, id int64) (*pentest.FindingRecord, error)
	// fixEvidence is nil when this daemon has no pentest store: then no patch
	// is released early (#4115).
	fixEvidence fixEvidenceFunc
	// releaseRoutes is the route store early release reads; nil without route
	// persistence, and then no patch is released early.
	releaseRoutes app.RouteLister
	// releaseBackend is this daemon's backend id; empty keeps every patch.
	releaseBackend string
	// routes and edge are nil without an ingress proxy.
	routes   patchRouteLookup
	edge     func() wafEdge
	policies func() WafPolicyStore
}

// NewVirtualPatchServer serves from store; nil makes every RPC answer
// UNAVAILABLE until a store is installed.
func NewVirtualPatchServer(store VirtualPatchStore) *VirtualPatchServer {
	return &VirtualPatchServer{store: newStoreSlot(store), now: time.Now}
}

// SetHostArmed records the host's enforce switch. Startup only.
func (s *VirtualPatchServer) SetHostArmed(armed bool) { s.hostArmed = armed }

func (s *VirtualPatchServer) setFindings(f func(context.Context, int64) (*pentest.FindingRecord, error)) {
	s.findings = f
}

// setIngress wires the ingress proxy: who owns a route, what the edge runs,
// and the tenant WAF policies. Startup only.
func (s *VirtualPatchServer) setIngress(routes patchRouteLookup, edge func() wafEdge, policies func() WafPolicyStore) {
	s.routes, s.edge, s.policies = routes, edge, policies
}

const (
	virtualPatchStoreService = "containarium.virtual_patch"
	virtualPatchStoreDisplay = "virtual patch store"
)

// virtualPatchStoreFamily installs the Postgres store at startup or, after a
// degraded start, in-process once Postgres answers.
func virtualPatchStoreFamily(s *VirtualPatchServer) storeFamily {
	return storeFamily{
		Service: virtualPatchStoreService,
		Display: virtualPatchStoreDisplay,
		Install: installInto(s.store, func(ctx context.Context, pool *pgxpool.Pool) (VirtualPatchStore, error) {
			st, err := NewPostgresVirtualPatchStore(ctx, pool)
			if err != nil {
				return nil, err
			}
			return st, nil
		}),
	}
}

func (s *VirtualPatchServer) loadStore() (VirtualPatchStore, error) {
	if st := s.store.Load(); st != nil {
		return st, nil
	}
	return nil, status.Error(codes.Unavailable, "virtual patch store unavailable: Postgres is configured but its store is not installed yet (the daemon retries until Postgres answers)")
}

// authorize checks the scope, which narrows an admin token, and then the admin
// role, as WafServer does.
func authorizePatches(ctx context.Context, scope string) error {
	if err := auth.RequireScope(ctx, scope); err != nil {
		return err
	}
	return auth.RequireRole(ctx, auth.RoleAdmin)
}

func refuse(format string, args ...any) error {
	return status.Errorf(codes.FailedPrecondition, "no virtual patch: "+format, args...)
}

// chooseCatalogCVE picks the CVE of a finding's comma-separated list that has a
// catalog entry. It never picks between several.
func chooseCatalogCVE(list string) (string, error) {
	return chooseCatalogCVEFrom(list, func(cve string) bool {
		_, err := vpatch.Lookup(cve)
		return err == nil
	})
}

func chooseCatalogCVEFrom(list string, inCatalog func(string) bool) (string, error) {
	var all, patchable []string
	for _, cve := range strings.Split(list, ",") {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		if cve == "" || slices.Contains(all, cve) {
			continue
		}
		all = append(all, cve)
		if inCatalog(cve) {
			patchable = append(patchable, cve)
		}
	}
	switch {
	case len(all) == 0:
		return "", errors.New("the finding has no CVE id")
	case len(patchable) == 0:
		return "", fmt.Errorf("no virtual patch available for %q", strings.Join(all, ", "))
	case len(patchable) > 1:
		return "", fmt.Errorf("the finding names several CVEs with a virtual patch (%q); "+
			"one patch covers one CVE and none is chosen for you", strings.Join(patchable, ", "))
	}
	return patchable[0], nil
}

func (s *VirtualPatchServer) CreateVirtualPatch(ctx context.Context, req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	if err := authorizePatches(ctx, auth.ScopeNetworkPolicyWrite); err != nil {
		return nil, err
	}
	host := strings.ToLower(strings.TrimSpace(req.GetHost()))
	if req.GetFindingId() <= 0 || host == "" {
		return nil, status.Error(codes.InvalidArgument, "finding_id and host are required")
	}
	ttl := defaultPatchTTL
	if req.GetTtl() != nil {
		ttl = req.GetTtl().AsDuration()
	}
	if ttl <= 0 || ttl > maxPatchTTL {
		return nil, status.Errorf(codes.InvalidArgument, "ttl must be more than 0 and at most %s, got %s", maxPatchTTL, ttl)
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}

	if s.edge == nil || s.routes == nil {
		return nil, refuse("this daemon programs no ingress proxy")
	}
	edge := s.edge()
	if !edge.offered {
		return nil, refuse("this host does not run the ingress WAF (CONTAINARIUM_WAF_INGRESS)")
	}
	if edge.moduleAbsent {
		return nil, refuse("the edge Caddy has no WAF module (install the caddy release asset)")
	}

	if s.findings == nil {
		return nil, status.Error(codes.Unavailable, "pentest findings are not available on this daemon")
	}
	finding, err := s.findings(ctx, req.GetFindingId())
	if errors.Is(err, errFindingNotFound) {
		return nil, status.Errorf(codes.NotFound, "finding %d not found", req.GetFindingId())
	}
	if _, ok := status.FromError(err); ok && err != nil {
		// Already a status, e.g. Unavailable while the pentest store is
		// not installed yet: a retry can succeed, so keep the code.
		return nil, err
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read finding %d: %v", req.GetFindingId(), err)
	}
	cve, err := chooseCatalogCVE(finding.CVEIDs)
	if err != nil {
		return nil, refuse("finding %d: %v", req.GetFindingId(), err)
	}

	route, tenant, err := s.routes(ctx, host)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read route %q: %v", host, err)
	}
	if route == nil {
		return nil, refuse("no route for host %q", host)
	}
	if route.Protocol == string(app.RouteProtocolTLSPassthrough) {
		return nil, refuse("%q is a TLS passthrough route: the proxy does not decrypt it, so there is nothing to inspect", host)
	}
	if route.Protocol == string(app.RouteProtocolGRPC) {
		return nil, refuse("%q is a gRPC route: the WAF handler would stall its streams, so no patch can go on it", host)
	}
	if named, ok := strings.CutPrefix(finding.ScanTarget, "container:"); ok && named != route.ContainerName {
		return nil, refuse("finding %d is about container %q, but %q routes to %q", req.GetFindingId(), named, host, route.ContainerName)
	}
	if s.policies != nil && tenant != "" {
		if ps := s.policies(); ps != nil {
			pol, err := ps.Get(ctx, tenant)
			if err != nil && !errors.Is(err, ErrWafPolicyNotFound) {
				return nil, status.Errorf(codes.Internal, "read waf policy of %q: %v", tenant, err)
			}
			if slices.Contains(pol.GetIngressExemptHosts(), host) {
				return nil, refuse("%q is in tenant %q's ingress_exempt_hosts", host, tenant)
			}
		}
	}

	createdBy, _, _ := auth.SubjectFromGRPCContext(ctx)
	now := s.now()
	p := &pb.VirtualPatch{
		Id:            uuid.NewString(),
		Tenant:        tenant,
		Host:          host,
		CveId:         cve,
		FindingId:     req.GetFindingId(),
		ContainerName: route.ContainerName,
		CreatedAt:     timestamppb.New(now),
		ExpiresAt:     timestamppb.New(now.Add(ttl)),
		CreatedBy:     createdBy,
		ReleaseOnFix:  !req.GetKeepUntilExpiry(),
	}
	replaced, err := store.Create(ctx, p)
	if errors.Is(err, ErrVirtualPatchConflict) {
		return nil, status.Error(codes.Aborted, ErrVirtualPatchConflict.Error())
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "store virtual patch: %v", err)
	}
	if replaced != nil {
		log.Printf("[virtual-patch] %s on %q replaced %s", cve, host, replaced.GetId())
	}
	return &pb.CreateVirtualPatchResponse{Patch: s.present(p)}, nil
}

func (s *VirtualPatchServer) ListVirtualPatches(ctx context.Context, req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	if err := authorizePatches(ctx, auth.ScopeNetworkPolicyRead); err != nil {
		return nil, err
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	stored, err := store.List(ctx, VirtualPatchFilter{Tenant: req.GetTenant(), ActiveOnly: !req.GetIncludeInactive()})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list virtual patches: %v", err)
	}
	out := make([]*pb.VirtualPatch, 0, len(stored))
	for _, p := range stored {
		p = s.present(p)
		if !req.GetIncludeInactive() && p.GetState() == pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
			continue
		}
		out = append(out, p)
	}
	return &pb.ListVirtualPatchesResponse{Patches: out}, nil
}

func (s *VirtualPatchServer) GetVirtualPatch(ctx context.Context, req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	if err := authorizePatches(ctx, auth.ScopeNetworkPolicyRead); err != nil {
		return nil, err
	}
	if req.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "id is required")
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	p, err := store.Get(ctx, req.GetId())
	if errors.Is(err, ErrVirtualPatchNotFound) {
		return nil, status.Errorf(codes.NotFound, "virtual patch %q not found", req.GetId())
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get virtual patch: %v", err)
	}
	return &pb.GetVirtualPatchResponse{Patch: s.present(p)}, nil
}

func (s *VirtualPatchServer) DeleteVirtualPatch(ctx context.Context, req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	if err := authorizePatches(ctx, auth.ScopeNetworkPolicyWrite); err != nil {
		return nil, err
	}
	if req.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "id is required")
	}
	store, err := s.loadStore()
	if err != nil {
		return nil, err
	}
	who, _, _ := auth.SubjectFromGRPCContext(ctx)
	p, err := store.End(ctx, req.GetId(), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, removedReason(who))
	switch {
	case errors.Is(err, ErrVirtualPatchNotFound):
		return nil, status.Errorf(codes.NotFound, "virtual patch %q not found", req.GetId())
	case errors.Is(err, ErrVirtualPatchNotActive):
		return nil, status.Errorf(codes.FailedPrecondition, "virtual patch %q: %v", req.GetId(), err)
	case err != nil:
		return nil, status.Errorf(codes.Internal, "remove virtual patch: %v", err)
	}
	return &pb.DeleteVirtualPatchResponse{Patch: p}, nil
}

// present returns p with the state a read reports. An ended patch keeps its
// stored state. An active one is EXPIRED once its time is up, whatever a
// sweeper did; otherwise it says what the last route sync made of it.
func (s *VirtualPatchServer) present(stored *pb.VirtualPatch) *pb.VirtualPatch {
	p := clonePatch(stored)
	if !patchActive(p) {
		return p
	}
	if !s.now().Before(p.GetExpiresAt().AsTime()) {
		p.State, p.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED, "expired at "+p.GetExpiresAt().AsTime().Format(time.RFC3339)
		return p
	}
	// Only what the last route sync put on the route counts: a patch it did
	// not plan (not synced yet, route gone, writes held, sync failing) has no
	// handler on the route, armed host or not.
	o, seen := s.outcome(p.GetId())
	switch {
	case !seen && s.syncedSince(p.GetCreatedAt().AsTime()):
		// A route sync that ran after the patch was stored did not plan it:
		// its host has no route the sync could program. The patch is kept
		// and goes back on when the host is routed again.
		p.State, p.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED, notAppliedNoRoute
	case !seen:
		p.State, p.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED, "waiting for the next route sync (every few seconds)"
	case !o.Applied:
		p.State, p.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED, o.Reason
	case o.Block:
		p.State = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING
	case !s.hostArmed:
		p.State, p.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_DETECTING,
			"the host's enforce switch (CONTAINARIUM_NETWORK_POLICY_ENFORCE) is off: matches are recorded, not refused"
	default:
		p.State, p.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_DETECTING, "matches are recorded, not refused"
	}
	return p
}

// notAppliedNoRoute is the reason of a patch whose host has no route.
const notAppliedNoRoute = "the host has no route now (deleted, or not programmable): nothing is inspected; " +
	"the patch stays until it expires and is applied again when the host is routed"

// syncedSince reports whether the last route sync ran at or after t.
func (s *VirtualPatchServer) syncedSince(t time.Time) bool {
	if s.edge == nil {
		return false
	}
	edge := s.edge()
	return edge.reconciled && !edge.report.At.Before(t)
}

// outcome is what the last route sync did with patch id; seen is false when
// that sync did not plan it.
func (s *VirtualPatchServer) outcome(id string) (app.PatchOutcome, bool) {
	if s.edge == nil {
		return app.PatchOutcome{}, false
	}
	edge := s.edge()
	if !edge.reconciled {
		return app.PatchOutcome{}, false
	}
	for _, o := range edge.report.Patches {
		if slices.Contains(o.IDs, id) {
			return o, true
		}
	}
	return app.PatchOutcome{}, false
}
