package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/security"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

// SecurityServer implements the SecurityService gRPC service
type SecurityServer struct {
	pb.UnimplementedSecurityServiceServer
	store          *security.Store
	incusClient    *incus.Client
	scanner        *security.Scanner
	peerPool       *PeerPool
	localBackendID string

	// lookupLocalBox replaces incusClient.GetContainer in hasLocalBox. Tests
	// only; nil in production.
	lookupLocalBox func(containerName string) (*incus.ContainerInfo, error)
}

// SetPeerPool sets the peer pool for including peer containers in security summaries.
func (s *SecurityServer) SetPeerPool(pool *PeerPool) {
	s.peerPool = pool
	if pool != nil {
		s.localBackendID = pool.LocalBackendID()
	}
}

// NewSecurityServer creates a new security server
func NewSecurityServer(store *security.Store, incusClient *incus.Client, scanner *security.Scanner) *SecurityServer {
	return &SecurityServer{
		store:       store,
		incusClient: incusClient,
		scanner:     scanner,
	}
}

// ListClamavReports returns ClamAV scan reports with optional filtering.
// Phase 1.4 — when ContainerName is set, tenant authz via the
// owner derivation; when blank, the listing would cover all
// containers, so require admin.
func (s *SecurityServer) ListClamavReports(ctx context.Context, req *pb.ListClamavReportsRequest) (*pb.ListClamavReportsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if req.ContainerName == "" {
		if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
			return nil, err
		}
	} else {
		if err := auth.AuthorizeContainerAccess(ctx, req.ContainerName); err != nil {
			return nil, err
		}
	}
	params := security.ListParams{
		ContainerName: req.ContainerName,
		Status:        req.Status,
		From:          req.From,
		To:            req.To,
		Limit:         int(req.Limit),
		Offset:        int(req.Offset),
	}

	reports, totalCount, err := s.store.ListReports(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("failed to list reports: %w", err)
	}

	// Tag local reports with backend_id
	for _, r := range reports {
		if r.BackendId == "" {
			r.BackendId = s.localBackendID
		}
	}

	// Merge reports from peers
	peerReports := s.fetchPeerReports(ctx, req)
	reports = append(reports, peerReports...)
	totalCount += int32(len(peerReports)) // #nosec G115 -- value bounded by container/scan count

	return &pb.ListClamavReportsResponse{
		Reports:    reports,
		TotalCount: totalCount,
	}, nil
}

// fetchPeerReports fetches ClamAV reports from all peers in parallel. None when a
// peer is asking: it wants this daemon's own reports only (#4869).
func (s *SecurityServer) fetchPeerReports(ctx context.Context, req *pb.ListClamavReportsRequest) []*pb.ClamavReport {
	if s.peerPool == nil || isPeerFetch(ctx) {
		return nil
	}
	authToken := extractAuthToken(ctx)
	peers := s.peerPool.Peers()
	if len(peers) == 0 {
		return nil
	}

	// Build query params
	var qp []string
	if req.ContainerName != "" {
		qp = append(qp, "container_name="+req.ContainerName)
	}
	if req.Status != "" {
		qp = append(qp, "status="+req.Status)
	}
	if req.From != "" {
		qp = append(qp, "from="+req.From)
	}
	if req.To != "" {
		qp = append(qp, "to="+req.To)
	}
	if req.Limit > 0 {
		qp = append(qp, fmt.Sprintf("limit=%d", req.Limit))
	}
	queryParams := strings.Join(qp, "&")

	var mu sync.Mutex
	var wg sync.WaitGroup
	var all []*pb.ClamavReport

	for _, peer := range peers {
		if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
			continue
		}
		wg.Add(1)
		go func(pc *PeerClient) {
			defer wg.Done()
			body, err := pc.ForwardSecurityReports(authToken, queryParams)
			if err != nil {
				log.Printf("[security] failed to fetch reports from peer %s: %v", pc.ID, err)
				return
			}
			var resp pb.ListClamavReportsResponse
			if err := protojson.Unmarshal(body, &resp); err != nil {
				log.Printf("[security] failed to parse reports from peer %s: %v", pc.ID, err)
				return
			}
			// Tag with backend_id
			for _, r := range resp.Reports {
				if r.BackendId == "" {
					r.BackendId = pc.ID
				}
			}
			mu.Lock()
			all = append(all, resp.Reports...)
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
	return all
}

// GetClamavSummary returns a summary of ClamAV scan status across all containers.
// Admin-only — cluster-wide infection counts leak posture data and
// list every container by name.
func (s *SecurityServer) GetClamavSummary(ctx context.Context, req *pb.GetClamavSummaryRequest) (*pb.GetClamavSummaryResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	// Get scan summaries from DB
	summaries, err := s.store.GetContainerSummaries(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get summaries: %w", err)
	}

	// Tag local summaries with backend_id
	scannedMap := make(map[string]bool)
	cleanCount := int32(0)
	infectedCount := int32(0)
	for _, sum := range summaries {
		sum.BackendId = s.localBackendID
		scannedMap[sum.ContainerName] = true
		switch sum.LastStatus {
		case "clean":
			cleanCount++
		case "infected":
			infectedCount++
		}
	}

	// Get all running local containers to find never-scanned ones
	neverScanned := int32(0)
	if s.incusClient != nil {
		containers, err := s.incusClient.ListContainers()
		if err == nil {
			for _, c := range containers {
				if c.Role.IsCoreRole() {
					continue
				}
				if !scannedMap[c.Name] {
					neverScanned++
					username := c.Name
					if strings.HasSuffix(c.Name, "-container") {
						username = strings.TrimSuffix(c.Name, "-container")
					}
					summaries = append(summaries, &pb.ClamavContainerSummary{
						ContainerName: c.Name,
						Username:      username,
						LastStatus:    "never",
						BackendId:     s.localBackendID,
					})
				}
			}
		}
	}

	// Fetch and merge peer security summaries (federated scanning)
	peerSummaries, peerClean, peerInfected, peerNever := s.fetchPeerSummaries(ctx)
	summaries = append(summaries, peerSummaries...)
	cleanCount += peerClean
	infectedCount += peerInfected
	neverScanned += peerNever

	return &pb.GetClamavSummaryResponse{
		Containers:             summaries,
		TotalContainers:        int32(len(summaries)), // #nosec G115 -- value bounded by container count
		CleanContainers:        cleanCount,
		InfectedContainers:     infectedCount,
		NeverScannedContainers: neverScanned,
		LastCollectionAt:       time.Now().Format(time.RFC3339),
	}, nil
}

// fetchPeerSummaries fetches ClamAV summaries from all peers in parallel.
// Returns merged summaries and aggregate counts. None when a peer is asking: it
// wants this daemon's own summary only (#4869).
func (s *SecurityServer) fetchPeerSummaries(ctx context.Context) (summaries []*pb.ClamavContainerSummary, clean, infected, never int32) {
	if s.peerPool == nil || isPeerFetch(ctx) {
		return
	}
	authToken := extractAuthToken(ctx)
	peers := s.peerPool.Peers()
	if len(peers) == 0 {
		return
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, peer := range peers {
		if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
			continue
		}
		wg.Add(1)
		go func(pc *PeerClient) {
			defer wg.Done()
			body, err := pc.ForwardSecuritySummary(authToken)
			if err != nil {
				log.Printf("[security] failed to fetch summary from peer %s: %v", pc.ID, err)
				return
			}
			var resp pb.GetClamavSummaryResponse
			if err := protojson.Unmarshal(body, &resp); err != nil {
				log.Printf("[security] failed to parse summary from peer %s: %v", pc.ID, err)
				return
			}
			// Tag containers with peer's backend_id
			for _, c := range resp.Containers {
				if c.BackendId == "" {
					c.BackendId = pc.ID
				}
			}
			mu.Lock()
			summaries = append(summaries, resp.Containers...)
			clean += resp.CleanContainers
			infected += resp.InfectedContainers
			never += resp.NeverScannedContainers
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
	return
}

// hasLocalBox reports whether this daemon is known to have the box. It is false
// when there is no runtime to ask or the lookup fails: a box that cannot be
// confirmed here may be on a peer that did not answer.
func (s *SecurityServer) hasLocalBox(containerName string) bool {
	lookup := s.lookupLocalBox
	if lookup == nil {
		if s.incusClient == nil {
			return false
		}
		lookup = s.incusClient.GetContainer
	}
	info, err := lookup(containerName)
	if err != nil {
		if !incus.IsNotFound(err) {
			log.Printf("[security] could not check whether %q is on this daemon: %q", containerName, err.Error())
		}
		return false
	}
	return info != nil
}

// TriggerClamavScan enqueues a scan job for ONE container asynchronously and
// returns immediately. container_name is required (#2631): the platform no
// longer starts scans of every box, because a malware scan is something a box's
// owner asks for, not something done to tenants. A blank name is rejected —
// PermissionDenied for a non-admin (as before), InvalidArgument for an admin.
func (s *SecurityServer) TriggerClamavScan(ctx context.Context, req *pb.TriggerClamavScanRequest) (*pb.TriggerClamavScanResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if req.ContainerName == "" {
		if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
			return nil, err
		}
		return nil, status.Error(codes.InvalidArgument,
			"container_name is required: scans are started per box by its owner (scan-all was removed, #2631)")
	}
	// Owner-only (#2655): the scan runs inside the customer's box, so the
	// owner must be the one who asks. An administrator does not bypass this;
	// only the owner, or a service credential acting for an owner it already
	// authorized (security:trigger-for-owner).
	if err := auth.RequireContainerOwner(ctx, req.ContainerName); err != nil {
		return nil, err
	}
	if s.scanner == nil {
		return nil, fmt.Errorf("security scanner is not available")
	}

	authToken := extractAuthToken(ctx)

	// Check if this container is on a peer, unless a peer is asking (#4869)
	if s.peerPool != nil && !isPeerFetch(ctx) {
		username := strings.TrimSuffix(req.ContainerName, "-container")
		peer, unreachablePeers := s.peerPool.FindContainerPeer(username, authToken)
		if peer != nil {
			// Forward scan to the peer that owns this container
			_, err := peer.ForwardTriggerScan(authToken, req.ContainerName)
			if err != nil {
				return nil, fmt.Errorf("failed to trigger scan on peer %s: %w", peer.ID, err)
			}
			return &pb.TriggerClamavScanResponse{
				Message:      fmt.Sprintf("Scan queued for container %s on peer %s", req.ContainerName, peer.ID),
				ScannedCount: 1,
			}, nil
		}
		if len(unreachablePeers) > 0 && !s.hasLocalBox(req.ContainerName) {
			// #1905: falling through to the local scanner below would
			// enqueue a scan against a container that isn't on this
			// host, silently producing a no-op or a confusing local
			// "not found" instead of surfacing the real cause. A box that
			// is on this host does not need the peer (#4869).
			return nil, fmt.Errorf("cannot trigger scan for %q: %d backend(s) unreachable (%q)",
				req.ContainerName, len(unreachablePeers), unreachablePeers[0].Reason)
		}
	}

	// Local container scan
	username := req.ContainerName
	if strings.HasSuffix(req.ContainerName, "-container") {
		username = strings.TrimSuffix(req.ContainerName, "-container")
	}
	if _, err := s.scanner.EnqueueOne(ctx, req.ContainerName, username); err != nil {
		if errors.Is(err, security.ErrScanActive) {
			return nil, status.Errorf(codes.AlreadyExists, "a scan for %s is already pending or running", req.ContainerName)
		}
		return nil, fmt.Errorf("failed to enqueue scan for %q: %w", req.ContainerName, err)
	}
	return &pb.TriggerClamavScanResponse{
		Message:      fmt.Sprintf("Scan queued for container %s", req.ContainerName),
		ScannedCount: 1,
	}, nil
}

// InstallClamav installs ClamAV and its signatures inside one box (#2659). The
// platform runs the package install in the box and reports a typed outcome; it
// does not read the box's files. Authorized exactly like TriggerClamavScan
// (#2692, following #2655): the install runs commands inside the customer's
// box, so only its owner may ask. An administrator does not bypass this; a
// service credential carrying security:trigger-for-owner (the control plane
// acting for an owner it already authorized) does. A box on a peer backend is
// installed by the daemon that owns it.
func (s *SecurityServer) InstallClamav(ctx context.Context, req *pb.InstallClamavRequest) (*pb.InstallClamavResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if req.GetContainerName() == "" {
		if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
			return nil, err
		}
		return nil, status.Error(codes.InvalidArgument, "container_name is required")
	}
	if err := auth.RequireContainerOwner(ctx, req.GetContainerName()); err != nil {
		return nil, err
	}
	// A box on a peer backend is installed by the daemon that owns it, exactly
	// like TriggerClamavScan (#2683). An owning peer that cannot be reached must
	// not fall through to the local install, which would report the box missing,
	// unless the box is on this daemon (#4869).
	// A request from a peer is for this daemon and is not sent on (#4869).
	if s.peerPool != nil && !isPeerFetch(ctx) {
		username := strings.TrimSuffix(req.GetContainerName(), "-container")
		peer, unreachable := s.peerPool.FindContainerPeer(username, extractAuthToken(ctx))
		if peer != nil {
			fctx, cancel := context.WithTimeout(ctx, installForwardTimeout)
			defer cancel()
			resp, err := peer.ForwardInstallClamav(fctx, extractAuthToken(ctx), req.GetContainerName())
			switch {
			case errors.Is(err, errPeerRouteMissing):
				return nil, status.Error(codes.Unimplemented, "this container's backend is too old to install ClamAV; ask your operator to upgrade it")
			case err != nil:
				return nil, status.Errorf(codes.Unavailable, "could not install ClamAV on %s via backend %s: %v", req.GetContainerName(), peer.ID, err)
			}
			return resp, nil
		}
		if len(unreachable) > 0 && !s.hasLocalBox(req.GetContainerName()) {
			return nil, status.Errorf(codes.Unavailable,
				"cannot install ClamAV for %s: %d backend(s) unreachable (%s)",
				req.GetContainerName(), len(unreachable), unreachable[0].Reason)
		}
	}
	if s.incusClient == nil {
		return nil, status.Error(codes.Unavailable, "container runtime is not available")
	}
	outcome, msg := security.InstallClamav(s.incusClient, req.GetContainerName())
	return &pb.InstallClamavResponse{Outcome: outcome, Message: msg}, nil
}

// GetScanStatus returns the current state of the scan job queue.
// Admin-only — the queue lists work items across all containers.
func (s *SecurityServer) GetScanStatus(ctx context.Context, req *pb.GetScanStatusRequest) (*pb.GetScanStatusResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	jobs, err := s.store.ListScanJobs(ctx, "", 100)
	if err != nil {
		return nil, fmt.Errorf("failed to list scan jobs: %w", err)
	}

	resp := &pb.GetScanStatusResponse{}
	for _, j := range jobs {
		pbJob := &pb.ScanJob{
			Id:            j.ID,
			ContainerName: j.ContainerName,
			Username:      j.Username,
			Status:        j.Status,
			RetryCount:    int32(j.RetryCount), // #nosec G115 -- retry count is a small integer
			ErrorMessage:  j.ErrorMessage,
			CreatedAt:     j.CreatedAt.Format(time.RFC3339),
			BackendId:     s.localBackendID,
		}
		if j.StartedAt != nil {
			pbJob.StartedAt = j.StartedAt.Format(time.RFC3339)
		}
		if j.CompletedAt != nil {
			pbJob.CompletedAt = j.CompletedAt.Format(time.RFC3339)
		}
		resp.Jobs = append(resp.Jobs, pbJob)

		switch j.Status {
		case "pending":
			resp.PendingCount++
		case "running":
			resp.RunningCount++
		case "completed":
			resp.CompletedCount++
		case "failed":
			resp.FailedCount++
		}
	}

	// Merge scan status from peers
	s.mergePeerScanStatus(ctx, resp)

	return resp, nil
}

// mergePeerScanStatus fetches scan job status from all peers and merges into
// resp. Nothing is merged when a peer is asking: it wants this daemon's own jobs
// only (#4869).
func (s *SecurityServer) mergePeerScanStatus(ctx context.Context, resp *pb.GetScanStatusResponse) {
	if s.peerPool == nil || isPeerFetch(ctx) {
		return
	}
	authToken := extractAuthToken(ctx)
	peers := s.peerPool.Peers()
	if len(peers) == 0 {
		return
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, peer := range peers {
		if healthy, _ := s.peerPool.HealthOf(peer); !healthy {
			continue
		}
		wg.Add(1)
		go func(pc *PeerClient) {
			defer wg.Done()
			body, err := pc.ForwardScanStatus(authToken)
			if err != nil {
				log.Printf("[security] failed to fetch scan status from peer %s: %v", pc.ID, err)
				return
			}
			var peerResp pb.GetScanStatusResponse
			if err := protojson.Unmarshal(body, &peerResp); err != nil {
				log.Printf("[security] failed to parse scan status from peer %s: %v", pc.ID, err)
				return
			}
			// Tag peer jobs with backend_id
			for _, j := range peerResp.Jobs {
				if j.BackendId == "" {
					j.BackendId = pc.ID
				}
			}
			mu.Lock()
			resp.Jobs = append(resp.Jobs, peerResp.Jobs...)
			resp.PendingCount += peerResp.PendingCount
			resp.RunningCount += peerResp.RunningCount
			resp.CompletedCount += peerResp.CompletedCount
			resp.FailedCount += peerResp.FailedCount
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
}
