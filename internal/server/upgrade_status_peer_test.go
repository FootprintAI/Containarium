package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4824: a peer keeps its upgrade jobs in its own memory, so a poll that names
// the peer is answered by the peer.
func TestGetUpgradeStatus_Peer(t *testing.T) {
	var requests []string
	var gotAuth string
	peerCode := http.StatusOK
	s := &ContainerServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.RequestURI)
		gotAuth = r.Header.Get("Authorization")
		// A slow peer must not block local upgrades.
		if s.upgradeMu.TryLock() {
			s.upgradeMu.Unlock()
		} else {
			t.Error("upgradeMu is held while the peer is asked")
		}
		w.WriteHeader(peerCode)
		_, _ = w.Write([]byte(`{"status":"failed","currentVersion":"0.1.0","error":"download: no data","completedAt":"2026-01-02T03:04:05Z","targetVersion":"v0.2.0"}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	s.peerPool = NewPeerPool("local", "", []string{"peer-1=" + addr}, "")
	// Added to the metadata already there, which carries the test subject.
	md, _ := metadata.FromIncomingContext(adminUpgradeCtx())
	ctx := metadata.NewIncomingContext(adminUpgradeCtx(), metadata.Join(md, metadata.Pairs("authorization", "Bearer test-token")))

	resp, err := s.GetUpgradeStatus(ctx, &pb.GetUpgradeStatusRequest{UpgradeId: "upg-1", BackendId: "peer-1"})
	if err != nil {
		t.Fatalf("GetUpgradeStatus: %v", err)
	}
	if resp.Status != "failed" || resp.Error != "download: no data" || resp.CurrentVersion != "0.1.0" ||
		resp.TargetVersion != "v0.2.0" || resp.CompletedAt != "2026-01-02T03:04:05Z" {
		t.Errorf("response = %v, want the peer's failed job", resp)
	}
	if len(requests) != 1 || requests[0] != "GET /v1/upgrades/upg-1" {
		t.Errorf("peer requests = %q, want one GET /v1/upgrades/upg-1", requests)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("peer got Authorization %q, want the caller's token", gotAuth)
	}

	peerCode = http.StatusForbidden
	if _, err := s.GetUpgradeStatus(ctx, &pb.GetUpgradeStatusRequest{UpgradeId: "upg-1", BackendId: "peer-1"}); status.Code(err) != codes.Internal {
		t.Errorf("peer error status: err = %v, want Internal", err)
	}

	// An empty id and this daemon's own id are answered here.
	requests = nil
	for _, backendID := range []string{"", "local"} {
		resp, err := s.GetUpgradeStatus(ctx, &pb.GetUpgradeStatusRequest{UpgradeId: "upg-1", BackendId: backendID})
		if err != nil || resp.Status != "unknown" {
			t.Errorf("backend %q: response = %v, err = %v, want unknown", backendID, resp, err)
		}
	}
	if len(requests) != 0 {
		t.Errorf("local polls reached the peer: %q", requests)
	}

	if _, err := s.GetUpgradeStatus(ctx, &pb.GetUpgradeStatusRequest{UpgradeId: "upg-1", BackendId: "peer-2"}); status.Code(err) != codes.NotFound {
		t.Errorf("unknown peer: err = %v, want NotFound", err)
	}
	srv.Close()
	if _, err := s.GetUpgradeStatus(ctx, &pb.GetUpgradeStatusRequest{UpgradeId: "upg-1", BackendId: "peer-1"}); status.Code(err) != codes.Unavailable {
		t.Errorf("unreachable peer: err = %v, want Unavailable", err)
	}
	if _, err := (&ContainerServer{}).GetUpgradeStatus(ctx, &pb.GetUpgradeStatusRequest{UpgradeId: "upg-1", BackendId: "peer-1"}); status.Code(err) != codes.Unavailable {
		t.Errorf("no peer pool: err = %v, want Unavailable", err)
	}
}
