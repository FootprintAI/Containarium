package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/security"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4869: a healthy peer that answers its box list with HTTP 500 is unreachable.
// That must not stop a scan or install of a box that is on this daemon, and must
// still stop one of a box that is not known to be here.
func TestClamav_PeerListErrorBlocksOnlyABoxThatIsNotLocal(t *testing.T) {
	const box = "alice-container"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"code":13,"message":"failed to list containers"}`))
	}))
	t.Cleanup(srv.Close)
	failing := func() *PeerClient {
		return &PeerClient{ID: "peer-a", Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
	}
	down := func() *PeerClient { return &PeerClient{ID: "peer-a", Healthy: false} }

	lookupFails := func(err error) func(string) (*incus.ContainerInfo, error) {
		// Wrapped the way incus.Client.GetContainer wraps it.
		return func(string) (*incus.ContainerInfo, error) {
			return nil, fmt.Errorf("failed to get container: %w", err)
		}
	}
	isLocal := func(name string) (*incus.ContainerInfo, error) {
		if name != box {
			return nil, api.StatusErrorf(http.StatusNotFound, "Instance not found")
		}
		return &incus.ContainerInfo{Name: name}, nil
	}

	for _, tc := range []struct {
		name      string
		peer      func() *PeerClient
		lookup    func(string) (*incus.ContainerInfo, error)
		wantLocal bool
	}{
		{"list error, box is local", failing, isLocal, true},
		{"peer down, box is local", down, isLocal, true},
		{"list error, box is not local", failing, lookupFails(api.StatusErrorf(http.StatusNotFound, "Instance not found")), false},
		{"list error, local lookup fails", failing, lookupFails(errors.New("connection refused")), false},
		{"list error, no runtime to ask", failing, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := serverWithPeers(tc.peer())
			s.lookupLocalBox = tc.lookup
			s.scanner = &security.Scanner{}

			t.Run("install", func(t *testing.T) {
				_, err := s.InstallClamav(tenantCtx("alice"), &pb.InstallClamavRequest{ContainerName: box})
				// Both paths answer Unavailable here, so the message tells them apart.
				want := "unreachable"
				if tc.wantLocal {
					want = "container runtime is not available"
				}
				if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), want) {
					t.Errorf("got %v, want Unavailable with %q", err, want)
				}
			})

			t.Run("scan", func(t *testing.T) {
				ranLocally, err := scanRanLocally(t, s, box)
				if ranLocally != tc.wantLocal {
					t.Fatalf("local scan ran = %v (err %v), want %v", ranLocally, err, tc.wantLocal)
				}
				if !tc.wantLocal && (err == nil || !strings.Contains(err.Error(), "unreachable")) {
					t.Errorf("got %v, want an error naming the unreachable backend", err)
				}
			})
		})
	}
}

// scanRanLocally triggers a scan on a server whose scanner is a zero value with
// no store. Only the local path touches that store, and it panics there, so a
// panic is the proof that the scan was handled on this daemon.
func scanRanLocally(t *testing.T, s *SecurityServer, box string) (ranLocally bool, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			ranLocally = true
		}
	}()
	_, err = s.TriggerClamavScan(tenantCtx("alice"), &pb.TriggerClamavScanRequest{ContainerName: box})
	return false, err
}
