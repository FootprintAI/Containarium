package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/cloud"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	"github.com/footprintai/containarium/pkg/core/network"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"golang.org/x/net/dns/dnsmessage"
)

// #3986 (#3787 slice 2c): an error built from a tenant-controlled value (a
// box name derived from the tenant, a route protocol label, a hostname, or a
// peer reply that can echo one) must stay one clean log line. A bare %s lets
// "\n" start a forged log line and "\x1b" drive a terminal that tails the
// log; %q escapes both.
//
// Each test below drives one error path with a value holding both bytes. The
// helpers carry their own names so they do not collide with the ones from the
// other slices of #3787.

// evilValue holds a line break (a forged second log line) and an ANSI escape.
const evilValue = "evil\nFORGED level=error msg=pwned \x1b[31m"

// requireCleanLine fails when err is nil, is not from the path under test
// (wantSubstr), or holds any raw control byte.
func requireCleanLine(t *testing.T, err error, wantSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatal("got no error, want one built from the hostile value")
	}
	msg := err.Error()
	if !strings.Contains(msg, wantSubstr) {
		t.Fatalf("error %q is not from the path under test (want %q in it)", msg, wantSubstr)
	}
	for i := 0; i < len(msg); i++ {
		if c := msg[i]; c < 0x20 || c == 0x7f {
			t.Errorf("error holds raw control byte %#02x at offset %d: %q", c, i, msg)
		}
	}
}

// evilPeer serves the container list with the given boxes (none: it answers
// the list with a failure, so the peer counts as unreachable) and fails every
// other request with a body that echoes the hostile value.
func evilPeer(t *testing.T, boxes ...string) *PeerClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/containers" && len(boxes) > 0 {
			var cs []map[string]any
			for _, b := range boxes {
				cs = append(cs, map[string]any{"name": b, "username": strings.TrimSuffix(b, "-container"), "state": "CONTAINER_STATE_RUNNING"})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"containers": cs})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("no such box " + evilValue))
	}))
	t.Cleanup(srv.Close)
	return &PeerClient{ID: "peer-a", Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
}

// --- cloud_container_actuator.go (rows 40-46) ---

func TestCloudActuator_ErrorsQuoteTheBoxName(t *testing.T) {
	boom := errors.New("incus unavailable")
	spec := cloud.ContainerSpec{LocalName: evilValue, OrgID: "org-1"}
	gone := func(string) (*incus.ContainerInfo, error) { return nil, errors.New("not found") }
	present := func(state, tenant string) func(string) (*incus.ContainerInfo, error) {
		return func(n string) (*incus.ContainerInfo, error) {
			return &incus.ContainerInfo{Name: n, State: state, Tenant: tenant}, nil
		}
	}

	cases := []struct {
		name string
		want string
		run  func(m *incustest.MockBackend) error
	}{
		{"create fails", "create ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = gone
			m.CreateContainerFunc = func(incus.ContainerConfig) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureRunning(context.Background(), spec)
		}},
		{"label stamp fails after create", "stamp tenant label on ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = gone
			m.CreateContainerFunc = func(incus.ContainerConfig) error { return nil }
			m.SetConfigFunc = func(string, string, string) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureRunning(context.Background(), spec)
		}},
		{"label stamp fails on a stopped box", "stamp tenant label on ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = present("Stopped", "other-org")
			m.SetConfigFunc = func(string, string, string) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureRunning(context.Background(), spec)
		}},
		{"label stamp fails on a running box", "stamp tenant label on ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = present("Running", "other-org")
			m.SetConfigFunc = func(string, string, string) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureRunning(context.Background(), spec)
		}},
		{"start fails", "start ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = present("Stopped", "org-1")
			m.StartContainerFunc = func(string) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureRunning(context.Background(), spec)
		}},
		{"stop fails", "stop ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = present("Running", "org-1")
			m.StopContainerFunc = func(string, bool) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureStopped(context.Background(), evilValue)
		}},
		{"delete fails", "delete ", func(m *incustest.MockBackend) error {
			m.GetContainerFunc = present("Running", "org-1")
			m.DeleteContainerFunc = func(string) error { return boom }
			return (&cloudContainerActuator{incus: m}).EnsureDeleted(context.Background(), evilValue)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			requireCleanLine(t, c.run(incustest.NewMockBackend()), c.want)
		})
	}
}

// --- passthrough_store_access.go (row 155) ---

type failingDeletePassthroughStore struct{ *fakePassthroughStore }

func (failingDeletePassthroughStore) DeleteWrittenUntil(context.Context, int, string, time.Time) error {
	return errors.New("store unavailable")
}

func TestRemovePassthroughRoutes_QuotesTheProtocolLabel(t *testing.T) {
	store := newFakePassthroughStore()
	if err := store.Save(context.Background(), &network.PassthroughRecord{
		ExternalPort: 4566, TargetIP: "10.0.3.5", TargetPort: 4566,
		Protocol: evilValue, ContainerName: "alice-container", Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	err := removePassthroughRoutes(context.Background(), failingDeletePassthroughStore{store}, "alice-container", time.Now())

	requireCleanLine(t, err, "delete passthrough route")
}

// --- domain_resolver_dns.go (rows 101, 102) ---

func TestDNSResolver_NoRecordsErrorQuotesTheHostname(t *testing.T) {
	server := startDNSServer(t, byType()) // answers, but with no A/AAAA records
	r := &dnsTTLResolver{servers: []string{server}, timeout: 2e9}

	_, err := r.LookupAddrsTTL(context.Background(), evilValue)

	requireCleanLine(t, err, "no A/AAAA records")
}

func TestParseDNSReply_RCodeErrorQuotesTheName(t *testing.T) {
	name, err := dnsmessage.NewName(evilValue + ".")
	if err != nil {
		t.Fatal(err)
	}
	msg, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{ID: 7, Response: true, RCode: dnsmessage.RCodeNameError},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = parseDNSReply(msg, 7, name, dnsmessage.TypeA)

	requireCleanLine(t, err, "dns: ")
}

// --- move_container.go (rows 146, 147) ---

func TestForwardPrepareEncryptedMigration_QuotesThePeerBody(t *testing.T) {
	_, err := forwardPrepareEncryptedMigration(evilPeer(t), "token", &pb.PrepareEncryptedMigrationRequest{Username: "alice"})

	requireCleanLine(t, err, "pre-flight RPC returned")
}

func TestForwardAdoptMigratedContainer_QuotesThePeerBody(t *testing.T) {
	_, err := forwardAdoptMigratedContainer(evilPeer(t), "token", &pb.AdoptMigratedContainerRequest{Username: "alice"})

	requireCleanLine(t, err, "adopt RPC returned")
}

// --- container_server.go (rows 63-77), through a peer ---

// peerServer is a ContainerServer with no local collaborator manager, whose
// local manager finds no box, and whose only peer is p.
func peerServer(p *PeerClient) *ContainerServer {
	pp := NewPeerPool("local-vm", "", nil, "")
	pp.peers[p.ID] = p
	backend := incustest.NewMockBackend()
	backend.GetContainerFunc = func(string) (*incus.ContainerInfo, error) { return nil, errors.New("not found") }
	return &ContainerServer{manager: container.NewWithBackend(backend), peerPool: pp}
}

func TestContainerServer_PeerErrorsQuoteTenantValues(t *testing.T) {
	ctx := tenantCtx(evilValue)
	const key = "ssh-ed25519 AAAA test"

	cases := []struct {
		name string
		peer func(t *testing.T) *PeerClient
		want string
		run  func(s *ContainerServer) error
	}{
		{"resize, backend unreachable", func(t *testing.T) *PeerClient { return evilPeer(t) }, "cannot resize", func(s *ContainerServer) error {
			_, err := s.ResizeContainer(ctx, &pb.ResizeContainerRequest{Username: evilValue, Cpu: "2"})
			return err
		}},
		{"resize, peer fails", func(t *testing.T) *PeerClient { return evilPeer(t, "alice-container") }, "for resize", func(s *ContainerServer) error {
			_, err := s.ResizeContainer(tenantCtx("alice"), &pb.ResizeContainerRequest{Username: "alice", Cpu: "2"})
			return err
		}},
		{"cleanup disk, backend unreachable", func(t *testing.T) *PeerClient { return evilPeer(t) }, "cannot cleanup disk", func(s *ContainerServer) error {
			_, err := s.CleanupDisk(ctx, &pb.CleanupDiskRequest{Username: evilValue})
			return err
		}},
		{"cleanup disk, peer fails", func(t *testing.T) *PeerClient { return evilPeer(t, "alice-container") }, "for cleanup", func(s *ContainerServer) error {
			_, err := s.CleanupDisk(tenantCtx("alice"), &pb.CleanupDiskRequest{Username: "alice"})
			return err
		}},
		{"add collaborator, backend unreachable", func(t *testing.T) *PeerClient { return evilPeer(t) }, "cannot add collaborator", func(s *ContainerServer) error {
			_, err := s.AddCollaborator(ctx, &pb.AddCollaboratorRequest{OwnerUsername: evilValue, CollaboratorUsername: "bob", SshPublicKeys: []string{key}})
			return err
		}},
		{"add collaborator, peer fails", func(t *testing.T) *PeerClient { return evilPeer(t, "alice-container") }, "peer peer-a returned status", func(s *ContainerServer) error {
			_, err := s.AddCollaborator(tenantCtx("alice"), &pb.AddCollaboratorRequest{OwnerUsername: "alice", CollaboratorUsername: "bob", SshPublicKeys: []string{key}})
			return err
		}},
		{"remove collaborator, backend unreachable", func(t *testing.T) *PeerClient { return evilPeer(t) }, "cannot remove collaborator", func(s *ContainerServer) error {
			_, err := s.RemoveCollaborator(ctx, &pb.RemoveCollaboratorRequest{OwnerUsername: evilValue, CollaboratorUsername: "bob"})
			return err
		}},
		{"list collaborators, backend unreachable", func(t *testing.T) *PeerClient { return evilPeer(t) }, "cannot list collaborators", func(s *ContainerServer) error {
			_, err := s.ListCollaborators(ctx, &pb.ListCollaboratorsRequest{OwnerUsername: evilValue})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			requireCleanLine(t, c.run(peerServer(c.peer(t))), c.want)
		})
	}
}
