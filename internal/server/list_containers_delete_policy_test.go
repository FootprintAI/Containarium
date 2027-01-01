package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// The list says for which boxes delete_policy can be believed (#4876): this
// daemon's own and a peer's own (every release that can protect a box sends
// it). Never a box a peer relayed, whatever that peer says: a delete for it
// through this daemon lands on the peer's own box of that username.
func TestListContainers_SaysWhereDeletePolicyIsKnown(t *testing.T) {
	body, err := protojson.Marshal(&pb.ListContainersResponse{Containers: []*pb.Container{
		{Name: "peerown-container", CreatedAt: 1_700_000_000},
		{Name: "relayed-container", CreatedAt: relayedCreatedAt, BackendId: "behind"},
		{Name: "vouched-container", CreatedAt: relayedCreatedAt, BackendId: "behind", DeletePolicyReported: true},
		// A Kubernetes daemon gives its own boxes no creation time either.
		{Name: "k8sown-container", CreatedAt: relayedCreatedAt, BackendId: "k8s"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	mock := incustest.NewMockBackend()
	mock.Containers["local-container"] = &incus.ContainerInfo{Name: "local-container", State: "Stopped"}
	pool := NewPeerPool("hub", "", nil, "")
	pool.peers["peer-a"] = peerFor(srv)
	s := &ContainerServer{manager: container.NewWithBackend(mock), peerPool: pool}

	resp, err := s.ListContainers(adminListCtx(), &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	got := map[string]bool{}
	for _, c := range resp.Containers {
		got[c.Name] = c.DeletePolicyReported
	}
	want := map[string]bool{
		"local-container":   true,
		"peerown-container": true,
		"relayed-container": false,
		"vouched-container": false,
		"k8sown-container":  true,
	}
	for name, reported := range want {
		if have, listed := got[name]; !listed || have != reported {
			t.Errorf("%s: listed=%v delete_policy_reported=%v, want %v", name, listed, have, reported)
		}
	}
}
