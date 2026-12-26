package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/agentengine"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	"github.com/footprintai/containarium/pkg/core/skills"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// servedA2AToken is the A2A credential startServeMode exports into the box.
func servedA2AToken(t *testing.T, containerName, skillID string) string {
	t.Helper()
	box := &serveBox{}
	s := serveServer(box)
	s.tokens = a2aTestServer(t).tokens
	if err := s.startServeMode(context.Background(), containerName, "/seed/run-1", skillID, agentengine.Resolved{}, ""); err != nil {
		t.Fatalf("startServeMode(%q): %v", containerName, err)
	}
	for _, cmd := range box.cmds {
		if _, rest, ok := strings.Cut(cmd, "CONTAINARIUM_A2A_TOKEN='"); ok {
			token, _, _ := strings.Cut(rest, "'")
			return token
		}
	}
	t.Fatalf("startServeMode(%q) exported no A2A token", containerName)
	return ""
}

// Each org's box for a skill holds a credential of its own (#4641): a box
// holding one cannot deliver a task to another org's box of the same skill,
// or to the shared one. A shared box keeps the credential it had.
func TestServeMode_OwnerBoxCredentialIsPerBox(t *testing.T) {
	shared := servedA2AToken(t, boxContainerFor("", "hello-agent"), "hello-agent")
	orgA := servedA2AToken(t, boxContainerFor("org-a", "hello-agent"), "hello-agent")
	orgB := servedA2AToken(t, boxContainerFor("org-b", "hello-agent"), "hello-agent")

	if want := a2aTestServer(t).agentA2ASecret("hello-agent"); shared != want {
		t.Errorf("shared box credential changed: %q, want %q", shared, want)
	}
	if orgA == shared || orgB == shared || orgA == orgB {
		t.Errorf("boxes share a credential: shared=%q org-a=%q org-b=%q", shared, orgA, orgB)
	}
}

// A skill id shaped like an owner box's keeps its shared box's credential.
func TestBoxA2ASecret_OwnerShapedSkillIDStaysShared(t *testing.T) {
	const id = "abcdefgh-o0123456789abcdef"
	s := a2aTestServer(t)
	if got, want := s.boxA2ASecret(boxContainerFor("", id), id), s.agentA2ASecret(id); got != want {
		t.Errorf("shared box of %q: credential %q, want %q", id, got, want)
	}
	if s.boxA2ASecret(boxContainerFor("org-a", id), id) == s.agentA2ASecret(id) {
		t.Errorf("org box of %q holds the shared credential", id)
	}
}

// The daemon presents the credential of the box it delivers to: what that box
// was launched holding.
func TestSendAgentTask_SendsTheOwnerBoxCredential(t *testing.T) {
	const runID = "run-owned-hop"
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", a2aPort))
	if err != nil {
		t.Fatalf("listen on the A2A port: %v", err)
	}
	var gotAuth string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	}))
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	backend := incustest.NewMockBackend()
	name := boxContainerFor("org-a", "hello-agent")
	backend.Containers[name] = &incus.ContainerInfo{Name: name, State: "Running", IPAddress: "127.0.0.1"}
	s := a2aTestServer(t)
	s.catalog = skills.GetDefault()
	s.recipes = &RecipeServer{containers: &ContainerServer{manager: container.NewWithBackend(backend)}}
	set := newCrewPeerSet([]string{"relay-agent", "hello-agent"})
	set.owner = "org-a"
	s.crewPeers.Store(runID, set)

	if _, err := s.SendAgentTask(asDaemonHop(auth.ContextWithTestSubjectScopes(
		context.Background(), "admin", []string{auth.RoleAdmin}, []string{auth.ScopeAgentsCall})), &pb.SendAgentTaskRequest{
		FromSkillId: "relay-agent", ToPeerId: "hello-agent", RunId: runID,
	}); err != nil {
		t.Fatalf("SendAgentTask: %v", err)
	}
	if want := "Bearer " + servedA2AToken(t, name, "hello-agent"); gotAuth != want {
		t.Errorf("Authorization = %q, want the org box's own credential %q", gotAuth, want)
	}
}
