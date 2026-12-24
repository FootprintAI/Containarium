package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// specBoxes is a slowBoxes that keeps the spec each create was given.
type specBoxes struct {
	*slowBoxes
	mu    sync.Mutex
	specs []box.BoxSpec
}

func (b *specBoxes) Create(ctx context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	b.mu.Lock()
	b.specs = append(b.specs, spec)
	b.mu.Unlock()
	return b.slowBoxes.Create(ctx, spec)
}

// An owner box's stamp, set by the daemon's own deploy on the create's
// context, reaches the backend in the create spec; a create without it
// carries no stamp.
func TestCreateContainer_AgentBoxStampRidesInTheCreateSpec(t *testing.T) {
	jump := stubJumpAccounts(t)
	release := make(chan struct{})
	close(release)
	b := &specBoxes{slowBoxes: &slowBoxes{release: release}}
	s := warnedTestServer(&warnedBoxes{slowBoxes: b.slowBoxes})
	s.boxBackend = b
	ctx := asyncCreateCtx(context.Background())

	st := agentBoxOwnerStamp{skillID: "coder", ownerDigest: ownerStamp("org-a")}
	if _, err := s.createContainerAuthorized(withAgentBoxStamp(ctx, st), &pb.CreateContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("stamped create: %v", err)
	}
	waitJump(t, jump, "alice")
	b.created = false
	if _, err := s.createContainerAuthorized(ctx, &pb.CreateContainerRequest{Username: "bob"}); err != nil {
		t.Fatalf("plain create: %v", err)
	}
	waitJump(t, jump, "bob")
	if len(b.specs) != 2 {
		t.Fatalf("creates = %d, want 2", len(b.specs))
	}
	if got := b.specs[0]; got.AgentBoxSkill != st.skillID || got.AgentBoxOwner != st.ownerDigest {
		t.Errorf("stamped create spec = (%q, %q), want (%q, %q)", got.AgentBoxSkill, got.AgentBoxOwner, st.skillID, st.ownerDigest)
	}
	if got := b.specs[1]; got.AgentBoxSkill != "" || got.AgentBoxOwner != "" {
		t.Errorf("plain create spec carries a stamp: (%q, %q)", got.AgentBoxSkill, got.AgentBoxOwner)
	}
}

// waitJump waits for the jump-account step a create starts in the background,
// so it has finished before the test's stub is restored.
func waitJump(t *testing.T, jump <-chan string, want string) {
	t.Helper()
	select {
	case got := <-jump:
		if got != want {
			t.Fatalf("jump account for %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no jump-account step for %q", want)
	}
}
