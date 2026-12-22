package server

import (
	"context"
	"errors"
	"testing"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4271 — GetContainer reads the pending-creation entry, asks the backend,
// then retires the entry. A new create for the same user may register a fresh
// entry in between, and that one must survive.

// getHookBoxBackend runs a hook inside Get, i.e. exactly between
// GetContainer's read of the pending entry and its retire.
type getHookBoxBackend struct {
	box.BoxBackend
	onGet  func()
	status *box.BoxStatus
	err    error
}

func (b *getHookBoxBackend) Kind() box.BackendKind { return box.KindK8s }

func (b *getHookBoxBackend) Get(context.Context, box.BoxRef) (*box.BoxStatus, error) {
	b.onGet()
	return b.status, b.err
}

func TestGetContainer_RetiresOnlyTheEntryItRead(t *testing.T) {
	found := &box.BoxStatus{
		Ref:   box.BoxRef{Tenant: "alice", Name: "alice-container"},
		State: pb.ContainerState_CONTAINER_STATE_RUNNING,
	}
	cases := []struct {
		name     string
		status   *box.BoxStatus
		getErr   error
		replaced bool
	}{
		{name: "found, entry replaced mid-call survives", status: found, replaced: true},
		{name: "found, unchanged entry is retired", status: found},
		{name: "not found, entry replaced mid-call survives", getErr: errors.New("no such box"), replaced: true},
		{name: "not found, unchanged entry is retired", getErr: errors.New("no such box")},
		{name: "nil status, entry replaced mid-call survives", replaced: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newPendingServer(&PendingCreation{Username: "alice", Done: true})
			fresh := &PendingCreation{Username: "alice"}
			s.boxBackend = &getHookBoxBackend{
				status: c.status,
				err:    c.getErr,
				onGet: func() {
					if !c.replaced {
						return
					}
					s.pendingMu.Lock()
					defer s.pendingMu.Unlock()
					s.pendingCreations["alice"] = fresh
				},
			}

			_, err := s.GetContainer(adminListCtx(), &pb.GetContainerRequest{Username: "alice"})
			if wantErr := c.status == nil; (err != nil) != wantErr {
				t.Fatalf("GetContainer error = %v, want error %v", err, wantErr)
			}

			s.pendingMu.RLock()
			got, exists := s.pendingCreations["alice"]
			s.pendingMu.RUnlock()
			switch {
			case c.replaced && got != fresh:
				t.Fatalf("new create's pending entry = %v, want it to survive the retire", got)
			case !c.replaced && exists:
				t.Fatalf("finished entry %v was not retired", got)
			}
		})
	}
}
