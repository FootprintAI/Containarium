package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4896: an older create has made its box here, the newer create's peer "other"
// gives no usable answer, and "remote" lists an older box. Force is refused, so
// the refusal must not suggest it.

func unansweredBesideBoxHereHost(t *testing.T) (h *heldCreate, onOlder, onNewer *atomic.Int32) {
	t.Helper()
	onOlder, onNewer = new(atomic.Int32), new(atomic.Int32)
	pool, _ := fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onOlder.Add(1) }})
	joinPeer(t, pool, peerScript{
		id: "other", getStatus: http.StatusServiceUnavailable, delStatus: http.StatusServiceUnavailable,
		onDelete: func() { onNewer.Add(1) },
	})
	h = supersededHeldCreate(t, pool, "other")
	giveInstance(h)
	return h, onOlder, onNewer
}

// suggestedBackends reads the backends a refusal says to name.
func suggestedBackends(t *testing.T, err error) []string {
	t.Helper()
	_, hint, found := strings.Cut(status.Convert(err).Message(), backendFlags+": ")
	if !found {
		t.Fatalf("err = %v, want one that lists backends to name", err)
	}
	var ids []string
	for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(hint, -1) {
		ids = append(ids, m[1])
	}
	return ids
}

func TestDeleteContainer_UnansweredCreateBesideABoxHereSuggestsWhatWorks(t *testing.T) {
	for name, force := range map[string]bool{"plain": false, "force": true} {
		t.Run(name, func(t *testing.T) {
			h, onOlder, onNewer := unansweredBesideBoxHereHost(t)

			_, err := deleteAliceResp(h.s, force)

			if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), `"other"`) {
				t.Fatalf("err = %v, want Unavailable naming the peer that did not answer", err)
			}
			if strings.Contains(err.Error(), "force removes") {
				t.Errorf("err = %v, which suggests a force that is refused", err)
			}
			wantDeletes(t, onOlder, onNewer, 0, 0)
			if !h.hasInstance() {
				t.Error("the refused delete removed the box here")
			}
			if st, ok := aliceState(h.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
				t.Errorf("the older create reads %v (found %v), want CREATING", st, ok)
			}

			suggested := suggestedBackends(t, err)
			if want := []string{"local", "remote"}; !slices.Equal(suggested, want) {
				t.Fatalf("suggested backends = %q, want %q", suggested, want)
			}
			// Each suggestion is followed on a host of its own.
			for _, id := range suggested {
				t.Run("then "+id, func(t *testing.T) {
					h, onOlder, onNewer := unansweredBesideBoxHereHost(t)
					if _, err := deleteAliceResp(h.s, force); err == nil {
						t.Fatal("the delete that names no backend succeeded")
					}

					if err := deleteAliceOn(h.s, id); err != nil {
						t.Fatalf("delete on %s: %v", id, err)
					}

					here := id == "local"
					if h.hasInstance() == here {
						t.Errorf("box here left = %v, want %v", here, !here)
					}
					if here {
						wantDeletes(t, onOlder, onNewer, 0, 0)
						wantOlderCancelled(t, h.s)
					} else {
						wantDeletes(t, onOlder, onNewer, 1, 0)
					}
				})
			}
		})
	}
}

// Before the older create has made its box, the plain refusal suggests force,
// and that works.
func TestDeleteContainer_UnansweredCreateWithNoBoxHereYetStillTakesForce(t *testing.T) {
	h, onOlder, onNewer := unansweredBesideBoxHereHost(t)
	h.mu.Lock()
	delete(h.instances, aliceBox)
	h.mu.Unlock()

	if _, err := deleteAliceResp(h.s, false); err == nil || !strings.Contains(err.Error(), "a delete with force removes that older box only") {
		t.Fatalf("err = %v, want a refusal that suggests force", err)
	}
	wantDeletes(t, onOlder, onNewer, 0, 0)

	if _, err := deleteAliceResp(h.s, true); err != nil {
		t.Fatalf("forced delete: %v", err)
	}
	wantDeletes(t, onOlder, onNewer, 1, 0)
	wantOlderCancelled(t, h.s)
}
