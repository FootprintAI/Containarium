package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803 with a create on record: an entry a peer relays from one of its own
// peers can be a box that is listed elsewhere, or another one.

// wantMayBeTwo checks that a delete is refused, with force too, and names the
// backends.
func wantMayBeTwo(t *testing.T, s *ContainerServer, backends ...string) {
	t.Helper()
	for _, force := range []bool{false, true} {
		_, err := deleteAliceResp(s, force)
		if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "may be the same box") || !strings.Contains(err.Error(), "--backend-id") {
			t.Errorf("force=%v: err = %v, want a refusal that says it may be one box and how to go on", force, err)
			continue
		}
		for _, id := range backends {
			if !strings.Contains(err.Error(), fmt.Sprintf("%q", id)) {
				t.Errorf("force=%v: err = %v, want it to name %q", force, err, id)
			}
		}
	}
}

func TestDeleteContainer_CreatesListedBoxAlsoRelayedIsRefused(t *testing.T) {
	s, onRelay, onCreate := besideCreate(t,
		peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceCreated(time.Now().Add(-time.Hour))},
		peerScript{list: relayedAlice("other")})
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "other", "")

	wantMayBeTwo(t, s, "other", "remote")
	wantDeletes(t, onRelay, onCreate, 0, 0)

	if err := deleteAliceOn(s, "other"); err != nil {
		t.Errorf("delete on other: %v", err)
	}
	wantDeletes(t, onRelay, onCreate, 0, 1)
}

// Without the record the next read could report the create's box instead.
func TestGetContainer_NewerBoxBesideTheCreatesOwnKeepsTheRecord(t *testing.T) {
	s, onNewer, onCreate := besideCreate(t,
		peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceCreated(time.Now().Add(-time.Hour))},
		peerScript{list: aliceCreated(time.Now().Add(-time.Minute))})
	for i := 0; i < 3; i++ {
		wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
	}
	if got := recordedBackend(s); got != "other" {
		t.Errorf("record names %q, want %q", got, "other")
	}
	deleteAliceOK(t, s)
	wantDeletes(t, onNewer, onCreate, 1, 0)
}

// The older box is known by its creation time only, so the record is what tells
// the two apart once the create has finished.
func TestGetContainer_FinishedCreateBesideABoxOlderByTimeKeepsTheRecord(t *testing.T) {
	s, onOlder, onCreate := besideCreate(t,
		peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceCreated(time.Now().Add(-time.Hour))},
		peerScript{list: aliceCreated(time.Now().Add(-2 * time.Hour))})
	for i := 0; i < 3; i++ {
		wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "other", "")
	}
	deleteAliceOK(t, s)
	wantDeletes(t, onOlder, onCreate, 0, 1)
}

// In every layout, a delete that goes ahead removes the box a read reports, and
// one that is refused removes nothing. With an older create still running here,
// it also ends that one, and removes the box it has made (#4847).
func TestDeleteContainer_GoesWhereAReadPoints(t *testing.T) {
	creates := map[string]peerScript{
		"failed":     failedCreatePeer(),
		"running":    {get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, "")},
		"listed":     {get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceCreated(time.Now().Add(-time.Hour))},
		"gone":       {},
		"no answer":  {getStatus: http.StatusServiceUnavailable},
		"gone since": {list: aliceCreated(time.Now().Add(-time.Hour))},
	}
	entries := map[string]string{
		"none":                `{"containers":[]}`,
		"older":               aliceCreated(time.Now().Add(-2 * time.Hour)),
		"newer":               aliceCreated(time.Now().Add(-time.Minute)),
		"unclear":             aliceListed,
		"relayed from create": relayedAlice("other"),
		"relayed from remote": relayedAlice("remote"),
		"relayed from third":  relayedAlice("third"),
	}
	allowed := 0
	for create, createScript := range creates {
		for onRemote, remoteList := range entries {
			for onRelay, relayList := range entries {
				t.Run(fmt.Sprintf("create %s, remote %s, relay %s", create, onRemote, onRelay), func(t *testing.T) {
					plain := ""
					for i, c := range []struct{ readFirst, olderHere, boxHere bool }{
						{}, {readFirst: true}, {olderHere: true}, {olderHere: true, boxHere: true},
					} {
						name := fmt.Sprintf("%+v", c)
						setup := func() (*failedCreateHost, map[string]int) {
							sent := map[string]int{}
							h, _, _ := besideCreateHost(t, createScript, peerScript{})
							add := func(id string, sc peerScript) {
								sc.id, sc.onDelete = id, func() { sent[id]++ }
								joinPeer(t, h.s.peerPool, sc)
							}
							add("other", createScript)
							add("remote", peerScript{list: remoteList})
							add("relay", peerScript{list: relayList})
							return h, sent
						}
						if i == 0 {
							other, _ := setup()
							plain = readBackend(other.s)
						}
						h, sent := setup()
						reported := plain
						if c.readFirst {
							reported = readBackend(h.s)
						}
						if c.olderHere {
							// A read reports it as CREATING until it is cancelled;
							// the box on the peers is the one read without it.
							olderCreateRunsHere(h.s)
							if st, ok := aliceState(h.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
								t.Fatalf("%s: read = %v, %v; want CREATING", name, st, ok)
							}
							h.instances[aliceBox] = c.boxHere
						}
						_, err := deleteAliceResp(h.s, false)
						gone := create == "gone" || create == "gone since"
						switch {
						case err != nil:
							if len(sent) != 0 && !gone {
								t.Errorf("%s: refused (%v), but sent to %v", name, err, sent)
							}
							if c.boxHere && !h.hasInstance() {
								t.Errorf("%s: refused (%v), but the box here is gone", name, err)
							}
							continue
						case c.boxHere && h.hasInstance():
							t.Errorf("%s: the box here is still there", name)
						case c.boxHere:
							// The box here and the newer create's, and no other.
							if want := map[bool]int{true: 0, false: 1}[gone]; sent["other"] != want || len(sent) != want {
								t.Errorf("%s: sent to %v, want %d to the create's peer only", name, sent, want)
							}
						case c.olderHere && gone && onRemote != "newer" && onRelay != "newer" && (createScript.list == "" || onRemote != "none" || onRelay != "none"):
							// Nothing is left of the newer create: only the older
							// one ends. Without a box here, as with one, a read
							// has not shown the others (#4894). When its peer is
							// the only one that still lists a box, it is asked.
							if len(sent) != 0 {
								t.Errorf("%s: sent to %v, want none", name, sent)
							}
						default:
							if onRemote == "none" && onRelay == "none" && reported == "" {
								reported = "other" // nothing is listed: the create's peer answers (#4535)
							}
							if len(sent) != 1 || sent[reported] != 1 {
								t.Errorf("%s: sent to %v, a read reports %q", name, sent, reported)
							}
						}
						allowed++
					}
				})
			}
		}
	}
	if allowed == 0 {
		t.Error("no delete went ahead")
	}
}
