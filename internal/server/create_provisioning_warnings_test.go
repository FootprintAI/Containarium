package server

import (
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/internal/metrics/platformstats"
	"github.com/footprintai/containarium/pkg/core/box"
	boxlxc "github.com/footprintai/containarium/pkg/core/box/lxc"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// warnedBoxes is a slowBoxes whose create succeeds with stack-step warnings,
// kept with the box the way the LXC backend keeps them in the instance
// config: the create result carries the full list, every later read the
// bounded one (#4200).
type warnedBoxes struct {
	*slowBoxes
	warnings []string
}

func (b *warnedBoxes) Create(ctx context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	st, err := b.slowBoxes.Create(ctx, spec)
	if st != nil {
		st.Warnings = b.warnings
		st.ProvisioningWarnings = incus.BoundProvisioningWarnings(b.warnings)
	}
	return st, err
}

func (b *warnedBoxes) Get(ctx context.Context, ref box.BoxRef) (*box.BoxStatus, error) {
	st, err := b.slowBoxes.Get(ctx, ref)
	if st != nil {
		st.ProvisioningWarnings = incus.BoundProvisioningWarnings(b.warnings)
	}
	return st, err
}

func warnedTestServer(b *warnedBoxes) *ContainerServer {
	return &ContainerServer{
		boxBackend:       b,
		pendingCreations: map[string]*PendingCreation{},
		platformStats:    platformstats.New(),
		emitter:          events.NewEmitter(events.NewBus()),
	}
}

const stepWarning = `stack "docker" post-install step 1 of 1 failed (usermod -aG docker alice): exit status 6`

// #4200: on an async create the caller holds the CREATING answer before any
// step has run, so the warnings must be readable from GetContainer once
// provisioning settles; they used to reach the daemon log only.
func TestAsyncCreate_StackWarningIsReadableFromGetContainer(t *testing.T) {
	jump := stubJumpAccounts(t)
	b := &warnedBoxes{slowBoxes: &slowBoxes{release: make(chan struct{})}, warnings: []string{stepWarning}}
	s := warnedTestServer(b)
	ctx := asyncCreateCtx(context.Background())

	resp, err := s.CreateContainer(ctx, &pb.CreateContainerRequest{Username: "alice", Stack: "docker", Async: true})
	if err != nil {
		t.Fatalf("async create: %v", err)
	}
	if len(resp.GetWarnings()) != 0 || len(resp.GetContainer().GetProvisioningWarnings()) != 0 {
		t.Fatalf("the CREATING answer cannot know the warnings yet: %+v", resp)
	}

	close(b.release)
	if p := waitPendingDone(t, s, "alice"); p.Error != nil {
		t.Fatalf("async create failed: %v", p.Error)
	}
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
		t.Fatal("the async create never finished publishing the box")
	}

	// Every read after the box settled returns them, not only the first:
	// they live with the box, not in the pending entry.
	for i := 0; i < 2; i++ {
		got, err := s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
		if err != nil {
			t.Fatalf("GetContainer #%d: %v", i+1, err)
		}
		w := got.GetContainer().GetProvisioningWarnings()
		if len(w) != 1 || w[0] != stepWarning {
			t.Errorf("GetContainer #%d provisioning_warnings = %q, want [%q]", i+1, w, stepWarning)
		}
	}
}

// A synchronous create still answers with every warning in
// CreateContainerResponse.warnings, as before #4200.
func TestSyncCreate_StillReturnsWarningsInTheResponse(t *testing.T) {
	jump := stubJumpAccounts(t)
	many := make([]string, incus.MaxProvisioningWarnings+3)
	for i := range many {
		many[i] = stepWarning + strings.Repeat("!", i)
	}
	b := &warnedBoxes{slowBoxes: &slowBoxes{release: make(chan struct{})}, warnings: many}
	close(b.release)
	s := warnedTestServer(b)

	resp, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Stack: "docker"})
	if err != nil {
		t.Fatalf("sync create: %v", err)
	}
	if strings.Join(resp.GetWarnings(), "\n") != strings.Join(many, "\n") {
		t.Errorf("sync create warnings = %d entries, want all %d unchanged", len(resp.GetWarnings()), len(many))
	}
	if got := len(resp.GetContainer().GetProvisioningWarnings()); got != incus.MaxProvisioningWarnings {
		t.Errorf("container.provisioning_warnings has %d entries, want the bounded %d", got, incus.MaxProvisioningWarnings)
	}
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
		t.Fatal("the sync create never ensured the jump account")
	}
}

// toProtoContainer carries the stored warnings, so list and the peer branch
// of GetContainer report them too.
func TestToProtoContainer_ProvisioningWarnings(t *testing.T) {
	st := &box.BoxStatus{Ref: box.BoxRef{Tenant: "alice", Name: "alice-container"}, ProvisioningWarnings: []string{"w"}}
	if got := toProtoContainer(st).GetProvisioningWarnings(); len(got) != 1 || got[0] != "w" {
		t.Errorf("provisioning_warnings = %q, want [w]", got)
	}
}

// GetContainer answers a box on a peer from the peer's list, so the list
// fetch must carry the warnings across (#4200).
func TestPeerFetchContainers_CarriesProvisioningWarnings(t *testing.T) {
	body, err := protojson.Marshal(&pb.ListContainersResponse{Containers: []*pb.Container{{
		Name:                 "alice-container",
		Username:             "alice",
		State:                pb.ContainerState_CONTAINER_STATE_RUNNING,
		ProvisioningWarnings: []string{stepWarning},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	pc := &PeerClient{ID: "test-peer", Addr: srv.Listener.Addr().String(), client: srv.Client()}
	got, err := pc.fetchContainers("")
	if err != nil {
		t.Fatalf("fetchContainers: %v", err)
	}
	if len(got) != 1 || len(got[0].ProvisioningWarnings) != 1 || got[0].ProvisioningWarnings[0] != stepWarning {
		t.Fatalf("peer list = %+v, want the box with its warning", got)
	}
	st := boxlxc.StatusFromInfo(&got[0])
	if w := toProtoContainer(&st).GetProvisioningWarnings(); len(w) != 1 {
		t.Errorf("peer box proto provisioning_warnings = %q, want one", w)
	}
}

// `containarium prune` asks the daemon which boxes are protected (#284), so a
// peer's protected box must not lose the mark on the way through (#4876).
func TestPeerFetchContainers_CarriesDeletePolicy(t *testing.T) {
	body, err := protojson.Marshal(&pb.ListContainersResponse{Containers: []*pb.Container{{
		Name:         "alice-container",
		Username:     "alice",
		DeletePolicy: pb.DeletePolicy_DELETE_POLICY_PROTECTED,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	got, err := peerFor(srv).fetchContainers("")
	if err != nil {
		t.Fatalf("fetchContainers: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("peer list = %+v, want one box", got)
	}
	st := boxlxc.StatusFromInfo(&got[0])
	if p := toProtoContainer(&st).GetDeletePolicy(); p != pb.DeletePolicy_DELETE_POLICY_PROTECTED {
		t.Errorf("peer box delete_policy = %v, want DELETE_POLICY_PROTECTED", p)
	}
}

// #4217: the backend already logs each failed stack step when it happens, so
// the async goroutine must not log the same warning a second time. The warning
// stays in info.Warnings (sync response) and in the box's kept warnings
// (GetContainer); only the duplicate daemon-log line goes. The fake backend
// logs nothing, so any occurrence of the warning here is the server's own.
func TestAsyncCreate_DoesNotRelogBackendWarnings(t *testing.T) {
	jump := stubJumpAccounts(t)
	var buf syncBuffer
	prevOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	b := &warnedBoxes{slowBoxes: &slowBoxes{release: make(chan struct{})}, warnings: []string{stepWarning}}
	s := warnedTestServer(b)
	ctx := asyncCreateCtx(context.Background())
	if _, err := s.CreateContainer(ctx, &pb.CreateContainerRequest{Username: "alice", Stack: "docker", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	close(b.release)
	if p := waitPendingDone(t, s, "alice"); p.Error != nil {
		t.Fatalf("async create failed: %v", p.Error)
	}
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
		t.Fatal("the async create never finished publishing the box")
	}

	if n := strings.Count(buf.String(), stepWarning); n != 0 {
		t.Errorf("the server logged the backend's warning %d time(s), want 0 (the backend logs it once)", n)
	}
}
