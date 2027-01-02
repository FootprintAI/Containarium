package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeForceDaemon is a daemon with one existing box ("alice") that records the
// order of what the CLI does to it. rejectDryRun makes the validate-only
// create fail the way a real daemon fails an unknown stack.
type fakeForceDaemon struct {
	mu           sync.Mutex
	calls        []string
	rejectDryRun bool
	state        string // alice's state; "" is RUNNING
	failDelete   bool
	peerBox      string // backend that still has a box once an unfinished create is deleted
	failReread   bool   // the read after that delete cannot be answered
	failNamed    bool   // a delete that names a backend fails
	gone         bool
	srv          *httptest.Server
}

func newFakeForceDaemon(t *testing.T) *fakeForceDaemon {
	t.Helper()
	d := &fakeForceDaemon{}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice":
			d.calls = append(d.calls, "GET")
			if d.gone {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
				return
			}
			state, backend := d.state, ""
			if state == "" {
				state, backend = "CONTAINER_STATE_RUNNING", d.peerBox
				if d.failReread {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"backend \"remote\" cannot be reached"}`))
					return
				}
			}
			// As the daemon does, an unfinished create is reported without a backend.
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","backendId":"` + backend + `","state":"` + state + `"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			raw, _ := io.ReadAll(r.Body)
			var body struct {
				DryRun bool `json:"dryRun"`
			}
			_ = json.Unmarshal(raw, &body)
			if !body.DryRun {
				d.calls = append(d.calls, "CREATE")
				if d.peerBox != "" && d.peerBox == createBackendID && !d.gone {
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":"a container for user \"alice\" already exists"}`))
					return
				}
				_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
				return
			}
			d.calls = append(d.calls, "DRYRUN")
			if d.rejectDryRun {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"unknown stack \"typo\"; valid stacks: nodejs"}`))
				return
			}
			_, _ = w.Write([]byte(`{"dryRun":true,"message":"Dry run: accepted. Nothing was created."}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/containers/alice":
			named := r.URL.Query().Get("backend_id")
			if named == "" {
				d.calls = append(d.calls, "DELETE")
			} else {
				d.calls = append(d.calls, "DELETE@"+named)
			}
			if d.failDelete || (named != "" && d.failNamed) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"instance is busy"}`))
				return
			}
			if d.peerBox != "" && d.state != "" {
				// The unfinished create is cleared; the peer still has its box.
				d.state = ""
			} else {
				d.gone = true
			}
			_, _ = w.Write([]byte(`{}`))
		default:
			d.calls = append(d.calls, "UNEXPECTED "+r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *fakeForceDaemon) sequence() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return strings.Join(d.calls, ",")
}

func (d *fakeForceDaemon) boxPresent() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.gone
}

func forceCreateAgainst(t *testing.T, d *fakeForceDaemon) error {
	t.Helper()
	savedForce, savedNoKey, savedStack, savedAddr, savedHTTP, savedToken, savedVerbose :=
		forceRecreate, noSSHKey, stackID, serverAddr, httpMode, authToken, verbose
	defer func() {
		forceRecreate, noSSHKey, stackID, serverAddr, httpMode, authToken, verbose =
			savedForce, savedNoKey, savedStack, savedAddr, savedHTTP, savedToken, savedVerbose
	}()
	forceRecreate, noSSHKey, stackID, serverAddr, httpMode, authToken, verbose = true, true, "typo", d.srv.URL, true, "tok", false
	return runCreate(nil, []string{"alice"})
}

// #2925: against a daemon, `create --force` must not delete the existing box
// for a request the daemon would reject. The daemon's own pre-flight decides.
func TestRunCreate_ForceDoesNotDeleteWhenTheDaemonRejectsThePreflight(t *testing.T) {
	d := newFakeForceDaemon(t)
	d.rejectDryRun = true

	err := forceCreateAgainst(t, d)
	if err == nil || !strings.Contains(err.Error(), `unknown stack "typo"`) {
		t.Fatalf("runCreate = %v, want the daemon's rejection surfaced", err)
	}
	if got := d.sequence(); got != "GET,DRYRUN" {
		t.Fatalf("daemon saw %q, want GET,DRYRUN: the box must still exist and nothing else may run", got)
	}
}

func TestRunCreate_ForceDeletesAndCreatesOnlyAfterTheDaemonAcceptsThePreflight(t *testing.T) {
	d := newFakeForceDaemon(t)

	if err := forceCreateAgainst(t, d); err != nil {
		t.Fatalf("runCreate = %v", err)
	}
	if got := d.sequence(); got != "GET,DRYRUN,DELETE,CREATE" {
		t.Fatalf("daemon saw %q, want GET,DRYRUN,DELETE,CREATE", got)
	}
}

// #4535: --force replaces a failed create once the daemon has deleted it,
// whether or not it left an instance (the daemon's side is pinned in
// internal/server), and stops when the daemon could not.
func TestRunCreate_ForceReplacesAFailedCreate(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failDelete bool
		want       string
	}{
		{"deleted", false, "GET,DRYRUN,DELETE,CREATE"},
		{"delete fails", true, "GET,DRYRUN,DELETE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeForceDaemon(t)
			d.state, d.failDelete = "CONTAINER_STATE_ERROR", tc.failDelete
			if err := forceCreateAgainst(t, d); (err != nil) != tc.failDelete {
				t.Fatalf("runCreate = %v, want an error: %v", err, tc.failDelete)
			}
			if got := d.sequence(); got != tc.want {
				t.Fatalf("daemon saw %q, want %s", got, tc.want)
			}
		})
	}
}

// #4811: when a create failed on the daemon, or still runs there, the delete
// `create --force` sends ends that create and leaves a box of the same user on
// a peer. Aimed at that peer, the first force run must delete that box too;
// otherwise the peer refuses the create and nothing is replaced. The second
// delete names the backend, and a box anywhere else is left alone.
func TestRunCreate_ForceAimedAtAPeerDeletesTheBoxLeftAfterAFailedCreate(t *testing.T) {
	for _, tc := range []struct {
		name       string
		state      string
		target     string // --backend-id
		peerBox    string // the backend with a box once the create is cleared
		want       string
		boxRemains bool
	}{
		{"failed create", "CONTAINER_STATE_ERROR", "remote", "remote", "GET,DRYRUN,DELETE,GET,DELETE@remote,CREATE", false},
		{"create in flight", "CONTAINER_STATE_CREATING", "remote", "remote", "GET,DRYRUN,DELETE,GET,DELETE@remote,CREATE", false},
		{"create provisioning", "CONTAINER_STATE_PROVISIONING", "remote", "remote", "GET,DRYRUN,DELETE,GET,DELETE@remote,CREATE", false},
		{"no box left", "CONTAINER_STATE_ERROR", "remote", "", "GET,DRYRUN,DELETE,GET,CREATE", false},
		{"box on another backend", "CONTAINER_STATE_ERROR", "remote", "other", "GET,DRYRUN,DELETE,GET,CREATE", true},
		{"create in flight, box on another backend", "CONTAINER_STATE_CREATING", "remote", "other", "GET,DRYRUN,DELETE,GET,CREATE", true},
		{"no backend named", "CONTAINER_STATE_ERROR", "", "remote", "GET,DRYRUN,DELETE,CREATE", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeForceDaemon(t)
			d.state, d.peerBox = tc.state, tc.peerBox
			aimCreateAt(t, tc.target)

			if err := forceCreateAgainst(t, d); err != nil {
				t.Fatalf("runCreate = %v", err)
			}
			if got := d.sequence(); got != tc.want {
				t.Fatalf("daemon saw %q, want %s", got, tc.want)
			}
			if got := d.boxPresent(); got != tc.boxRemains {
				t.Fatalf("box still there = %v, want %v", got, tc.boxRemains)
			}
		})
	}
}

// A box whose backend the daemon does not report may be anywhere: it is not
// deleted.
func TestDeleteBoxLeftOnTarget_UnknownBackendIsNotDeleted(t *testing.T) {
	b := &boxOnUnknownBackend{}
	if err := deleteBoxLeftOnTarget(b, "alice", "remote"); err != nil {
		t.Fatalf("deleteBoxLeftOnTarget = %v", err)
	}
	if b.deletes != 0 {
		t.Fatalf("deletes sent = %d, want 0", b.deletes)
	}
}

type boxOnUnknownBackend struct{ deletes int }

func (b *boxOnUnknownBackend) GetContainer(string) (*incus.ContainerInfo, error) {
	return &incus.ContainerInfo{Name: "alice-container", State: "CONTAINER_STATE_RUNNING"}, nil
}

func (b *boxOnUnknownBackend) DeleteContainerOn(string, string, bool) (*pb.DeleteContainerResponse, error) {
	b.deletes++
	return &pb.DeleteContainerResponse{}, nil
}

// When the peer's box cannot be read or deleted, nothing is created, and the
// error says that the unfinished create is gone.
func TestRunCreate_ForceStopsWhenThePeersBoxCannotBeCleared(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		failReread, failNamed bool
		want                  string
	}{
		{"read", true, false, "GET,DRYRUN,DELETE,GET"},
		{"delete", false, true, "GET,DRYRUN,DELETE,GET,DELETE@remote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeForceDaemon(t)
			d.state, d.peerBox = "CONTAINER_STATE_ERROR", "remote"
			d.failReread, d.failNamed = tc.failReread, tc.failNamed
			aimCreateAt(t, "remote")

			err := forceCreateAgainst(t, d)
			if err == nil || !strings.Contains(err.Error(), "unfinished create of 'alice' was deleted") {
				t.Fatalf("runCreate = %v, want an error that says what was deleted", err)
			}
			if got := d.sequence(); got != tc.want {
				t.Fatalf("daemon saw %q, want %s", got, tc.want)
			}
		})
	}
}

func aimCreateAt(t *testing.T, backendID string) {
	t.Helper()
	saved := createBackendID
	t.Cleanup(func() { createBackendID = saved })
	createBackendID = backendID
}

// With no existing box there is nothing to protect: no pre-flight round trip,
// the create is the validation. Pins that --force on a fresh name is unchanged.
func TestRunCreate_ForceOnAFreshNameSkipsThePreflight(t *testing.T) {
	d := newFakeForceDaemon(t)
	d.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			d.calls = append(d.calls, "GET")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case http.MethodPost:
			d.calls = append(d.calls, "CREATE")
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
		default:
			d.calls = append(d.calls, "UNEXPECTED "+r.Method)
		}
	})
	if err := forceCreateAgainst(t, d); err != nil {
		t.Fatalf("runCreate = %v", err)
	}
	if got := d.sequence(); got != "GET,CREATE" {
		t.Fatalf("daemon saw %q, want GET,CREATE", got)
	}
}
