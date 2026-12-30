package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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
	leavePeerBox bool // the delete clears a failed create and leaves the peer's box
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
			state := d.state
			if state == "" {
				state = "CONTAINER_STATE_RUNNING"
			}
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","backendId":"remote","state":"` + state + `"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			raw, _ := io.ReadAll(r.Body)
			var body struct {
				DryRun bool `json:"dryRun"`
			}
			_ = json.Unmarshal(raw, &body)
			if !body.DryRun {
				d.calls = append(d.calls, "CREATE")
				if d.leavePeerBox && !d.gone {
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
			d.calls = append(d.calls, "DELETE")
			if d.failDelete {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"instance is busy"}`))
				return
			}
			if d.leavePeerBox && d.state == "CONTAINER_STATE_ERROR" {
				// The failed create is cleared; the peer still has the box.
				d.state = "CONTAINER_STATE_RUNNING"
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

// #4811: after a create failed on the daemon, the delete `create --force`
// sends can clear that failure and leave a box of the same user on a peer.
// Aimed at that peer, the first force run must delete the box that is still
// there; otherwise the peer refuses the create and nothing is replaced.
func TestRunCreate_ForceAimedAtAPeerDeletesTheBoxLeftAfterAFailedCreate(t *testing.T) {
	d := newFakeForceDaemon(t)
	d.state = "CONTAINER_STATE_ERROR"
	d.leavePeerBox = true
	savedBackend := createBackendID
	createBackendID = "remote"
	defer func() { createBackendID = savedBackend }()

	if err := forceCreateAgainst(t, d); err != nil {
		t.Fatalf("runCreate = %v", err)
	}
	if got := d.sequence(); got != "GET,DRYRUN,DELETE,GET,DELETE,CREATE" {
		t.Fatalf("daemon saw %q, want GET,DRYRUN,DELETE,GET,DELETE,CREATE", got)
	}
	if d.boxPresent() {
		t.Fatal("the peer's box was still there after create --force")
	}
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
