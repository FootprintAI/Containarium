package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// #4803: which backend the CLI names when it deletes a box.

// backendDaemon serves alice's box as listed on two backends and records the
// delete and create requests it is sent.
type backendDaemon struct {
	mu     sync.Mutex
	refuse bool // a delete that names no backend is refused
	calls  []string
	reply  string // the message of a delete
}

const bothBackends = `more than one backend lists a box of user \"alice\" (\"a\", \"b\")`

func (d *backendDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	boxOn := func(backend string) string {
		return `{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING","backendId":"` + backend + `","deletePolicyReported":true}`
	}
	switch {
	case r.Method == http.MethodDelete:
		d.calls = append(d.calls, "DELETE "+r.URL.RawQuery)
		if d.refuse && r.URL.Query().Get("backend_id") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"` + bothBackends + `"}`))
			return
		}
		_, _ = w.Write([]byte(`{"message":"` + d.reply + `"}`))
	case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
		_, _ = w.Write([]byte(`{"containers":[` + boxOn("a") + `,` + boxOn("b") + `]}`))
	case r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"container":` + boxOn("a") + `}`))
	default:
		body, _ := io.ReadAll(r.Body)
		dryRun := strings.Contains(string(body), `"dryRun":true`)
		if !dryRun {
			d.calls = append(d.calls, "CREATE")
		}
		if dryRun {
			_, _ = w.Write([]byte(`{"dryRun":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"container":` + boxOn("a") + `}`))
	}
}

func startBackendDaemon(t *testing.T, refuse bool) *backendDaemon {
	t.Helper()
	d := &backendDaemon{refuse: refuse}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	addr, mode, tok := serverAddr, httpMode, authToken
	t.Cleanup(func() { serverAddr, httpMode, authToken = addr, mode, tok })
	serverAddr, httpMode, authToken = srv.URL, true, "tok"
	return d
}

func (d *backendDaemon) want(t *testing.T, calls ...string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if got, want := strings.Join(d.calls, "; "), strings.Join(calls, "; "); got != want {
		t.Errorf("daemon was sent %q, want %q", got, want)
	}
}

func TestDelete_BackendIDIsSent(t *testing.T) {
	d := startBackendDaemon(t, true)
	if err := deleteBoxOn("alice", "", false); err == nil || !strings.Contains(err.Error(), `("a", "b")`) {
		t.Errorf("err = %v, want the daemon's refusal", err)
	}
	if err := deleteBoxOn("alice", "b", true); err != nil {
		t.Errorf("delete on b: %v", err)
	}
	d.want(t, "DELETE ", "DELETE backend_id=b&force=true")
}

func TestDelete_BackendIDNeedsAServer(t *testing.T) {
	saved := serverAddr
	t.Cleanup(func() { serverAddr = saved })
	serverAddr = ""
	if err := deleteBoxOn("alice", "b", false); err == nil || !strings.Contains(err.Error(), "--server") {
		t.Errorf("err = %v, want it to ask for --server", err)
	}
}

// prune deletes the boxes its filter matched, each where it was listed.
func TestPrune_DeletesEachBoxOnTheBackendItWasListedOn(t *testing.T) {
	d := startBackendDaemon(t, true)
	state, yes := pruneState, pruneYes
	t.Cleanup(func() { pruneState, pruneYes = state, yes })
	pruneState, pruneYes = "", true
	name := pruneNameContains
	t.Cleanup(func() { pruneNameContains = name })
	pruneNameContains = "alice"

	if err := runPrune(nil, nil); err != nil {
		t.Fatalf("prune: %v", err)
	}
	d.want(t, "DELETE backend_id=a", "DELETE backend_id=b")
}

func TestRunCreate_ForceNamesTheBackendItIsAimedAt(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		want         []string
		refused      bool
	}{
		{name: "the box read is on the target", target: "a", want: []string{"DELETE backend_id=a&force=true", "CREATE"}},
		// The daemon decides, and here refuses: nothing is created.
		{name: "the box read is elsewhere", target: "b", want: []string{"DELETE force=true"}, refused: true},
		{name: "no target", want: []string{"DELETE force=true"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := startBackendDaemon(t, true)
			force, noKey, key, stack, backend := forceRecreate, noSSHKey, sshKeyPath, stackID, createBackendID
			t.Cleanup(func() {
				forceRecreate, noSSHKey, sshKeyPath, stackID, createBackendID = force, noKey, key, stack, backend
			})
			forceRecreate, noSSHKey, sshKeyPath, stackID, createBackendID = true, true, "", "", tc.target

			err := runCreate(nil, []string{"alice"})
			if (err != nil) != tc.refused {
				t.Errorf("runCreate = %v, want an error: %v", err, tc.refused)
			}
			if tc.refused && err != nil && !strings.Contains(err.Error(), `("a", "b")`) {
				t.Errorf("err = %v, want the daemon's refusal", err)
			}
			d.want(t, tc.want...)
		})
	}
}

// What the daemon adds to a plain reply is shown, as nothing else says it.
func TestDelete_ShowsWhatWasNotChecked(t *testing.T) {
	d := startBackendDaemon(t, false)
	const plain, note = "Container for user alice deleted on backend a", "Not checked for another box of the user"
	for _, reply := range []string{plain, plain + ". " + note} {
		d.mu.Lock()
		d.reply = reply
		d.mu.Unlock()
		var err error
		out := captureStdout(t, func() { err = deleteBoxOn("alice", "", false) })
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, plain) != strings.Contains(reply, note) || strings.Contains(out, note) != strings.Contains(reply, note) {
			t.Errorf("reply %q: output = %q", reply, out)
		}
	}
}
