package gateway

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// peerFetchHeaderOnTheWire is spelled out, as in the server's peer tests, so
// that the two cannot drift apart.
const peerFetchHeaderOnTheWire = "Grpc-Metadata-X-Containarium-Peer-Fetch"

// stateOnlyIncus answers GetInstanceState; any other call panics.
type stateOnlyIncus struct {
	incus.InstanceServer
	status string
	err    error
}

func (s stateOnlyIncus) GetInstanceState(string) (*api.InstanceState, string, error) {
	if s.err != nil {
		return nil, "", s.err
	}
	return &api.InstanceState{Status: s.status}, "", nil
}

func noSuchInstance() stateOnlyIncus {
	return stateOnlyIncus{err: api.StatusErrorf(http.StatusNotFound, "Instance not found")}
}

// terminalPeer is a peer's terminal endpoint. It counts the dials and keeps
// the marker of the last one.
func terminalPeer(t *testing.T) (proxy PeerTerminalProxy, dials *atomic.Int32, marker *atomic.Value) {
	t.Helper()
	dials, marker = &atomic.Int32{}, &atomic.Value{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		marker.Store(r.Header.Get(peerFetchHeaderOnTheWire))
		dials.Add(1)
		http.Error(w, "no terminal here", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return wsProxyTo(srv), dials, marker
}

func wsProxyTo(srv *httptest.Server) PeerTerminalProxy {
	return fixedPeerProxy("ws://" + srv.Listener.Addr().String() + "/v1/containers/alice/terminal")
}

// #4869: a terminal goes to a peer only when this daemon does not have the
// box, and never when a peer is asking.
func TestHandleTerminal_LocalBoxIsNotProxied(t *testing.T) {
	for _, tc := range []struct {
		name     string
		client   incus.InstanceServer
		marked   bool
		wantCode int    // 0: not checked, the recorder cannot be upgraded
		wantBody string // part of the answer
	}{
		{name: "running here", client: stateOnlyIncus{status: "Running"}},
		{name: "stopped here", client: stateOnlyIncus{status: "Stopped"},
			wantCode: http.StatusBadRequest, wantBody: "not running (status: Stopped)"},
		{name: "cannot tell", client: stateOnlyIncus{err: errors.New("incus unavailable")},
			wantCode: http.StatusNotFound, wantBody: "incus unavailable"},
		{name: "marked, not here", client: noSuchInstance(), marked: true,
			wantCode: http.StatusNotFound, wantBody: "Container not found"},
		{name: "marked, no client", marked: true,
			wantCode: http.StatusNotFound, wantBody: "Container not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy, dials, _ := terminalPeer(t)
			th := &TerminalHandler{upgrader: newTerminalUpgrader(), incusClient: tc.client}
			th.SetPeerProxy(proxy)
			req := peerTerminalRequest()
			if tc.marked {
				req.Header.Set(peerFetchHeaderOnTheWire, "1")
			}
			rec := httptest.NewRecorder()
			th.HandleTerminal(rec, req)
			if n := dials.Load(); n != 0 {
				t.Errorf("the peer was dialled %d times, want 0", n)
			}
			if tc.wantCode != 0 && rec.Code != tc.wantCode {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body = %q, want %q in it", rec.Body.String(), tc.wantBody)
			}
		})
	}
}

// #4869: the dial to the peer carries the marker, so the peer does not send
// the terminal on.
func TestHandleTerminal_PeerDialIsMarked(t *testing.T) {
	proxy, dials, marker := terminalPeer(t)
	th := &TerminalHandler{upgrader: newTerminalUpgrader(), incusClient: noSuchInstance()}
	th.SetPeerProxy(proxy)
	th.HandleTerminal(httptest.NewRecorder(), peerTerminalRequest())
	if n := dials.Load(); n != 1 {
		t.Fatalf("the peer was dialled %d times, want 1", n)
	}
	if got := marker.Load(); got != "1" {
		t.Errorf("%s = %q, want \"1\"", peerFetchHeaderOnTheWire, got)
	}
}

// #4869: two daemons that each take the other for the box's owner. The second
// answers for itself and does not dial back.
func TestHandleTerminal_ReciprocalPeersDialOnce(t *testing.T) {
	const maxDials = 10 // stops daemons that keep dialling each other
	var dials [2]atomic.Int32
	var handlers [2]*TerminalHandler
	var servers [2]*httptest.Server
	for i := range handlers {
		handlers[i] = &TerminalHandler{upgrader: newTerminalUpgrader(), incusClient: noSuchInstance()}
		servers[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if dials[i].Add(1) > maxDials {
				http.Error(w, "the daemons keep dialling each other", http.StatusLoopDetected)
				return
			}
			handlers[i].HandleTerminal(w, r)
		}))
		t.Cleanup(servers[i].Close)
	}
	handlers[0].SetPeerProxy(wsProxyTo(servers[1]))
	handlers[1].SetPeerProxy(wsProxyTo(servers[0]))

	handlers[0].HandleTerminal(httptest.NewRecorder(), peerTerminalRequest())
	if first, second := dials[0].Load(), dials[1].Load(); first != 0 || second != 1 {
		t.Errorf("dials to the first = %d and the second = %d, want 0 and 1", first, second)
	}
}
