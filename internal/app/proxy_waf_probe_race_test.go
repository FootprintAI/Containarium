package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A probe that cannot be answered is tried once per sync, not once per route.
func TestRouteSync_FailedProbeNotRetriedPerRoute(t *testing.T) {
	f := &fakeCaddyAdmin{modules: []string{"reverse_proxy", "waf"}}
	var probes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/adapt" {
			probes.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	var want []*RouteRecord
	plain := NewProxyManager(srv.URL, "example.com")
	for _, d := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if err := plain.AddRoute(d, "10.0.0.5", 8080); err != nil {
			t.Fatalf("add %s: %v", d, err)
		}
		want = append(want, dbRoute(d, "10.0.0.5", 8080, RouteProtocolHTTP))
	}

	p := NewProxyManager(srv.URL, "example.com").WithWAF(DefaultWAFDirectives(true))
	if err := NewRouteSyncJob(nil, p, 0).syncHTTPRoutes(want); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if got := probes.Load(); got != 1 {
		t.Errorf("one sync of %d unchanged routes probed %d times, want 1", len(want), got)
	}
}

// An older probe that answers late must not overwrite a newer answer.
func TestRefreshWAFModule_LateAnswerDoesNotWin(t *testing.T) {
	var probes atomic.Int64
	firstArrived, releaseFirst := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if probes.Add(1) == 1 {
			// Asked before the binary was swapped: no module.
			close(firstArrived)
			<-releaseFirst
			http.Error(w, "unrecognized directive: coraza_waf", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"result":{}}`))
	}))
	t.Cleanup(srv.Close)
	p := NewProxyManager(srv.URL, "example.com").WithWAF(DefaultWAFDirectives(true))

	older, newer := make(chan struct{}), make(chan struct{})
	go func() { p.refreshWAFModule(); close(older) }()
	<-firstArrived
	go func() { p.refreshWAFModule(); close(newer) }()
	// Give the newer probe the chance to finish first.
	select {
	case <-newer:
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)
	<-older
	<-newer

	if got := p.wafModule(); got != wafModulePresent {
		t.Errorf("module state = %v after the newer probe said present", got)
	}
}

// A route programmed while the module state is unknown goes out unprotected,
// and says so.
func TestAddRoute_UnansweredProbeIsLogged(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	f.adapt = http.StatusInternalServerError
	p.WithWAF(DefaultWAFDirectives(true))
	buf := captureLog(t)
	if err := p.AddRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}
	if want := `"app.example.com" WITHOUT the ingress WAF`; !strings.Contains(buf.String(), want) {
		t.Errorf("log has no %q: %s", want, buf.String())
	}
}
