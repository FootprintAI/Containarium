package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestValidateAppSubdomain(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	for _, ok := range []string{"a", "my-app", "alice-web", "a1", label63} {
		if err := ValidateAppSubdomain(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	bad := []string{"", "a.b", "*.example.com", "../x", "a/b", "a?b", "a%2fb", "-a", "a-", "UPPER", "a b", label64}
	for _, s := range bad {
		if err := ValidateAppSubdomain(s); !errors.Is(err, ErrInvalidSubdomain) {
			t.Errorf("ValidateAppSubdomain(%q) = %v, want ErrInvalidSubdomain", s, err)
		}
	}
	reserved := []string{"www", "api", "admin", "console", "auth", "app", "caddy", "sentinel", "grafana", "vm"}
	if len(reserved) != len(reservedAppSubdomains) {
		t.Errorf("test lists %d reserved labels, code has %d", len(reserved), len(reservedAppSubdomains))
	}
	for _, s := range reserved {
		if err := ValidateAppSubdomain(s); !errors.Is(err, ErrInvalidSubdomain) {
			t.Errorf("reserved %q: got %v, want ErrInvalidSubdomain", s, err)
		}
	}
}

// memAppStore is an in-memory AppStore keyed by username/name. Its holder
// lookup compares case-insensitively, and a save of a different id under a
// held username/name fails, like the Postgres store.
type memAppStore struct {
	AppStore
	mu    sync.Mutex
	apps  map[string]*v1.App
	saves int
	// failSave, when set, makes Save fail for the app states it returns true for.
	failSave func(*v1.App) bool
}

func newMemAppStore(apps ...*v1.App) *memAppStore {
	s := &memAppStore{apps: map[string]*v1.App{}}
	for _, a := range apps {
		s.apps[a.Username+"/"+a.Name] = a
	}
	return s
}

func (s *memAppStore) GetByName(_ context.Context, username, name string) (*v1.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.apps[username+"/"+name]; ok {
		return proto.Clone(a).(*v1.App), nil
	}
	return nil, ErrNotFound
}

func (s *memAppStore) Save(_ context.Context, a *v1.App) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failSave != nil && s.failSave(a) {
		return errors.New("save failed")
	}
	key := a.Username + "/" + a.Name
	if old, ok := s.apps[key]; ok && old.Id != a.Id {
		return ErrAlreadyExists
	}
	s.saves++
	s.apps[key] = proto.Clone(a).(*v1.App)
	return nil
}

func (s *memAppStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, a := range s.apps {
		if a.Id == id {
			delete(s.apps, k)
			return nil
		}
	}
	return ErrNotFound
}

// subdomains returns the held subdomains, sorted.
func (s *memAppStore) subdomains() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, a := range s.apps {
		out = append(out, a.Subdomain)
	}
	slices.Sort(out)
	return out
}

func (s *memAppStore) List(context.Context, string, v1.AppState) ([]*v1.App, error) {
	return nil, errors.New("List must not be used to answer who holds a subdomain")
}

func (s *memAppStore) SubdomainHolders(_ context.Context, hosts []string) ([]AppRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []AppRef
	for _, a := range s.apps {
		if slices.Contains(hosts, strings.ToLower(a.Subdomain)) {
			out = append(out, AppRef{Username: a.Username, Name: a.Name})
		}
	}
	return out, nil
}

func TestCheckSubdomainFree(t *testing.T) {
	st := newMemAppStore(
		&v1.App{Username: "alice", Name: "web", Subdomain: "alice-web"},
		&v1.App{Username: "carol", Name: "old", Subdomain: "Legacy-Mixed"},
		&v1.App{Username: "dave", Name: "old", Subdomain: "dotted.example.com"},
	)
	ctx := context.Background()
	tests := []struct {
		label, user, app string
		taken            bool
	}{
		{"alice-web", "alice", "web", false}, // same app keeps its own
		{"alice-web", "bob", "web", true},
		{"alice-web", "alice", "other", true},
		{"fresh", "bob", "web", false},
		{"legacy-mixed", "bob", "web", true}, // legacy mixed-case row
		{"dotted", "bob", "web", true},       // legacy row stored with the base domain
	}
	for _, tt := range tests {
		err := checkSubdomainFree(ctx, st, "example.com", tt.label, tt.user, tt.app)
		if tt.taken {
			if !errors.Is(err, ErrSubdomainTaken) {
				t.Errorf("%s by %s/%s: got %v, want ErrSubdomainTaken", tt.label, tt.user, tt.app, err)
			}
			// The message names only the requested label, never the holder.
			if want := `subdomain is already in use: "` + tt.label + `"`; err != nil && err.Error() != want {
				t.Errorf("message = %q, want %q", err.Error(), want)
			}
		} else if err != nil {
			t.Errorf("%s by %s/%s: %v", tt.label, tt.user, tt.app, err)
		}
	}
}

// RemoveRoute must refuse an id that would change the admin API path without
// sending any request to Caddy.
func TestRemoveRouteRejectsPathChanging(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	p := NewProxyManager(srv.URL, "")
	for _, bad := range []string{"", "a/b", "a?x", "../x", "a..b", "a%2fb", "a#b", "a b", `a\b`, "a\tb", "a\rb", "a\nb"} {
		if err := p.RemoveRoute(bad); err == nil {
			t.Errorf("RemoveRoute(%q) should fail", bad)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests reached Caddy, want 0", n)
	}
}

// The route whose host is the base domain has an empty route id. It must still
// be removable by host: the route sync and the BYOC management-route cleanup
// depend on it.
func TestRemoveRoute_ApexRouteRemovedByHost(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	if err := p.AddRoute("other.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}
	apex, _ := json.Marshal(caddyRouteRaw{Match: []CaddyMatchTyped{{Host: []string{"example.com"}}}})
	f.routes = append(f.routes, apex)
	f.takeWrites()

	if err := p.RemoveRoute("example.com"); err != nil {
		t.Fatalf("RemoveRoute(apex): %v", err)
	}
	if got, want := f.takeWrites(), []string{"DELETE " + fakeRoutesPath + "/1"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	if len(f.routes) != 1 {
		t.Errorf("%d routes left, want 1", len(f.routes))
	}
}

// --- DeployApp -------------------------------------------------------------

func dockerfileTarball(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("FROM scratch\n")
	if err := tw.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newDeployManager(t *testing.T, apps ...*v1.App) (*Manager, *memAppStore, *fakeCaddyAdmin) {
	m, store, f, _ := newDeployManagerWithBackend(t, apps...)
	return m, store, f
}

func newDeployManagerWithBackend(t *testing.T, apps ...*v1.App) (*Manager, *memAppStore, *fakeCaddyAdmin, *incustest.MockBackend) {
	t.Helper()
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	backend := incustest.NewMockBackend()
	backend.Containers["alice-container"] = &incus.ContainerInfo{Name: "alice-container", State: "Running", IPAddress: "10.0.0.9"}
	store := newMemAppStore(apps...)
	m := NewManager(store, backend, ManagerConfig{BaseDomain: "example.com", Proxy: p})
	return m, store, f, backend
}

func routeHosts(t *testing.T, f *fakeCaddyAdmin) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, raw := range f.routes {
		var r caddyRouteRaw
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatalf("decode route: %v", err)
		}
		for _, m := range r.Match {
			out = append(out, m.Host...)
		}
	}
	return out
}

func deployReq(t *testing.T, subdomain string) *v1.DeployAppRequest {
	return &v1.DeployAppRequest{Username: "alice", AppName: "web", Subdomain: subdomain, SourceTarball: dockerfileTarball(t)}
}

func TestDeployApp_NewAppSubdomainRules(t *testing.T) {
	tests := []struct {
		name      string
		subdomain string
		others    []*v1.App
		want      error
	}{
		{"dotted label", "a.b", nil, ErrInvalidSubdomain},
		{"external host", "shop.other.org", nil, ErrInvalidSubdomain},
		{"reserved", "admin", nil, ErrInvalidSubdomain},
		{"taken by another tenant", "shop", []*v1.App{{Username: "bob", Name: "x", Subdomain: "shop"}}, ErrSubdomainTaken},
		{"default label taken", "", []*v1.App{{Username: "bob", Name: "x", Subdomain: "alice-web"}}, ErrSubdomainTaken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, store, f := newDeployManager(t, tt.others...)
			_, _, err := m.DeployApp(context.Background(), deployReq(t, tt.subdomain))
			if !errors.Is(err, tt.want) {
				t.Fatalf("DeployApp = %v, want %v", err, tt.want)
			}
			if store.saves != 0 {
				t.Errorf("%d saves, want none", store.saves)
			}
			if hosts := routeHosts(t, f); len(hosts) != 0 {
				t.Errorf("routes programmed: %v", hosts)
			}
		})
	}
}

func TestDeployApp_NewAppRoutesItsLabel(t *testing.T) {
	m, _, f := newDeployManager(t)
	app, _, err := m.DeployApp(context.Background(), deployReq(t, "shop"))
	if err != nil {
		t.Fatalf("DeployApp: %v", err)
	}
	if app.Subdomain != "shop" {
		t.Errorf("subdomain = %q", app.Subdomain)
	}
	if got := routeHosts(t, f); !slices.Equal(got, []string{"shop.example.com"}) {
		t.Errorf("routes = %v", got)
	}
}

// A redeploy never changes the subdomain: the route comes from the stored
// label, and a different requested label is refused before anything changes.
func TestDeployApp_RedeployKeepsStoredSubdomain(t *testing.T) {
	stored := func() *v1.App {
		return &v1.App{Id: "id-1", Username: "alice", Name: "web", Subdomain: "shop", FullDomain: "shop.example.com"}
	}
	t.Run("different label refused", func(t *testing.T) {
		m, store, f := newDeployManager(t, stored())
		_, _, err := m.DeployApp(context.Background(), deployReq(t, "free-label"))
		if !errors.Is(err, ErrSubdomainChange) {
			t.Fatalf("DeployApp = %v, want ErrSubdomainChange", err)
		}
		if store.saves != 0 {
			t.Errorf("%d saves, want none", store.saves)
		}
		if hosts := routeHosts(t, f); len(hosts) != 0 {
			t.Errorf("routes programmed: %v", hosts)
		}
	})
	for _, req := range []string{"", "shop", "SHOP"} {
		t.Run("request "+req, func(t *testing.T) {
			m, _, f := newDeployManager(t, stored())
			if _, _, err := m.DeployApp(context.Background(), deployReq(t, req)); err != nil {
				t.Fatalf("DeployApp: %v", err)
			}
			if got := routeHosts(t, f); !slices.Equal(got, []string{"shop.example.com"}) {
				t.Errorf("routes = %v, want the stored label only", got)
			}
		})
	}
}

// Apps stored before validation existed keep deploying under their label.
func TestDeployApp_GrandfathersStoredLabels(t *testing.T) {
	long := strings.Repeat("a", 64)
	for _, tt := range []struct{ label, host string }{
		{"alice-web-", "alice-web-.example.com"}, // app name ending in a hyphen
		{"admin", "admin.example.com"},           // now reserved
		{long, long + ".example.com"},            // over 63 characters
		{"legacy.example.com", "legacy.example.com"},
	} {
		t.Run(tt.label, func(t *testing.T) {
			m, _, f := newDeployManager(t, &v1.App{Id: "id-1", Username: "alice", Name: "web", Subdomain: tt.label})
			if _, _, err := m.DeployApp(context.Background(), deployReq(t, "")); err != nil {
				t.Fatalf("DeployApp: %v", err)
			}
			if got := routeHosts(t, f); !slices.Equal(got, []string{tt.host}) {
				t.Errorf("routes = %v, want [%s]", got, tt.host)
			}
		})
	}
}

// A redeploy of a legacy app stored as "<label>.<base>" may pass --subdomain
// <label>: it names the same host, so it is not a change.
func TestDeployApp_RedeployLegacyDottedWithBareLabel(t *testing.T) {
	m, _, f := newDeployManager(t, &v1.App{Id: "id-1", Username: "alice", Name: "web", Subdomain: "legacy.example.com"})
	if _, _, err := m.DeployApp(context.Background(), deployReq(t, "legacy")); err != nil {
		t.Fatalf("DeployApp: %v", err)
	}
	if got := routeHosts(t, f); !slices.Equal(got, []string{"legacy.example.com"}) {
		t.Errorf("routes = %v, want the stored host", got)
	}
}

// The rollback never removes a route for a label another app holds.
func TestDeployApp_RollbackKeepsAnotherAppsRoute(t *testing.T) {
	m, store, f := newDeployManager(t)
	store.failSave = func(a *v1.App) bool {
		if a.State != v1.AppState_APP_STATE_RUNNING {
			return false
		}
		// Between the label check and the final save, this app's row was
		// deleted and another tenant came to hold the label (possible only
		// with another daemon), so the other app is the only holder.
		delete(store.apps, a.Username+"/"+a.Name)
		store.apps["bob/x"] = &v1.App{Id: "id-bob", Username: "bob", Name: "x", Subdomain: "shop"}
		return true
	}
	if _, _, err := m.DeployApp(context.Background(), deployReq(t, "shop")); err == nil {
		t.Fatal("DeployApp succeeded, want the final save error")
	}
	for _, w := range f.takeWrites() {
		if strings.HasPrefix(w, "DELETE") {
			t.Errorf("rollback removed a route another app holds: %s", w)
		}
	}
	// The route must still be there: a deploy whose AddRoute failed would
	// otherwise pass this test without reaching the rollback.
	if got := routeHosts(t, f); !slices.Equal(got, []string{"shop.example.com"}) {
		t.Errorf("routes = %v, want the route kept", got)
	}
}

// blockingBuild makes the first `podman build` signal on building and wait for
// unblock; it counts every build.
func blockingBuild(backend *incustest.MockBackend) (building, unblock chan struct{}, builds *atomic.Int32) {
	building, unblock, builds = make(chan struct{}), make(chan struct{}), new(atomic.Int32)
	backend.ExecWithOutputFunc = func(_ string, cmd []string) (string, string, error) {
		if len(cmd) > 1 && cmd[0] == "podman" && cmd[1] == "build" {
			if builds.Add(1) == 1 {
				close(building)
				<-unblock
			}
		}
		return "", "", nil
	}
	return building, unblock, builds
}

// B4: a delete issued while the deploy builds is refused at once with
// ErrAppBusy, and a redeploy issued then waits for the first deploy. When
// everything has finished, every routed host is held by a stored app; once the
// deploy has ended the delete works.
func TestDeployApp_DeleteDuringBuildIsRefused(t *testing.T) {
	m, store, f, backend := newDeployManagerWithBackend(t)
	building, unblock, _ := blockingBuild(backend)
	ctx := context.Background()

	firstDone := make(chan error, 1)
	firstReq, secondReq := deployReq(t, "first"), deployReq(t, "second")
	go func() { _, _, err := m.DeployApp(ctx, firstReq); firstDone <- err }()
	awaitBuild(t, building, firstDone)

	if err := m.DeleteApp(ctx, "alice", "web", false); !errors.Is(err, ErrAppBusy) {
		t.Errorf("DeleteApp during the build = %v, want ErrAppBusy", err)
	}
	secondDone := make(chan error, 1)
	go func() { _, _, err := m.DeployApp(ctx, secondReq); secondDone <- err }()

	close(unblock)
	err, ok := recvErr(t, firstDone, "first DeployApp")
	if !ok {
		return
	}
	if err != nil {
		t.Fatalf("first DeployApp: %v", err)
	}
	if err, ok = recvErr(t, secondDone, "second DeployApp"); !ok {
		return
	}
	if !errors.Is(err, ErrSubdomainChange) {
		t.Errorf("second DeployApp = %v, want ErrSubdomainChange (it ran after the first)", err)
	}
	if got := store.subdomains(); !slices.Equal(got, []string{"first"}) {
		t.Errorf("stored = %v, want [first]", got)
	}
	if got := routeHosts(t, f); !slices.Equal(got, []string{"first.example.com"}) {
		t.Errorf("routes = %v, want [first.example.com]", got)
	}

	if err := m.DeleteApp(ctx, "alice", "web", false); err != nil {
		t.Fatalf("DeleteApp after the deploy: %v", err)
	}
	if got := store.subdomains(); len(got) != 0 {
		t.Errorf("stored = %v after the delete", got)
	}
	if got := routeHosts(t, f); len(got) != 0 {
		t.Errorf("routes = %v after the delete", got)
	}
}

// S7: callers that give up while a deploy holds the lock return their context
// error promptly and never run later; the lock is released when the deploy
// ends.
func TestDeployApp_CancelledCallersNeverRunLater(t *testing.T) {
	m, store, f, backend := newDeployManagerWithBackend(t)
	building, unblock, builds := blockingBuild(backend)
	ctx := context.Background()

	firstDone := make(chan error, 1)
	firstReq := deployReq(t, "first")
	waitReq := &v1.DeployAppRequest{Username: "alice", AppName: "web", SourceTarball: dockerfileTarball(t)}
	go func() { _, _, err := m.DeployApp(ctx, firstReq); firstDone <- err }()
	awaitBuild(t, building, firstDone)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.DeleteApp(cancelled, "alice", "web", false); !errors.Is(err, context.Canceled) {
		t.Errorf("DeleteApp with a cancelled context = %v, want context.Canceled", err)
	}

	// A second deploy waiting for the lock stops waiting when its context ends.
	waitCtx, stopWaiting := context.WithCancel(ctx)
	secondDone := make(chan error, 1)
	go func() {
		_, _, err := m.DeployApp(waitCtx, waitReq)
		secondDone <- err
	}()
	waitForLockRefs(t, &m.locks, "alice/web", 2)
	stopWaiting()
	err, ok := recvErr(t, secondDone, "waiting DeployApp")
	if !ok {
		return
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("waiting DeployApp = %v, want context.Canceled", err)
	}

	close(unblock)
	if err, ok = recvErr(t, firstDone, "first DeployApp"); !ok {
		return
	}
	if err != nil {
		t.Fatalf("first DeployApp: %v", err)
	}
	if n := builds.Load(); n != 1 {
		t.Errorf("%d builds ran, want 1 (the cancelled deploy must not run)", n)
	}
	if got := store.subdomains(); !slices.Equal(got, []string{"first"}) {
		t.Errorf("stored = %v, want [first] (the cancelled delete must not run)", got)
	}
	if got := routeHosts(t, f); !slices.Equal(got, []string{"first.example.com"}) {
		t.Errorf("routes = %v", got)
	}
	release, ok := m.locks.tryLock("alice", "web")
	if !ok {
		t.Fatal("lock still held after the deploy ended")
	}
	release()
}

// recvErr receives from ch for at most 10 s. On timeout it reports an error
// and returns false; the caller then returns.
func recvErr(t *testing.T, ch <-chan error, what string) (error, bool) {
	t.Helper()
	select {
	case err := <-ch:
		return err, true
	case <-time.After(10 * time.Second):
		t.Errorf("%s did not return within 10 s", what)
		return nil, false
	}
}

// awaitBuild waits for the first deploy to reach its build, and fails the
// test if that deploy ends first or nothing happens within a bound.
func awaitBuild(t *testing.T, building <-chan struct{}, deployDone <-chan error) {
	t.Helper()
	select {
	case <-building:
	case err := <-deployDone:
		t.Fatalf("first DeployApp ended before its build: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("first DeployApp never reached its build")
	}
}

// waitForLockRefs waits, for at most 10 s, until key has want holders and
// waiters.
func waitForLockRefs(t *testing.T, l *appLocks, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		l.mu.Lock()
		e := l.locks[key]
		n := 0
		if e != nil {
			n = e.refs
		}
		l.mu.Unlock()
		if n >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lock %s has %d holders and waiters, want %d", key, n, want)
		}
		runtime.Gosched()
	}
}

// A final save that fails removes the route the deploy added only when no
// stored app holds the label; a live app whose own row still holds it keeps
// serving.
func TestDeployApp_FailedFinalSaveRollback(t *testing.T) {
	failFinal := func(store *memAppStore, dropRow bool) func(*v1.App) bool {
		return func(a *v1.App) bool {
			if a.State != v1.AppState_APP_STATE_RUNNING {
				return false
			}
			if dropRow {
				delete(store.apps, a.Username+"/"+a.Name)
			}
			return true
		}
	}

	t.Run("row gone: route removed", func(t *testing.T) {
		m, store, f := newDeployManager(t)
		store.failSave = failFinal(store, true)
		if _, _, err := m.DeployApp(context.Background(), deployReq(t, "shop")); err == nil {
			t.Fatal("DeployApp succeeded, want the final save error")
		}
		if got := routeHosts(t, f); len(got) != 0 {
			t.Errorf("routes = %v, want none: no row holds the label", got)
		}
	})

	t.Run("live app redeploy: route kept", func(t *testing.T) {
		live := &v1.App{Id: "id-1", Username: "alice", Name: "web", Subdomain: "shop", State: v1.AppState_APP_STATE_RUNNING}
		m, store, f := newDeployManager(t, live)
		store.failSave = failFinal(store, false)
		if _, _, err := m.DeployApp(context.Background(), deployReq(t, "")); err == nil {
			t.Fatal("DeployApp succeeded, want the final save error")
		}
		if got := routeHosts(t, f); !slices.Equal(got, []string{"shop.example.com"}) {
			t.Errorf("routes = %v, want the live app's route kept", got)
		}
	})
}

func TestAppHostForms(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want []string
	}{
		{"shop", []string{"shop", "shop.example.com"}},
		{"Shop.Example.com", []string{"shop", "shop.example.com"}},
	} {
		if got := appHostForms(tt.in, "example.com"); !slices.Equal(got, tt.want) {
			t.Errorf("appHostForms(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// A delete while another operation (here a delete) holds the app is refused
// with ErrAppBusy, whose text does not claim a deploy is running.
func TestDeleteApp_RefusedWhileAnotherOperationHoldsTheApp(t *testing.T) {
	m, store, _ := newDeployManager(t, &v1.App{Id: "id-1", Username: "alice", Name: "web", Subdomain: "shop"})
	release, ok := m.locks.tryLock("alice", "web")
	if !ok {
		t.Fatal("tryLock")
	}
	err := m.DeleteApp(context.Background(), "alice", "web", false)
	release()
	if !errors.Is(err, ErrAppBusy) {
		t.Fatalf("DeleteApp = %v, want ErrAppBusy", err)
	}
	if !strings.Contains(err.Error(), "another operation on this app") {
		t.Errorf("message %q does not say another operation is in progress", err)
	}
	if got := store.subdomains(); !slices.Equal(got, []string{"shop"}) {
		t.Errorf("stored = %v, the refused delete must not run", got)
	}
}
