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

// B4: the app is deleted, and deployed again under another label, while its
// first deploy is still building. When everything has finished, every routed
// host must be held by a stored app.
func TestDeployApp_DeleteDuringBuildLeavesNoOrphanRoute(t *testing.T) {
	m, store, f, backend := newDeployManagerWithBackend(t)
	var first atomic.Bool
	var wg sync.WaitGroup
	backend.ExecWithOutputFunc = func(_ string, cmd []string) (string, string, error) {
		if len(cmd) > 1 && cmd[0] == "podman" && cmd[1] == "build" && first.CompareAndSwap(false, true) {
			func() {
				done := make(chan struct{})
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer close(done)
					if err := m.DeleteApp(context.Background(), "alice", "web", false); err != nil {
						t.Errorf("DeleteApp: %v", err)
					}
					if _, _, err := m.DeployApp(context.Background(), deployReq(t, "second")); err != nil {
						t.Errorf("second DeployApp: %v", err)
					}
				}()
				// Let the delete and the second deploy run now if nothing
				// holds them back.
				select {
				case <-done:
				case <-time.After(300 * time.Millisecond):
				}
			}()
		}
		return "", "", nil
	}

	_, _, firstErr := m.DeployApp(context.Background(), deployReq(t, "first"))
	wg.Wait()
	t.Logf("first DeployApp: %v", firstErr)

	held := map[string]bool{}
	for _, sd := range store.subdomains() {
		held[sd+".example.com"] = true
	}
	for _, h := range routeHosts(t, f) {
		if !held[h] {
			t.Errorf("route %s is held by no stored app (held: %v)", h, store.subdomains())
		}
	}
}

// A final save that fails takes the route it just added back out.
func TestDeployApp_FailedFinalSaveRemovesRoute(t *testing.T) {
	m, store, f := newDeployManager(t)
	store.failSave = func(a *v1.App) bool { return a.State == v1.AppState_APP_STATE_RUNNING }
	if _, _, err := m.DeployApp(context.Background(), deployReq(t, "shop")); err == nil {
		t.Fatal("DeployApp succeeded, want the final save error")
	}
	if got := routeHosts(t, f); len(got) != 0 {
		t.Errorf("routes = %v, want none after a failed final save", got)
	}
}

// The rollback never removes a route for a label another app holds.
func TestDeployApp_RollbackKeepsAnotherAppsRoute(t *testing.T) {
	m, store, f := newDeployManager(t)
	store.failSave = func(a *v1.App) bool {
		if a.State != v1.AppState_APP_STATE_RUNNING {
			return false
		}
		// Between the label check and the final save, another tenant came
		// to hold the label (for example through another daemon).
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
}

// A delete issued while the deploy builds wins once both have finished: no
// row and no route are left (without the per-app lock the deploy's final save
// re-inserts the deleted row and keeps its route).
func TestDeployApp_DeleteDuringBuildWins(t *testing.T) {
	m, store, f, backend := newDeployManagerWithBackend(t)
	var first atomic.Bool
	var wg sync.WaitGroup
	backend.ExecWithOutputFunc = func(_ string, cmd []string) (string, string, error) {
		if len(cmd) > 1 && cmd[0] == "podman" && cmd[1] == "build" && first.CompareAndSwap(false, true) {
			done := make(chan struct{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer close(done)
				if err := m.DeleteApp(context.Background(), "alice", "web", false); err != nil {
					t.Errorf("DeleteApp: %v", err)
				}
			}()
			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
			}
		}
		return "", "", nil
	}
	if _, _, err := m.DeployApp(context.Background(), deployReq(t, "first")); err != nil {
		t.Logf("DeployApp: %v", err)
	}
	wg.Wait()
	if got := store.subdomains(); len(got) != 0 {
		t.Errorf("stored apps = %v, want none after the delete", got)
	}
	if got := routeHosts(t, f); len(got) != 0 {
		t.Errorf("routes = %v, want none after the delete", got)
	}
}
