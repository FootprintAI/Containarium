package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
)

// The internal proxies front host-wide services.
func TestInternalProxies_AdminOnly(t *testing.T) {
	tm, err := auth.NewTokenManager("proxy-test-secret-at-least-32-bytes-long-ok", "test")
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer backend.Close()
	mux := http.NewServeMux()
	mountInternalProxies(mux, &GatewayServer{authMiddleware: auth.NewAuthMiddleware(tm),
		grafanaBackendURL: backend.URL, alertmanagerBackendURL: backend.URL, guacamoleBackendURL: backend.URL})

	for _, path := range []string{"/grafana/", "/alertmanager/", "/guacamole/"} {
		for role, want := range map[string]int{"user": http.StatusForbidden, auth.RoleAdmin: http.StatusOK} {
			tok, err := tm.GenerateAccessToken("someone", []string{role}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != want {
				t.Errorf("%s as %s: status = %d, want %d", path, role, w.Code, want)
			}
		}
	}
}
