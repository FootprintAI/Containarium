package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsHandler(t *testing.T) {
	h := metricsHandler(func() string { return "containarium_sentry_enabled 1\n" })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 200 || rec.Body.String() != "containarium_sentry_enabled 1\n" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("got %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", rec.Code)
	}
}

// /health carries the sentry's state, and only its state: no reason text, no
// findings, no token needed (#3940).
func TestHealthCarriesSentryState(t *testing.T) {
	h := healthHandlerWithSentry(nil, func() *HealthSentry {
		return &HealthSentry{State: "unavailable"}
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	s, ok := got["sentry"].(map[string]any)
	if !ok || s["state"] != "unavailable" || s["file_open_up"] != false {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if _, has := s["reason"]; has {
		t.Fatalf("health must not carry a reason: %s", rec.Body.String())
	}
	// No source wired: the field is absent, as before.
	rec = httptest.NewRecorder()
	healthHandlerWithSentry(nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if strings.Contains(rec.Body.String(), "sentry") {
		t.Fatalf("unwired /health mentions sentry: %s", rec.Body.String())
	}
}
