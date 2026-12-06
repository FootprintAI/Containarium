package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
	if !ok || s["state"] != "unavailable" || s["file_open_up"] != false || s["exec_up"] != false {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if _, has := s["reason"]; has {
		t.Fatalf("health must not carry a reason: %s", rec.Body.String())
	}
	if got["status"] != "healthy" {
		t.Fatalf("an unavailable sentry must not change status: %s", rec.Body.String())
	}
	// No source wired: the field is absent, as before.
	rec = httptest.NewRecorder()
	healthHandlerWithSentry(nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if strings.Contains(rec.Body.String(), "sentry") {
		t.Fatalf("unwired /health mentions sentry: %s", rec.Body.String())
	}
}
