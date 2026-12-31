package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLabelAndInfo_DoNotReportServerErrorsAsNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/containers/unavailable":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"peer backend unavailable"}`))
		case "/v1/containers/missing":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"container missing-container not found"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	origHTTP := httpMode
	origServer := serverAddr
	origToken := authToken
	httpMode = true
	serverAddr = srv.URL
	authToken = "test-token"
	t.Cleanup(func() {
		httpMode = origHTTP
		serverAddr = origServer
		authToken = origToken
	})

	t.Run("label list 503 is not reported as not found", func(t *testing.T) {
		_, err := getLabelsRemoteHTTP("unavailable")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("label set 503 is not reported as not found", func(t *testing.T) {
		err := setLabelsRemoteHTTP("unavailable", map[string]string{"env": "dev"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("label remove 503 is not reported as not found", func(t *testing.T) {
		err := removeLabelsRemoteHTTP("unavailable", []string{"env"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("info 503 is not reported as not found", func(t *testing.T) {
		err := showContainerInfo("unavailable")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("label list 404 still reports not found", func(t *testing.T) {
		_, err := getLabelsRemoteHTTP("missing")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("404 read error should report not found, got: %v", err)
		}
	})
}
