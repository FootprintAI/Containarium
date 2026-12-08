package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// A sentinel with no peer CA answers the cert request 503 "peer CA not
// configured". That is a supported state (#3971): the fetch reports a typed
// error, not an opaque status string, so the caller can say so calmly.
func TestFetchPeerPKI_SentinelWithoutPeerCA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"peer CA not configured on this sentinel","code":503}`, http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	secret := []byte(strings.Repeat("x", auth.SentinelMinSecretLen))
	_, err := FetchPeerPKI(context.Background(), srv.URL, "peer-1", secret, nil, false)
	if !errors.Is(err, ErrSentinelNoPeerCA) {
		t.Fatalf("err = %v, want ErrSentinelNoPeerCA", err)
	}
}

// Any other failure stays a failure.
func TestFetchPeerPKI_OtherServerErrorIsNotNoPeerCA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	secret := []byte(strings.Repeat("x", auth.SentinelMinSecretLen))
	_, err := FetchPeerPKI(context.Background(), srv.URL, "peer-1", secret, nil, false)
	if err == nil || errors.Is(err, ErrSentinelNoPeerCA) {
		t.Fatalf("err = %v, want a plain failure", err)
	}
}

func TestPeerPool_LogPlainHTTPOnce_SentinelWithoutPeerCA(t *testing.T) {
	buf := capturePeerLog(t)
	p := NewPeerPool("b1", "https://sentinel.example.com:8889", nil, "")
	// As BootstrapPKI wraps it.
	err := errors.Join(errors.New("fetch peer PKI from sentinel"), ErrSentinelNoPeerCA)

	p.LogPlainHTTPOnce(err)
	p.LogPlainHTTPOnce(err)

	out := buf.String()
	if n := strings.Count(out, "\n"); n != 1 {
		t.Fatalf("want exactly 1 line, got %d:\n%s", n, out)
	}
	for _, want := range []string{
		"peer HTTPS PKI not enabled: sentinel has no peer CA",
		"plain HTTP",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"failed", "503", "status="} {
		if strings.Contains(out, bad) {
			t.Fatalf("log must not read as a fault (%q):\n%s", bad, out)
		}
	}
}
