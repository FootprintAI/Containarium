package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// #4051: a scheme-less endpoint off this host is https:// unless opted out.
func TestServerURL(t *testing.T) {
	for _, tc := range []struct {
		in, optOut, want string
		defaulted        bool
	}{
		{"203.0.113.7:8080", "", "https://203.0.113.7:8080", true},
		{"example.com", "", "https://example.com", true},
		{"localhost.example.com:80", "", "https://localhost.example.com:80", true},
		{"203.0.113.7:8080", "1", "http://203.0.113.7:8080", false},
		{"localhost:8080", "", "http://localhost:8080", false},
		{"127.0.0.1:8080", "", "http://127.0.0.1:8080", false},
		{"[::1]:8080", "", "http://[::1]:8080", false},
		{"https://example.com", "", "https://example.com", false},
		{"http://203.0.113.7:8080", "", "http://203.0.113.7:8080", false}, // the operator's stated choice
	} {
		t.Setenv(EnvAllowPlaintextFallback, tc.optOut)
		got, defaulted := ServerURL(tc.in)
		if got != tc.want || defaulted != tc.defaulted {
			t.Errorf("ServerURL(%q, opt-out=%q) = %q, %v; want %q, %v", tc.in, tc.optOut, got, defaulted, tc.want, tc.defaulted)
		}
		c, err := NewHTTPClient(tc.in, "tok")
		if err != nil {
			t.Fatal(err)
		}
		if c.baseURL != tc.want {
			t.Errorf("NewHTTPClient(%q).baseURL = %q, want %q", tc.in, c.baseURL, tc.want)
		}
	}
}

// A plaintext server reached through the https default: the error says what
// to set.
func TestHTTPClient_SchemeDefaultFailureNamesTheOptOut(t *testing.T) {
	t.Setenv(EnvAllowPlaintextFallback, "")
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the plaintext server must not see a request")
	}))
	defer srv.Close()
	dialLocal := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}}

	c, err := NewHTTPClient("203.0.113.7:8080", "tok", WithHTTPClient(dialLocal))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.doRequest(context.Background(), "GET", "/health", nil)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected a TLS failure")
	}
	for _, want := range []string{EnvAllowPlaintextFallback, "http://203.0.113.7:8080"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// #4400: an explicit http:// URL is not by itself consent to send the token in
// clear; the typed client refuses a remote one unless opted out.
func TestHTTPClient_RefusesTokenOverRemotePlaintext(t *testing.T) {
	t.Setenv(EnvAllowPlaintextFallback, "")
	c, err := NewHTTPClient("http://203.0.113.7:8080", "tok")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := c.doRequest(ctx, "GET", "/health", nil)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), EnvAllowPlaintextFallback) {
		t.Errorf("err = %v, want a refusal naming %s", err, EnvAllowPlaintextFallback)
	}
}
