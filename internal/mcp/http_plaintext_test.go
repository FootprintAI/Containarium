package mcp

import (
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHTTP_PlaintextBeyondLoopbackNeedsOptIn(t *testing.T) {
	clearHTTPAmbientEnv(t)
	h := newHTTPTestHandler(t, "http://127.0.0.1:1", "list_containers", log.New(io.Discard, "", 0))

	for _, addr := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.10:8090", "mcp.example.com:8090"} {
		done := make(chan error, 1)
		go func() { done <- h.ListenAndServe(addr) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), EnvMCPHTTPAllowPlaintext) {
				t.Errorf("ListenAndServe(%q) = %v, want a refusal naming %s", addr, err, EnvMCPHTTPAllowPlaintext)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("ListenAndServe(%q) is serving without the opt-in", addr)
		}
	}
}

func TestHTTP_ListenAllowed(t *testing.T) {
	clearHTTPAmbientEnv(t)
	cases := []struct {
		name  string
		addr  string
		optIn bool
	}{
		{"loopback needs no opt-in", "127.0.0.1:0", false},
		{"localhost needs no opt-in", "localhost:0", false},
		{"bare port stays on loopback", "0", false},
		{"missing host stays on loopback", ":0", false},
		{"all interfaces with the opt-in", "0.0.0.0:0", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHTTPTestHandler(t, "http://127.0.0.1:1", "list_containers", log.New(io.Discard, "", 0))
			h.config.HTTPAllowPlaintext = tc.optIn
			l, err := h.listen(normalizeHTTPAddr(tc.addr))
			if err != nil {
				t.Fatalf("listen(%q): %v", tc.addr, err)
			}
			defer func() { _ = l.Close() }()
			if !tc.optIn && !l.Addr().(*net.TCPAddr).IP.IsLoopback() {
				t.Fatalf("listen(%q) bound %s without the opt-in", tc.addr, l.Addr())
			}
		})
	}
}

func TestLoadHTTPConfig_AllowPlaintext(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "0": false, "true": true, "1": true, " YES ": true} {
		t.Setenv(EnvMCPHTTPAllowPlaintext, value)
		if got := LoadHTTPConfig().HTTPAllowPlaintext; got != want {
			t.Errorf("%s=%q: HTTPAllowPlaintext = %v, want %v", EnvMCPHTTPAllowPlaintext, value, got, want)
		}
	}
}
