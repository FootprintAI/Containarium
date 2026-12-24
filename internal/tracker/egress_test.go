package tracker

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestEgressPolicyAddresses(t *testing.T) {
	var strict EgressPolicy
	for _, a := range []string{"127.0.0.1", "::1", "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::a00:1",
		"2002:7f00:1::", "224.0.0.1", "255.255.255.255", "198.18.0.1"} {
		if strict.allows("h.example", netip.MustParseAddr(a)) {
			t.Errorf("strict policy allows %s", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "140.82.112.3", "2606:4700::1111"} {
		if !strict.allows("h.example", netip.MustParseAddr(a)) {
			t.Errorf("strict policy refuses public %s", a)
		}
	}
	p, err := ParseEgressPolicy(" GHES.example.internal, 10.20.0.0/16,192.168.5.5 ")
	if err != nil {
		t.Fatal(err)
	}
	for host, addr := range map[string]string{"ghes.example.internal": "10.9.9.9", "a": "10.20.3.4", "b": "192.168.5.5"} {
		if !p.allows(host, netip.MustParseAddr(addr)) {
			t.Errorf("allow-list refuses %s %s", host, addr)
		}
	}
	if p.allows("other", netip.MustParseAddr("10.21.0.1")) {
		t.Error("allow-list allows an unlisted address")
	}
	for _, bad := range []string{"http://x", "10.0.0.0/99", "host:8080"} {
		if _, err := ParseEgressPolicy(bad); err == nil {
			t.Errorf("ParseEgressPolicy(%q) accepted", bad)
		}
	}
}

func TestEgressTransport(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()

	_, err := (&http.Client{Transport: EgressPolicy{}.Transport()}).Get(srv.URL)
	if !errors.Is(err, ErrEgressRefused) || hits != 0 {
		t.Fatalf("strict: err=%v hits=%d, want refusal and no request", err, hits)
	}
	p, err := ParseEgressPolicy("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: p.Transport()}).Get(srv.URL)
	if err != nil || hits != 1 {
		t.Fatalf("allowed: err=%v hits=%d", err, hits)
	}
	resp.Body.Close()
}

func TestValidateBaseURL(t *testing.T) {
	for _, ok := range []string{"", "https://ghes.example.com/api/v3", "http://ghes.example.com:8080"} {
		if err := ValidateBaseURL(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://h/p?x=", "https://h/p?", "https://h/#f", "https://u:p@h", "ftp://h", "h/p", "--upload-pack=x"} {
		if err := ValidateBaseURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
