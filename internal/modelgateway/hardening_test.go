package modelgateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// errOwners is an owner-revocation store that cannot answer.
type errOwners struct{}

func (errOwners) RevokedBefore(context.Context, string) (time.Time, error) {
	return time.Time{}, errors.New("connection refused")
}

type hardenedCase struct {
	name       string
	failClosed bool
	revs       RevocationChecker
	owners     OwnerRevocationChecker
	keyOwner   string
	want       int
}

func TestGateway_RevocationFailClosed(t *testing.T) {
	broken := newFakeRevocations()
	broken.err = errors.New("connection refused")
	working := newFakeRevocations()

	for _, tc := range []hardenedCase{
		{"off, token lookup fails", false, broken, nil, "", http.StatusOK},
		{"off, owner lookup fails", false, working, errOwners{}, "user:alice", http.StatusOK},
		{"on, lookups work", true, working, NewMemOwnerRevocations(), "user:alice", http.StatusOK},
		{"on, token lookup fails", true, broken, nil, "", http.StatusServiceUnavailable},
		{"on, owner lookup fails", true, working, errOwners{}, "user:alice", http.StatusServiceUnavailable},
		{"on, no revocation store at all", true, nil, nil, "", http.StatusServiceUnavailable},
		{"on, owner token and no owner store", true, working, nil, "user:alice", http.StatusServiceUnavailable},
		{"on, token without an owner needs no owner store", true, working, nil, "", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			up := fakeUpstream(t, func(*http.Request) { hits++ }, `{"usage":{}}`)
			defer up.Close()
			provs := DefaultProviders()
			provs["anthropic"].UpstreamURL = up.URL
			secret := []byte("s")
			srv := httptest.NewServer(New(Config{
				Secret: secret, Providers: provs, ProviderKeys: map[string]string{"anthropic": "REAL"},
				Revocations: tc.revs, OwnerRevocations: tc.owners, RevocationFailClosed: tc.failClosed,
			}).Handler())
			defer srv.Close()
			tok, err := MintToken(secret, GatewayClaims{Tenant: "t", Provider: "anthropic", KeyOwner: tc.keyOwner}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			status, body := post(t, srv.URL+"/v1/model/anthropic/v1/messages", tok)
			if status != tc.want {
				t.Fatalf("status = %d %q, want %d", status, body, tc.want)
			}
			if (hits == 1) != (tc.want == http.StatusOK) {
				t.Errorf("upstream hits = %d with status %d: a refused call must not spend the key", hits, status)
			}
			if strings.Contains(body, "connection refused") {
				t.Errorf("the store's error reached the box: %q", body)
			}
		})
	}
}

// A box must not learn where the upstream is from a failed call.
func TestGateway_UpstreamFailureNamesNoAddress(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	addr := dead.Listener.Addr().String()
	dead.Close()

	provs := DefaultProviders()
	provs["anthropic"].UpstreamURL = "http://" + addr
	secret := []byte("s")
	srv := httptest.NewServer(New(Config{Secret: secret, Providers: provs, ProviderKeys: map[string]string{"anthropic": "REAL"}}).Handler())
	defer srv.Close()
	tok, err := MintToken(secret, GatewayClaims{Tenant: "t", Provider: "anthropic"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	status, body := post(t, srv.URL+"/v1/model/anthropic/v1/messages", tok)
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}
	host, port, _ := strings.Cut(addr, ":")
	if strings.Contains(body, host) || strings.Contains(body, port) {
		t.Errorf("body names the upstream address: %q", body)
	}
	if !strings.Contains(body, "could not connect") {
		t.Errorf("body = %q, want it to say what kind of failure this was", body)
	}
}

func TestProvidersFromEnv_Restricted(t *testing.T) {
	up := "ACMEAI_UPSTREAM_URL=https://region-a.example.com"
	for _, off := range []string{"", "0"} {
		ps, err := ProvidersFromEnv([]string{up, "CONTAINARIUM_GATEWAY_RESTRICT_REGISTERED=" + off})
		if err != nil {
			t.Fatal(err)
		}
		if ps["acmeai"].allow != nil {
			t.Errorf("value %q: got an allow-list, want the documented unrestricted default", off)
		}
	}
	// The switch may come before or after the provider in the environment.
	for _, env := range [][]string{{"CONTAINARIUM_GATEWAY_RESTRICT_REGISTERED=1", up}, {up, "CONTAINARIUM_GATEWAY_RESTRICT_REGISTERED=1"}} {
		ps, err := ProvidersFromEnv(env)
		if err != nil {
			t.Fatal(err)
		}
		p := ps["acmeai"]
		for _, c := range []struct {
			method, path string
			want         bool
		}{
			{http.MethodPost, "/v1/chat/completions", true},
			{http.MethodPost, "/v1/completions", true},
			{http.MethodPost, "/v1/embeddings", true},
			{http.MethodPost, "/v1/responses", true},
			{http.MethodGet, "/v1/models", true},
			{http.MethodGet, "/props", false},
			{http.MethodPost, "/props", false},
			{http.MethodGet, "/slots", false},
			{http.MethodPost, "/slots/0", false},
			{http.MethodGet, "/metrics", false},
			{http.MethodPost, "/completion", false},
			{http.MethodPost, "/tokenize", false},
			{http.MethodPost, "/v1/chat/completions/../../props", false},
		} {
			if got := p.allow != nil && p.allow.permits(c.method, c.path); got != c.want {
				t.Errorf("%s %s: permitted = %v, want %v", c.method, c.path, got, c.want)
			}
		}
	}
}

func post(t *testing.T, url, tok string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"model":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}
