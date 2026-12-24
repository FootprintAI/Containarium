//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/sentinel"
)

const sentinelLoginClaimsTestSecret = "cli-login-claims-admin-secret-32-bytes!!"

// fakeLoginClaimsSentinel answers /sentinel/login-claims behind the real
// admin-secret check and records what the command sent.
func fakeLoginClaimsSentinel(t *testing.T, got *sentinel.LoginClaimReleaseRequest, gotQuery *string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/sentinel/login-claims", auth.SentinelHMACMiddleware([]byte(sentinelLoginClaimsTestSecret), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			*gotQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode(sentinel.LoginClaimSnapshot{
				Claims: []sentinel.LoginClaimInfo{
					{Login: "alice", BackendID: "tunnel-a", State: sentinel.LoginClaimHolderUnreachable, Contenders: []string{"tunnel-b"}},
					{Login: "bob", BackendID: "tunnel-a", State: sentinel.LoginClaimServing},
				},
				LoadError: "claims file unusable",
				Stats:     sentinel.LoginClaimStats{Contested: 3},
			})
		case http.MethodDelete:
			_ = json.NewDecoder(r.Body).Decode(got)
			_ = json.NewEncoder(w).Encode(sentinel.LoginClaimReleaseResponse{Released: 2})
		}
	})))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func resetSentinelLoginClaimsFlags() {
	sentinelLoginClaimsURL, sentinelLoginClaimsSecret = "", ""
	sentinelLoginClaimsBackend, sentinelLoginClaimsLogin = "", ""
}

func TestSentinelLoginClaims_List(t *testing.T) {
	var req sentinel.LoginClaimReleaseRequest
	var query string
	srv := fakeLoginClaimsSentinel(t, &req, &query)
	sub, rest, _ := sentinelCmd.Find([]string{"login-claims", "list", "--url", srv.URL, "--secret", sentinelLoginClaimsTestSecret, "--backend", "tunnel-a"})
	t.Cleanup(resetSentinelLoginClaimsFlags)
	if sub.Name() != "list" {
		t.Fatalf("resolved %q, want the list command", sub.Name())
	}
	if err := sub.ParseFlags(rest); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sub.SetOut(&out)
	if err := sub.RunE(sub, nil); err != nil {
		t.Fatal(err)
	}
	if query != "backend_id=tunnel-a" {
		t.Errorf("query = %q, want backend_id=tunnel-a", query)
	}
	for _, want := range []string{"claims: 2", "contested: 3", "load error: claims file unusable", "holder_unreachable  also listed by: tunnel-b", "serving"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestSentinelLoginClaims_Release(t *testing.T) {
	var req sentinel.LoginClaimReleaseRequest
	var query string
	srv := fakeLoginClaimsSentinel(t, &req, &query)
	sub, rest, _ := sentinelCmd.Find([]string{"login-claims", "release", "--url", srv.URL, "--secret", sentinelLoginClaimsTestSecret, "--backend", "tunnel-a", "--login", "alice"})
	t.Cleanup(resetSentinelLoginClaimsFlags)
	if sub.Name() != "release" {
		t.Fatalf("resolved %q, want the release command", sub.Name())
	}
	if err := sub.ParseFlags(rest); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sub.SetOut(&out)
	if err := sub.RunE(sub, nil); err != nil {
		t.Fatal(err)
	}
	if req.BackendID != "tunnel-a" || req.Login != "alice" {
		t.Errorf("sentinel received %+v, want backend tunnel-a and login alice", req)
	}
	if !strings.Contains(out.String(), "released 2 claim(s)") {
		t.Errorf("output = %q", out.String())
	}
}

func TestSentinelLoginClaims_ReleaseNeedsASelectorAndTheSecret(t *testing.T) {
	t.Cleanup(resetSentinelLoginClaimsFlags)
	resetSentinelLoginClaimsFlags()
	sentinelLoginClaimsURL, sentinelLoginClaimsSecret = "http://unused.invalid", sentinelLoginClaimsTestSecret
	if err := sentinelLoginClaimsReleaseCmd.RunE(sentinelLoginClaimsReleaseCmd, nil); err == nil || !strings.Contains(err.Error(), "--backend") {
		t.Errorf("release with no selector = %v, want an error naming --backend/--login", err)
	}
	sentinelLoginClaimsSecret, sentinelLoginClaimsBackend = "", "tunnel-a"
	if err := sentinelLoginClaimsReleaseCmd.RunE(sentinelLoginClaimsReleaseCmd, nil); err == nil || !strings.Contains(err.Error(), "admin secret") {
		t.Errorf("release without a secret = %v, want an error naming the admin secret", err)
	}
}

// A wrong secret is refused by the sentinel and reported, not swallowed.
func TestSentinelLoginClaims_WrongSecret(t *testing.T) {
	var req sentinel.LoginClaimReleaseRequest
	var query string
	srv := fakeLoginClaimsSentinel(t, &req, &query)
	t.Cleanup(resetSentinelLoginClaimsFlags)
	resetSentinelLoginClaimsFlags()
	sentinelLoginClaimsURL, sentinelLoginClaimsSecret = srv.URL, "some-other-admin-secret-0123456789abcdef!!"
	sentinelLoginClaimsBackend = "tunnel-a"
	if err := sentinelLoginClaimsReleaseCmd.RunE(sentinelLoginClaimsReleaseCmd, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("release with a wrong secret = %v, want the sentinel's 401", err)
	}
	if req.BackendID != "" {
		t.Error("the request reached the handler with a wrong secret")
	}
}
