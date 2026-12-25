package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/pkg/core/container"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// RemoveSSHKey puts the whole public key in one URL path segment. A `/` in
// the base64 body is sent as %2F and decoded before routing, so a
// single-segment binding never matches and the key stays in authorized_keys
// (#4656).
func TestRemoveSSHKey_HTTPRemovesKeysWithAndWithoutSlash(t *testing.T) {
	cases := []struct {
		name string
		key  func(*testing.T) string
	}{
		{"ed25519 without slash", func(t *testing.T) string { return sshKeyLine(t, false, ed25519AuthorizedKey) }},
		{"ed25519 with slash", func(t *testing.T) string { return sshKeyLine(t, true, ed25519AuthorizedKey) }},
		{"rsa without slash", func(t *testing.T) string { return sshKeyLine(t, false, rsaAuthorizedKey) }},
		{"rsa with slash", func(t *testing.T) string { return sshKeyLine(t, true, rsaAuthorizedKey) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.key(t)
			reg, fs := &recordingRegistry{}, newFakeAuthorizedKeys()
			fs.files["alice"] = []string{key}
			h := removeSSHKeyHTTPHandler(t, testServerWithRegistry(reg, fs))

			code, body := deleteSSHKey(t, h, key)
			if code != http.StatusOK {
				t.Fatalf("DELETE key %q: status %d body %s", key, code, body)
			}
			if got := fs.files["alice"]; len(got) != 0 {
				t.Fatalf("authorized_keys still holds %q", got)
			}
		})
	}
}

// A key that is not on the box is a successful no-op. That status must stay
// distinct from a request the REST mux cannot route, which is what a key
// containing `/` used to look like.
func TestRemoveSSHKey_HTTPMissingKeyDiffersFromUnmatchedRoute(t *testing.T) {
	reg, fs := &recordingRegistry{}, newFakeAuthorizedKeys()
	present := sshKeyLine(t, false, ed25519AuthorizedKey)
	fs.files["alice"] = []string{present}
	h := removeSSHKeyHTTPHandler(t, testServerWithRegistry(reg, fs))

	missing := sshKeyLine(t, true, ed25519AuthorizedKey)
	missingCode, missingBody := deleteSSHKey(t, h, missing)
	if missingCode != http.StatusOK {
		t.Fatalf("missing key: status %d body %s, want 200", missingCode, missingBody)
	}
	if got := fs.files["alice"]; len(got) != 1 || got[0] != present {
		t.Fatalf("missing-key removal changed authorized_keys: %q", got)
	}

	req := httptest.NewRequest(http.MethodDelete, "/v1/containers/alice/no-such-ssh-key-route", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	unmatchedBody, _ := io.ReadAll(rec.Result().Body)
	if rec.Code == missingCode {
		t.Fatalf("missing key status %d matches unmatched route status %d (%s)", missingCode, rec.Code, unmatchedBody)
	}
}

func removeSSHKeyHTTPHandler(t *testing.T, s *ContainerServer) http.Handler {
	t.Helper()
	mux := gateway.NewRESTMux()
	if err := pb.RegisterContainerServiceHandlerServer(context.Background(), mux, s); err != nil {
		t.Fatal(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := auth.ContextWithClaims(r.Context(), &auth.Claims{
			Username: "alice",
			Roles:    []string{"user"},
			Scopes:   []string{auth.ScopeSSHWrite},
		})
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func deleteSSHKey(t *testing.T, h http.Handler, key string) (int, string) {
	t.Helper()
	// PathEscape keeps `/`, space and `+` inside one segment, which is what
	// the RemoveSSHKey docs mean by URL-encoded.
	req := httptest.NewRequest(http.MethodDelete, "/v1/containers/alice/ssh-keys/"+url.PathEscape(key), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Code, string(body)
}

func sshKeyLine(t *testing.T, wantSlash bool, next func(*testing.T) string) string {
	t.Helper()
	for i := 0; i < 4000; i++ {
		line := next(t)
		if err := container.ValidateSSHPublicKey(line); err != nil {
			continue
		}
		if strings.Contains(line, "/") == wantSlash {
			return line
		}
	}
	t.Fatalf("no validator-clean key with slash=%v after 4000 draws", wantSlash)
	return ""
}

func ed25519AuthorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testPubKeyLine(t, pub)
}

func rsaAuthorizedKey(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}
