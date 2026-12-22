package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const strictSecret = "0123456789abcdef0123456789abcdef"

func TestRequireV2IsTheDefault(t *testing.T) {
	if !sentinelRequireV2.Load() {
		t.Fatal("v2 signatures must be required by default")
	}
}

// Removing the v2 header from a signed request must not leave a request that
// still verifies on the v1 signature.
func TestStrippedV2HeaderIsRefusedByDefault(t *testing.T) {
	SetSentinelRequireV2(true)
	req := httptest.NewRequest(http.MethodPost, "http://d/authorized-keys", strings.NewReader(`{"a":1}`))
	SignSentinelRequest(req, []byte(strictSecret))
	v := NewSentinelVerifier(nil, []byte(strictSecret))
	if err := v.VerifyRequest(req, time.Now()); err != nil {
		t.Fatalf("a fully signed request must verify: %v", err)
	}
	req.Header.Del(SentinelHeaderSignatureV2)
	if err := v.VerifyRequest(req, time.Now()); err == nil {
		t.Fatal("a request with its v2 header removed must be refused")
	}
}

func TestHMACNotAcceptedOnceEd25519IsConfigured(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	v := NewSentinelVerifier(pub, []byte(strictSecret))
	if v.hasHMAC() {
		t.Fatal("the shared secret must not be accepted next to an ed25519 key")
	}
	req := httptest.NewRequest(http.MethodGet, "http://d/certs", nil)
	SignSentinelRequest(req, []byte(strictSecret))
	if err := v.VerifyRequest(req, time.Now()); err == nil {
		t.Fatal("a request signed with the shared secret must be refused")
	}
}

func TestHMACOptInKeepsMigrationWindow(t *testing.T) {
	t.Setenv("CONTAINARIUM_SENTINEL_ALLOW_HMAC", "1")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if v := NewSentinelVerifier(pub, []byte(strictSecret)); !v.hasHMAC() || !v.hasEd25519() {
		t.Fatal("with the opt-in both schemes stay accepted")
	}
}

func TestHMACOnlyUnchanged(t *testing.T) {
	if v := NewSentinelVerifier(nil, []byte(strictSecret)); !v.hasHMAC() {
		t.Fatal("an HMAC-only verifier must keep working")
	}
}
