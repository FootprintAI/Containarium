package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// A host with no sentinel key whose sentinel still signs with HMAC must be
// told to install the shared secret, not the ed25519 public key (#4782).
// Installing only the public key turns off HMAC acceptance by default (#4567)
// and ends in a refusal.
func TestAutoUpdate_NoKeyHostHMACSignedAdvice(t *testing.T) {
	serve := func(w http.ResponseWriter, r *http.Request) {
		auth.SignSentinelResponse(w, []byte(discoverySignSecret), []byte(goodSum))
		_, _ = w.Write([]byte(goodSum))
	}

	logs := captureLog(t, func() {
		u, closeSrv := updaterAgainst(t, serve)
		defer closeSrv()
		u.SetVerifier(auth.NewSentinelVerifier(nil, nil), false)
		if _, err := u.getRemoteChecksum(t.Context()); err != nil {
			t.Errorf("keyless host, HMAC-signed, warn-only: %v", err)
		}
	})
	for _, want := range []string{"WARNING", "cannot verify", "CONTAINARIUM_SENTINEL_AUTH_SECRET", envAutoUpdateRequireSigned} {
		if !strings.Contains(logs, want) {
			t.Errorf("warning %q does not mention %q", logs, want)
		}
	}
	if strings.Contains(logs, "CONTAINARIUM_SENTINEL_PUBLIC_KEY") {
		t.Errorf("warning tells an HMAC-signed keyless host to install the ed25519 public key: %q", logs)
	}

	u, closeSrv := updaterAgainst(t, serve)
	defer closeSrv()
	u.SetVerifier(auth.NewSentinelVerifier(nil, nil), true)
	_, err := u.getRemoteChecksum(t.Context())
	if err == nil {
		t.Fatal("require-signed must refuse an HMAC-signed answer this keyless host cannot verify")
	}
	if !strings.Contains(err.Error(), "CONTAINARIUM_SENTINEL_AUTH_SECRET") {
		t.Errorf("refusal does not name the missing shared secret: %v", err)
	}
	if strings.Contains(err.Error(), "CONTAINARIUM_SENTINEL_PUBLIC_KEY") {
		t.Errorf("refusal tells an HMAC-signed keyless host to install the ed25519 public key: %v", err)
	}
}

// Control: an ed25519-signed answer on a keyless host still points at the
// public key, in both the warning and the refusal.
func TestAutoUpdate_NoKeyHostEd25519SignedAdvice(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	serve := func(w http.ResponseWriter, r *http.Request) {
		auth.SignSentinelResponseEd25519(w, priv, []byte(goodSum))
		_, _ = w.Write([]byte(goodSum))
	}

	logs := captureLog(t, func() {
		u, closeSrv := updaterAgainst(t, serve)
		defer closeSrv()
		u.SetVerifier(auth.NewSentinelVerifier(nil, nil), false)
		if _, err := u.getRemoteChecksum(t.Context()); err != nil {
			t.Errorf("keyless host, ed25519-signed, warn-only: %v", err)
		}
	})
	for _, want := range []string{"WARNING", "cannot verify", "CONTAINARIUM_SENTINEL_PUBLIC_KEY", envAutoUpdateRequireSigned} {
		if !strings.Contains(logs, want) {
			t.Errorf("warning %q does not mention %q", logs, want)
		}
	}
	if strings.Contains(logs, "CONTAINARIUM_SENTINEL_AUTH_SECRET") {
		t.Errorf("warning tells an ed25519-signed keyless host to install the shared secret: %q", logs)
	}

	u, closeSrv := updaterAgainst(t, serve)
	defer closeSrv()
	u.SetVerifier(auth.NewSentinelVerifier(nil, nil), true)
	_, err := u.getRemoteChecksum(t.Context())
	if err == nil {
		t.Fatal("require-signed must refuse an ed25519-signed answer this keyless host cannot verify")
	}
	if !strings.Contains(err.Error(), "CONTAINARIUM_SENTINEL_PUBLIC_KEY") {
		t.Errorf("refusal does not name the missing public key: %v", err)
	}
	if strings.Contains(err.Error(), "CONTAINARIUM_SENTINEL_AUTH_SECRET") {
		t.Errorf("refusal tells an ed25519-signed keyless host to install the shared secret: %v", err)
	}
}
