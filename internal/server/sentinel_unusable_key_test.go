package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/config"
)

// setSentinelPublicKeyEnv points the cached public key at v for one test.
func setSentinelPublicKeyEnv(t *testing.T, v string) {
	t.Helper()
	t.Setenv(config.EnvSentinelPublicKey, v)
	reset := func() { sentinelPubKeyOnce = sync.Once{}; sentinelPubKey = nil }
	reset()
	t.Cleanup(reset)
}

var malformedPublicKeys = map[string]string{
	"not base64":   "not-base64!!",
	"wrong length": base64.StdEncoding.EncodeToString([]byte("too short")),
}

func TestSentinelPublicKeyFromEnv(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, blank := range []string{"", "  \n"} {
		t.Setenv(config.EnvSentinelPublicKey, blank)
		if got, err := sentinelPublicKeyFromEnv(); got != nil || err != nil {
			t.Errorf("%q: got %v, %v; want no key", blank, got, err)
		}
	}
	t.Setenv(config.EnvSentinelPublicKey, base64.StdEncoding.EncodeToString(pub))
	if got, err := sentinelPublicKeyFromEnv(); err != nil || !got.Equal(pub) {
		t.Errorf("valid key: got %v, %v", got, err)
	}
	for name, raw := range malformedPublicKeys {
		t.Setenv(config.EnvSentinelPublicKey, raw)
		got, err := sentinelPublicKeyFromEnv()
		if err == nil || got == nil {
			t.Errorf("%s: got %v, %v; want a non-nil unusable key and an error", name, got, err)
		}
	}
}

// The gateway must be told about a malformed key. If the handover were skipped,
// its sentinel endpoints would accept the shared secret again.
func TestConfigureSentinelPublicKey(t *testing.T) {
	handedOver := func(raw string) (keys []ed25519.PublicKey) {
		t.Setenv(config.EnvSentinelPublicKey, raw)
		configureSentinelPublicKey(func(pub ed25519.PublicKey) { keys = append(keys, pub) })
		return keys
	}
	for name, raw := range malformedPublicKeys {
		if got := handedOver(raw); len(got) != 1 || got[0] == nil {
			t.Errorf("%s: gateway got %v, want one non-nil unusable key", name, got)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if got := handedOver(base64.StdEncoding.EncodeToString(pub)); len(got) != 1 || !got[0].Equal(pub) {
		t.Errorf("valid key: gateway got %v, want %v", got, pub)
	}
	if got := handedOver(""); len(got) != 0 {
		t.Errorf("unset: gateway got %v, want no call", got)
	}
}

// #4573: with a malformed public key the auto-updater must not take the
// warn-and-allow path meant for hosts that have no ed25519 key.
func TestAutoUpdateChecksum_MalformedPublicKeyFailsClosed(t *testing.T) {
	t.Setenv("CONTAINARIUM_SENTINEL_ALLOW_HMAC", "")
	t.Setenv("CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED", "")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	answers := map[string]func(http.ResponseWriter){
		"unsigned": func(http.ResponseWriter) {},
		"ed25519":  func(w http.ResponseWriter) { auth.SignSentinelResponseEd25519(w, priv, []byte(goodSum)) },
		"hmac": func(w http.ResponseWriter) {
			auth.SignSentinelResponse(w, []byte(discoverySignSecret), []byte(goodSum))
		},
	}
	for keyName, raw := range malformedPublicKeys {
		for _, secret := range []string{"", discoverySignSecret} {
			setSentinelPublicKeyEnv(t, raw)
			setDiscoverySecret(t, secret)
			for answer, sign := range answers {
				u, closeSrv := updaterAgainst(t, func(w http.ResponseWriter, _ *http.Request) {
					sign(w)
					_, _ = w.Write([]byte(goodSum))
				})
				_, err := u.getRemoteChecksum(t.Context())
				closeSrv()
				if err == nil {
					t.Errorf("key %s, secret set=%v: %s answer was accepted", keyName, secret != "", answer)
				}
			}
		}
	}
}

// Peer discovery accepts an unsigned answer only when no key is set at all.
func TestPeerPoolDiscovery_MalformedPublicKeyFailsClosed(t *testing.T) {
	setDiscoverySecret(t, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sentinel/peers" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"peers":[{"id":"tunnel-x","proxy_path":"/peer/tunnel-x","healthy":true}]}`))
	}))
	defer srv.Close()

	discovered := func() int {
		p := NewPeerPool("local", srv.URL, nil, "")
		p.discover()
		p.mu.RLock()
		defer p.mu.RUnlock()
		return len(p.peers)
	}
	for name, raw := range malformedPublicKeys {
		setSentinelPublicKeyEnv(t, raw)
		if n := discovered(); n != 0 {
			t.Errorf("%s: %d peers taken from an unsigned answer", name, n)
		}
	}
	setSentinelPublicKeyEnv(t, "")
	if n := discovered(); n != 1 {
		t.Errorf("no key set: got %d peers, want the unchanged warn-and-allow behaviour", n)
	}
}
