package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
)

// #4573: a public key that is set but unusable is not "no key". The verifier
// behaves as on a host with a valid key it cannot match: configured, and the
// shared secret is not quietly accepted instead.
func TestSentinelVerifier_UnusablePublicKeyIsNotAbsent(t *testing.T) {
	secret := []byte(strictSecret)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)

	unusable := map[string]ed25519.PublicKey{
		"marker":       UnusableSentinelPublicKey(),
		"wrong length": ed25519.PublicKey("too short"),
	}
	for name, pub := range unusable {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CONTAINARIUM_SENTINEL_ALLOW_HMAC", "")
			for label, v := range map[string]SentinelVerifier{
				"with secret":    NewSentinelVerifier(pub, secret),
				"without secret": NewSentinelVerifier(pub, nil),
			} {
				if !v.Configured() || !v.HasEd25519() {
					t.Errorf("%s: Configured=%v HasEd25519=%v, want both true", label, v.Configured(), v.HasEd25519())
				}
				if v.CanVerify("ed25519:x") || v.CanVerify("abcd") {
					t.Errorf("%s: claims it can verify a signature without a usable key", label)
				}
				h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
				hmacReq := httptest.NewRequest("GET", "http://d/x", nil)
				SignSentinelRequest(hmacReq, secret)
				for sig, req := range map[string]*http.Request{
					"unsigned": httptest.NewRequest("GET", "http://d/x", nil),
					"hmac":     hmacReq,
					"ed25519":  newSignedReq(t, priv, "GET", "/x"),
				} {
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					if rec.Code != http.StatusUnauthorized {
						t.Errorf("%s: %s request got %d, want 401", label, sig, rec.Code)
					}
				}
			}

			// The explicit migration opt-in still keeps the shared secret.
			t.Setenv("CONTAINARIUM_SENTINEL_ALLOW_HMAC", "1")
			if v := NewSentinelVerifier(pub, secret); !v.CanVerify("abcd") || !v.HasEd25519() {
				t.Error("HMAC opt-in must keep the secret and still count the key as configured")
			}
		})
	}
}
