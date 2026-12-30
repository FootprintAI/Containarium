package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// #4573: a host that holds only the shared secret cannot check an
// ed25519-signed answer. It refuses one only when the operator opted in through
// the environment; the default stays warn-and-allow.
func TestAutoUpdate_HMACOnlyHostUnverifiableAnswer(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	const version = `{"version":"9.9.9"}`
	serve := func(w http.ResponseWriter, r *http.Request) {
		body := goodSum
		if r.URL.Path == "/containarium/version" {
			body = version
		}
		auth.SignSentinelResponseEd25519(w, priv, []byte(body))
		_, _ = w.Write([]byte(body))
	}
	cases := []struct {
		env     string
		refused bool
		wantLog string
	}{
		{"", false, ""},
		{"0", false, ""},
		{"false", false, ""},
		{"1", true, ""},
		{"true", true, ""},
		{" 1\n", true, ""},
		// Not a boolean: the default stays, and the log says so.
		{"yes", false, "is not a boolean"},
	}
	for _, c := range cases {
		t.Run("env="+c.env, func(t *testing.T) {
			setSentinelPublicKeyEnv(t, "")
			setDiscoverySecret(t, discoverySignSecret)
			t.Setenv(envAutoUpdateRequireSigned, c.env)

			var sumErr, verErr error
			logs := captureLog(t, func() {
				u, closeSrv := updaterAgainst(t, serve)
				defer closeSrv()
				_, sumErr = u.getRemoteChecksum(t.Context())
				_, verErr = u.ServedVersion(t.Context())
			})

			for what, err := range map[string]error{"checksum": sumErr, "version": verErr} {
				if (err != nil) != c.refused {
					t.Errorf("%s: err=%v, want refused=%v", what, err, c.refused)
				}
				// The refusal must tell the operator what is missing.
				if err != nil && !strings.Contains(err.Error(), "CONTAINARIUM_SENTINEL_PUBLIC_KEY") {
					t.Errorf("%s: error does not name the missing key: %v", what, err)
				}
			}
			if !strings.Contains(logs, c.wantLog) {
				t.Errorf("log %q does not contain %q", logs, c.wantLog)
			}
			if !c.refused {
				// The sentinel already signs, so the remedy is the key, then the opt-in.
				for _, want := range []string{"WARNING", "CONTAINARIUM_SENTINEL_PUBLIC_KEY", envAutoUpdateRequireSigned} {
					if !strings.Contains(logs, want) {
						t.Errorf("warning %q does not mention %q", logs, want)
					}
				}
				if strings.Contains(logs, "Upgrade the sentinel") {
					t.Errorf("warning blames a sentinel that does sign: %q", logs)
				}
			}
		})
	}
}

// The opt-in must not get in the way of answers the host can verify.
func TestAutoUpdate_HMACOnlyHostRequireSignedAcceptsHMAC(t *testing.T) {
	setSentinelPublicKeyEnv(t, "")
	setDiscoverySecret(t, discoverySignSecret)
	t.Setenv(envAutoUpdateRequireSigned, "1")
	u, closeSrv := updaterAgainst(t, func(w http.ResponseWriter, _ *http.Request) {
		auth.SignSentinelResponse(w, []byte(discoverySignSecret), []byte(goodSum))
		_, _ = w.Write([]byte(goodSum))
	})
	defer closeSrv()
	if got, err := u.getRemoteChecksum(t.Context()); err != nil || got != goodSum {
		t.Fatalf("got %q, %v", got, err)
	}
}
