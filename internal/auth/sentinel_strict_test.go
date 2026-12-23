package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const strictSecret = "0123456789abcdef0123456789abcdef"

// The default is read from the environment, so the test sets the variable
// itself: an operator shell with CONTAINARIUM_SENTINEL_REQUIRE_V2=0 exported
// must not change what this asserts.
func TestRequireV2IsTheDefault(t *testing.T) {
	cases := []struct {
		env  string
		want bool
	}{
		{"", true},
		{"  ", true},
		{"not-a-bool", true},
		{"1", true},
		{"0", false},
		{"false", false},
	}
	for _, c := range cases {
		t.Setenv("CONTAINARIUM_SENTINEL_REQUIRE_V2", c.env)
		if got := sentinelRequireV2FromEnv(); got != c.want {
			t.Errorf("CONTAINARIUM_SENTINEL_REQUIRE_V2=%q: require-v2 = %v, want %v", c.env, got, c.want)
		}
	}
}

// The package must start with v2 required: init stores what the environment
// says, and every test that changes the flag restores it. Comparing with the
// parser (not with true) keeps this right in a shell that exports
// CONTAINARIUM_SENTINEL_REQUIRE_V2=0, and still fails if init stops storing it.
func TestRequireV2InitWiring(t *testing.T) {
	if got, want := sentinelRequireV2.Load(), sentinelRequireV2FromEnv(); got != want {
		t.Fatalf("require-v2 at package start = %v, want %v from the environment", got, want)
	}
}

// Removing the v2 header from a signed request must not leave a request that
// still verifies on the v1 signature.
func TestStrippedV2HeaderIsRefusedWhenRequired(t *testing.T) {
	requireV2(t, true)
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
	t.Setenv("CONTAINARIUM_SENTINEL_ALLOW_HMAC", "")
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

// A value strconv.ParseBool does not know (yes, on) leaves the opt-in off, and
// says so once instead of silently.
func TestHMACOptInUnparseableValueWarns(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	allowHMACWarned = sync.Once{}
	t.Cleanup(func() { allowHMACWarned = sync.Once{} })

	t.Setenv("CONTAINARIUM_SENTINEL_ALLOW_HMAC", "yes")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for range 2 {
		if v := NewSentinelVerifier(pub, []byte(strictSecret)); v.hasHMAC() {
			t.Fatal(`"yes" must not turn the opt-in on`)
		}
	}
	if got := strings.Count(buf.String(), "CONTAINARIUM_SENTINEL_ALLOW_HMAC=\"yes\" is not a boolean"); got != 1 {
		t.Fatalf("want one warning for the unparseable value, got %d in:\n%s", got, buf.String())
	}
}
