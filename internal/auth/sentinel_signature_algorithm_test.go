package auth

import (
	"strings"
	"testing"
)

func TestSentinelSignatureAlgorithm(t *testing.T) {
	cases := []struct {
		name string
		sig  string
		want SentinelSigAlgorithm
	}{
		{"ed25519 tag", sentinelEd25519SigPrefix + "AAAA", SentinelSigEd25519},
		{"legacy HMAC hex", strings.Repeat("ab", 32), SentinelSigHMAC},
		{"empty", "", SentinelSigHMAC},
	}
	for _, c := range cases {
		if got := SentinelSignatureAlgorithm(c.sig); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
