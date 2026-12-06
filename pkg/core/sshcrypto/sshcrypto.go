// Package sshcrypto is the single source of truth for the SSH key-exchange
// policy Containarium applies to the SSH clients it configures or runs:
// hybrid post-quantum KEX first (to blunt harvest-now-decrypt-later), the
// classical algorithms kept as fallbacks, SHA-1 and 1024-bit DH dropped.
//
// It is deliberately IO-free so the policy can be rotated in one place.
// Two consumers:
//
//   - OpenSSHKex renders the KexAlgorithms list for an OpenSSH client from
//     what that client's own `ssh -Q kex` reports. It never emits a name
//     the binary does not know: OpenSSH rejects the entire config on one
//     unknown KexAlgorithms entry ("Bad SSH2 KexAlgorithms"), so a static
//     list naming mlkem768x25519-sha256 would break every pre-9.9 client.
//   - GoKeyExchanges / ClientConfig are for golang.org/x/crypto/ssh
//     clients. x/crypto implements mlkem768x25519-sha256 (Go 1.24+) but
//     not sntrup761x25519; its default list also still carries
//     diffie-hellman-group14-sha1, which this policy removes.
//
// See docs/security/SSH-PQ-CRYPTO-INVENTORY.md for where each consumer is
// wired and what the policy does not (yet) cover.
package sshcrypto

import (
	"slices"

	"golang.org/x/crypto/ssh"
)

// OpenSSH KEX names this policy refers to by name.
const (
	// KexMLKEM768X25519 is the ML-KEM-768 + X25519 hybrid (OpenSSH 9.9+,
	// default in 10.0+; x/crypto with Go 1.24+).
	KexMLKEM768X25519 = "mlkem768x25519-sha256"
	// KexSNTRUP761X25519 is the un-suffixed alias OpenSSH 9.9+ accepts.
	KexSNTRUP761X25519 = "sntrup761x25519-sha512"
	// KexSNTRUP761X25519OpenSSH is the Streamlined NTRU Prime + X25519
	// hybrid (OpenSSH 8.5+, default since 9.0). Not in x/crypto.
	KexSNTRUP761X25519OpenSSH = "sntrup761x25519-sha512@openssh.com"
	// KexCurve25519 is the classical X25519 exchange: the first fallback.
	KexCurve25519 = "curve25519-sha256"
)

// hybridPQ lists the hybrid post-quantum KEX names, most preferred first.
var hybridPQ = []string{
	KexMLKEM768X25519,
	KexSNTRUP761X25519,
	KexSNTRUP761X25519OpenSSH,
}

// classicalFallback lists the classical KEX names kept for peers that
// cannot do hybrid PQ, most preferred first. SHA-1 exchanges
// (group1-sha1, group14-sha1, group-exchange-sha1) are deliberately absent.
var classicalFallback = []string{
	KexCurve25519,
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"diffie-hellman-group-exchange-sha256",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group18-sha512",
	"diffie-hellman-group14-sha256",
}

// IsHybridPQ reports whether name is a hybrid post-quantum KEX.
func IsHybridPQ(name string) bool { return slices.Contains(hybridPQ, name) }

// OpenSSHKex returns the KexAlgorithms list to write for an OpenSSH client
// whose `ssh -Q kex` output is supported: the policy's preference order
// restricted to what that binary implements. It returns nil when supported
// is empty (the probe failed), meaning "write no KexAlgorithms line and
// keep the client's own default" — which on OpenSSH 9.0+ is already
// hybrid-PQ first.
func OpenSSHKex(supported []string) []string {
	if len(supported) == 0 {
		return nil
	}
	var out []string
	for _, k := range slices.Concat(hybridPQ, classicalFallback) {
		if slices.Contains(supported, k) {
			out = append(out, k)
		}
	}
	return out
}

// GoKeyExchanges returns the KEX preference for golang.org/x/crypto/ssh:
// ML-KEM hybrid first, classical fallbacks after, nothing x/crypto marks
// insecure. Every entry is implemented by the pinned x/crypto (the tests
// assert it against ssh.SupportedAlgorithms).
func GoKeyExchanges() []string {
	return []string{
		ssh.KeyExchangeMLKEM768X25519,
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384,
		ssh.KeyExchangeECDHP521,
		ssh.KeyExchangeDH16SHA512,
		ssh.KeyExchangeDH14SHA256,
	}
}

// ClientConfig returns the ssh.Config to embed in an x/crypto
// ssh.ClientConfig. Ciphers and MACs keep x/crypto's defaults, which
// already exclude the algorithms it classifies as insecure.
func ClientConfig() ssh.Config {
	return ssh.Config{KeyExchanges: GoKeyExchanges()}
}
