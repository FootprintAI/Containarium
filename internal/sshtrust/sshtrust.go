// Package sshtrust signs and verifies the SSH CA trust bundle the cloud
// relays to a sentinel through its backends. A backend is only a courier: the
// sentinel accepts a bundle solely if it verifies under a key the sentinel
// was provisioned with.
package sshtrust

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// MaxClockSkew bounds how far in the future a bundle's issue time may be.
const MaxClockSkew = 5 * time.Minute

// Reasons a bundle is refused. Stable strings: they label a metric.
var (
	ErrNoSignature   = errors.New("unsigned")
	ErrUnknownSigner = errors.New("unknown_signer")
	ErrBadSignature  = errors.New("bad_signature")
	ErrStale         = errors.New("stale")
	ErrFromFuture    = errors.New("from_future")
	ErrMalformed     = errors.New("malformed")
)

// SigningPayload is the canonical byte string the cloud signs. Cloud and
// sentinel must produce it identically; TestSigningPayloadGolden pins it.
func SigningPayload(version string, issuedAt time.Time, file string) []byte {
	return []byte("containarium-ssh-trust-v1\nversion=" + version +
		"\nissued_at=" + issuedAt.UTC().Format(time.RFC3339) + "\n" + file)
}

// Signers is the set of pinned verification keys, by key id.
type Signers map[string]ed25519.PublicKey

// LoadSigners reads a signers file: one `<key_id> <base64 ed25519 public key>`
// per line, blank lines and #-comments ignored. A missing file returns
// (nil, nil): the caller is in legacy mode. A file that exists but yields no
// key is an error — never silently fall back to legacy.
func LoadSigners(path string) (Signers, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-provisioned path
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read signers: %w", err)
	}
	out := Signers{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("signers line %d: want `<key_id> <base64 key>`", i+1)
		}
		k, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("signers line %d: not a base64 ed25519 public key", i+1)
		}
		out[f[0]] = ed25519.PublicKey(k)
	}
	if len(out) == 0 {
		return nil, errors.New("signers file has no keys")
	}
	return out, nil
}

// Bundle is what a backend relays.
type Bundle struct {
	Version   string
	IssuedAt  time.Time
	File      string
	Signature []byte
	KeyID     string
}

// Verify checks b against the pinned signers. floor is the issue time of the
// bundle currently applied (zero = none): an older bundle is refused so a
// retired CA cannot be replayed. now is injected for tests.
func (s Signers) Verify(b Bundle, floor, now time.Time) error {
	if len(b.Signature) == 0 {
		return ErrNoSignature
	}
	key, ok := s[b.KeyID]
	if !ok {
		return ErrUnknownSigner
	}
	if b.Version == "" || b.IssuedAt.IsZero() || !wellFormed(b.File) {
		return ErrMalformed
	}
	if !ed25519.Verify(key, SigningPayload(b.Version, b.IssuedAt, b.File), b.Signature) {
		return ErrBadSignature
	}
	if b.IssuedAt.After(now.Add(MaxClockSkew)) {
		return ErrFromFuture
	}
	if !floor.IsZero() && b.IssuedAt.Before(floor) {
		return ErrStale
	}
	return nil
}

// wellFormed: at least one key line, and every line is a comment or looks like
// `<type> <base64> [comment]`. Garbage never reaches sshpiper.
func wellFormed(file string) bool {
	keys := 0
	for _, line := range strings.Split(file, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[0], "ssh-") && !strings.HasPrefix(f[0], "ecdsa-") && !strings.HasPrefix(f[0], "sk-") {
			return false
		}
		if _, err := base64.StdEncoding.DecodeString(f[1]); err != nil {
			return false
		}
		keys++
	}
	return keys > 0
}
