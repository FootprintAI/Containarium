package sshtrust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const goodFile = "# kid=k1 (active)\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"

var t0 = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func TestSigningPayloadGolden(t *testing.T) {
	got := string(SigningPayload("v7", t0, goodFile))
	want := "containarium-ssh-trust-v1\nversion=v7\nissued_at=2026-12-21T12:00:00Z\n" + goodFile
	if got != want {
		t.Fatalf("payload drifted:\n%q\nwant\n%q", got, want)
	}
}

func signed(t *testing.T, priv ed25519.PrivateKey, kid, version string, at time.Time, file string) Bundle {
	return Bundle{Version: version, IssuedAt: at, File: file, KeyID: kid,
		Signature: ed25519.Sign(priv, SigningPayload(version, at, file))}
}

func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	s := Signers{"k1": pub}
	ok := signed(t, priv, "k1", "v2", t0, goodFile)

	if err := s.Verify(ok, t0.Add(-time.Hour), t0); err != nil {
		t.Fatalf("valid bundle refused: %v", err)
	}
	if err := s.Verify(ok, t0, t0); err != nil {
		t.Fatalf("equal issue time (same bundle again) must pass: %v", err)
	}
	cases := []struct {
		name  string
		b     Bundle
		floor time.Time
		want  error
	}{
		{"unsigned", Bundle{Version: "v", IssuedAt: t0, File: goodFile}, time.Time{}, ErrNoSignature},
		{"rogue signer", signed(t, rogue, "k1", "v2", t0, goodFile), time.Time{}, ErrBadSignature},
		{"unknown key id", signed(t, priv, "other", "v2", t0, goodFile), time.Time{}, ErrUnknownSigner},
		{"tampered file", Bundle{Version: "v2", IssuedAt: t0, KeyID: "k1", Signature: ok.Signature,
			File: goodFile + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl evil\n"}, time.Time{}, ErrBadSignature},
		{"tampered version", Bundle{Version: "v9", IssuedAt: t0, File: goodFile, KeyID: "k1", Signature: ok.Signature}, time.Time{}, ErrBadSignature},
		{"replayed older bundle", ok, t0.Add(time.Minute), ErrStale},
		{"from the future", signed(t, priv, "k1", "v3", t0.Add(time.Hour), goodFile), time.Time{}, ErrFromFuture},
		{"garbage content", signed(t, priv, "k1", "v4", t0, "not a key\n"), time.Time{}, ErrMalformed},
		{"empty content", signed(t, priv, "k1", "v4", t0, "# only a comment\n"), time.Time{}, ErrMalformed},
	}
	for _, c := range cases {
		if err := s.Verify(c.b, c.floor, t0); err != c.want {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestLoadSigners(t *testing.T) {
	dir := t.TempDir()
	if s, err := LoadSigners(filepath.Join(dir, "absent")); s != nil || err != nil {
		t.Fatalf("missing file must mean legacy mode, got %v %v", s, err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	p := filepath.Join(dir, "signers")
	_ = os.WriteFile(p, []byte("# c\nk1 "+base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600)
	s, err := LoadSigners(p)
	if err != nil || len(s) != 1 {
		t.Fatalf("LoadSigners = %v, %v", s, err)
	}
	for _, bad := range []string{"", "# nothing\n", "k1\n", "k1 !!!\n", "k1 AAAA\n"} {
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if s, err := LoadSigners(p); err == nil {
			t.Errorf("%q must be an error (never silent legacy), got %v", bad, s)
		}
	}
}
