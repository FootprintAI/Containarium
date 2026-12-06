package sshcrypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Real `ssh -Q kex` outputs, trimmed of nothing: what the CLI probe hands
// OpenSSHKex on the clients users actually run.
var (
	// OpenSSH 9.6p1 (Ubuntu 24.04): sntrup761 hybrid, no ML-KEM yet.
	kex96 = []string{
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "curve25519-sha256",
		"curve25519-sha256@libssh.org", "sntrup761x25519-sha512@openssh.com",
	}
	// OpenSSH 10.x adds ML-KEM and the un-suffixed sntrup761 alias.
	kex10 = append(slices.Clone(kex96),
		"sntrup761x25519-sha512", "mlkem768x25519-sha256")
	// OpenSSH 8.4 and older: no hybrid PQ at all.
	kex84 = []string{
		"diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
		"ecdh-sha2-nistp256", "curve25519-sha256",
	}
)

func TestOpenSSHKex_HybridFirstOnOpenSSH10(t *testing.T) {
	got := OpenSSHKex(kex10)
	if len(got) < 3 || got[0] != KexMLKEM768X25519 {
		t.Fatalf("want %s first, got %v", KexMLKEM768X25519, got)
	}
	// Every hybrid the binary knows sorts ahead of every classical one.
	seenClassical := false
	for _, k := range got {
		if IsHybridPQ(k) && seenClassical {
			t.Fatalf("hybrid %s after a classical KEX in %v", k, got)
		}
		if !IsHybridPQ(k) {
			seenClassical = true
		}
	}
	if !slices.Contains(got, KexCurve25519) {
		t.Errorf("classical fallback curve25519-sha256 dropped: %v", got)
	}
}

func TestOpenSSHKex_SntrupFirstOnOpenSSH96(t *testing.T) {
	got := OpenSSHKex(kex96)
	if len(got) == 0 || got[0] != KexSNTRUP761X25519OpenSSH {
		t.Fatalf("want %s first, got %v", KexSNTRUP761X25519OpenSSH, got)
	}
	// A name the binary does not know must never be emitted: OpenSSH
	// refuses the whole config ("Bad SSH2 KexAlgorithms") on one unknown
	// name, so writing mlkem for a 9.6 client would break every Host.
	if slices.Contains(got, KexMLKEM768X25519) {
		t.Fatalf("emitted mlkem768x25519 for a client that does not support it: %v", got)
	}
}

func TestOpenSSHKex_DropsLegacy(t *testing.T) {
	for _, k := range OpenSSHKex(kex10) {
		switch k {
		case "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
			"diffie-hellman-group-exchange-sha1":
			t.Errorf("legacy SHA-1 KEX %s kept", k)
		}
	}
}

func TestOpenSSHKex_ClassicalOnlyClientStillGetsALine(t *testing.T) {
	got := OpenSSHKex(kex84)
	want := []string{KexCurve25519, "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOpenSSHKex_UnknownProbeEmitsNothing(t *testing.T) {
	if got := OpenSSHKex(nil); got != nil {
		t.Fatalf("no probe result must mean no KexAlgorithms line, got %v", got)
	}
}

func TestGoKeyExchanges_PQFirstNoInsecure(t *testing.T) {
	got := GoKeyExchanges()
	if got[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("want %s first, got %v", ssh.KeyExchangeMLKEM768X25519, got)
	}
	supported := ssh.SupportedAlgorithms().KeyExchanges
	insecure := ssh.InsecureAlgorithms().KeyExchanges
	for _, k := range got {
		if !slices.Contains(supported, k) {
			t.Errorf("%s is not implemented by the pinned x/crypto", k)
		}
		if slices.Contains(insecure, k) {
			t.Errorf("%s is listed insecure by x/crypto", k)
		}
	}
	if !slices.Contains(got, ssh.KeyExchangeCurve25519) {
		t.Errorf("classical fallback curve25519-sha256 dropped: %v", got)
	}
}

// handshake runs one in-process x/crypto handshake with the given server
// KEX list and a client using ClientConfig's algorithm policy.
func handshake(t *testing.T, serverKex []string) error {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: serverKex}}
	scfg.AddHostKey(hostSigner)

	// Real TCP loopback, not net.Pipe: a failed negotiation leaves one
	// side blocked on an unbuffered pipe write.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = sc.Close() }()
		if conn, _, _, err := ssh.NewServerConn(sc, scfg); err == nil {
			_ = conn.Close()
		}
	}()
	cc, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
	ccfg := &ssh.ClientConfig{
		User:            "t",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Config:          ClientConfig(),
	}
	conn, _, _, err := ssh.NewClientConn(cc, ln.Addr().String(), ccfg)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func TestClientConfig_NegotiatesMLKEM(t *testing.T) {
	if err := handshake(t, []string{ssh.KeyExchangeMLKEM768X25519}); err != nil {
		t.Fatalf("PQ-only server must be reachable: %v", err)
	}
}

func TestClientConfig_FallsBackToCurve25519(t *testing.T) {
	if err := handshake(t, []string{ssh.KeyExchangeCurve25519}); err != nil {
		t.Fatalf("classical server must stay reachable: %v", err)
	}
}

func TestClientConfig_RefusesSHA1KEX(t *testing.T) {
	if err := handshake(t, []string{ssh.InsecureKeyExchangeDH14SHA1}); err == nil {
		t.Fatal("client negotiated diffie-hellman-group14-sha1; the policy must refuse it")
	}
}
