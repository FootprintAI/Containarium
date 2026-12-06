package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSSHInstaller_RefusesSHA1KEX pins the runner installer's ssh client to
// the sshcrypto policy: a box sshd offering only diffie-hellman-group14-sha1
// (which x/crypto's default client list still accepts) must fail the key
// exchange rather than be provisioned over it.
func TestSSHInstaller_RefusesSHA1KEX(t *testing.T) {
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{
		NoClientAuth: true,
		Config:       ssh.Config{KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}},
	}
	scfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _, _, _ = ssh.NewServerConn(c, scfg)
	}()

	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(clientPriv, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	inst, err := NewSSHInstaller(SSHInstallerConfig{
		Endpoint: SSHEndpointFunc(func(context.Context, string) (string, string, error) {
			return "tester", ln.Addr().String(), nil
		}),
		PrivateKeyPath: keyPath,
		DialTimeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = inst.IsInstalled(context.Background(), "box")
	if err == nil {
		t.Fatal("installer negotiated diffie-hellman-group14-sha1; the policy must refuse it")
	}
	if !strings.Contains(err.Error(), "no common algorithm for key exchange") {
		t.Fatalf("want a KEX negotiation failure, got: %v", err)
	}
}
