package cmd

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/pki"
)

func TestPKICACert_PrintsPublicCAOnly(t *testing.T) {
	keyPEM, err := pki.GenerateCAKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "ca.key")
	if err := os.WriteFile(keyPath, keyPEM, 0o400); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	pkiCACertCmd.SetOut(&out)
	pkiCACertKey = keyPath
	if err := pkiCACertCmd.RunE(pkiCACertCmd, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("ca-cert printed private key material")
	}
	blk, _ := pem.Decode(out.Bytes())
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatalf("output is not a certificate:\n%s", out.String())
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !c.IsCA {
		t.Fatalf("not a CA certificate: %v (IsCA=%v)", err, c != nil && c.IsCA)
	}
}

func TestPKICACert_BadKeyIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.key")
	_ = os.WriteFile(p, []byte("not a key"), 0o600)
	pkiCACertKey = p
	if err := pkiCACertCmd.RunE(pkiCACertCmd, nil); err == nil {
		t.Fatal("want an error for an unparseable key")
	}
}
