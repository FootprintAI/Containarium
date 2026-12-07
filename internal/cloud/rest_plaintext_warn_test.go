package cloud

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	return &buf
}

// #4051: a plaintext control plane off this host is refused unless the
// enrollment opted into it.
func TestCheckControlPlaneTransport_PlainHTTPOffHost(t *testing.T) {
	const cp = "http://203.0.113.7:8080"
	err := checkControlPlaneTransport(cp, false)
	if err == nil {
		t.Fatal("accepted a plaintext control plane without the opt-out")
	}
	for _, want := range []string{"https://", "--insecure", "insecure: true"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}

	buf := captureLog(t)
	if err := checkControlPlaneTransport(cp, true); err != nil {
		t.Fatalf("opted out: %v", err)
	}
	if out := buf.String(); !strings.Contains(out, "plaintext") {
		t.Errorf("expected a plaintext warning with the opt-out, got %q", out)
	}
}

func TestCheckControlPlaneTransport_Allowed(t *testing.T) {
	for _, cp := range []string{
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"https://cloud.example.com",
		"cloud.example.com:443", // gRPC, not REST: TLS unless Insecure
	} {
		buf := captureLog(t)
		if err := checkControlPlaneTransport(cp, false); err != nil {
			t.Errorf("control plane %q: %v", cp, err)
		}
		if buf.Len() != 0 {
			t.Errorf("control plane %q: unexpected warning %q", cp, buf.String())
		}
	}
}

// Both entry points refuse before the join token or host bearer is sent.
func TestPlaintextControlPlane_StartAndEnrollRefuse(t *testing.T) {
	const cp = "http://203.0.113.7:8080"
	if _, _, err := Enroll(context.Background(), cp, "host-123.secret", false, EnrollOptions{}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("Enroll: err = %v, want a refusal", err)
	}
	c, err := New(&Config{ControlPlane: cp, HostID: "h", Token: "t"}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err == nil {
		c.Stop()
		t.Fatal("Start accepted a plaintext control plane without the opt-out")
	}
}
