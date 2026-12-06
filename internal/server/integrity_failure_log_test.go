//go:build !containarium_client

package server

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
)

// A measurement that cannot be produced is logged loudly once, not on every
// heartbeat (#3970). A different reason is a new fact and is logged again; a
// recovery is announced once so the operator sees the failure end.
func TestIntegrityFailureLogger_LogsOncePerReason(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	var l integrityFailureLogger
	boom := errors.New("network-policy object \"embedded\" selects the embedded BPF object but this build has none")
	for i := 0; i < 5; i++ {
		l.failed(boom)
	}
	if n := strings.Count(buf.String(), "cannot measure"); n != 1 {
		t.Fatalf("same failure logged %d times over 5 heartbeats, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), boom.Error()) {
		t.Fatalf("log must carry the reason:\n%s", buf.String())
	}

	l.failed(errors.New("a different reason"))
	if n := strings.Count(buf.String(), "cannot measure"); n != 2 {
		t.Fatalf("a changed reason must be logged again, got %d lines", n)
	}

	buf.Reset()
	l.succeeded()
	l.succeeded()
	if n := strings.Count(buf.String(), "recovered"); n != 1 {
		t.Fatalf("recovery logged %d times, want 1:\n%s", n, buf.String())
	}

	// After recovery the same failure is news again.
	buf.Reset()
	l.failed(boom)
	if !strings.Contains(buf.String(), "cannot measure") {
		t.Fatalf("failure after recovery must be logged:\n%s", buf.String())
	}
}
