package backup

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
)

// #4162: removing the staged dump from the box is best effort — the backup
// or restore already succeeded — but a failure leaves a dump behind in the
// box, so it is logged rather than discarded.
func TestStagedDumpCleanupFailureIsLogged(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	ops := newFakeOps([]byte("PGDMP-archive"))
	ops.removeErr = errors.New("command exited with code 1")
	m := newTestManager(t, ops)

	rec, err := m.Create(CreateOptions{
		Username:      "alice",
		ContainerName: "alice-container",
		Conn:          PgConn{Database: "app"},
		Destination:   DestLocal,
	})
	if err != nil {
		t.Fatalf("Create: a failed cleanup must not fail the backup; got %v", err)
	}
	if err := m.Restore(RestoreOptions{ID: rec.ID, ContainerName: "alice-container"}); err != nil {
		t.Fatalf("Restore: a failed cleanup must not fail the restore; got %v", err)
	}

	got := logs.String()
	if n := strings.Count(got, "command exited with code 1"); n != 2 {
		t.Errorf("want the backup's and the restore's cleanup failure logged (2), got %d; log = %q", n, got)
	}
	if !strings.Contains(got, "alice-container") {
		t.Errorf("log does not name the box; log = %q", got)
	}
}
