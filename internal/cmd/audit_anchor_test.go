//go:build !containarium_client

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/audit"
)

type fakeAuditLog struct {
	entries []audit.AuditEntry
	err     error
}

func (f *fakeAuditLog) Log(_ context.Context, e *audit.AuditEntry) error {
	if f.err != nil {
		return f.err
	}
	f.entries = append(f.entries, *e)
	return nil
}

// anchoredSink returns a sink whose file already holds one anchor.
func anchoredSink(t *testing.T) (*audit.FileSink, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "anchors.jsonl")
	sink, err := audit.NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.PublishRoot(context.Background(), 42, "abc"); err != nil {
		t.Fatalf("seed anchor: %v", err)
	}
	return sink, path
}

func req(sink *audit.FileSink, l anchorEpochLogger) newEpochRequest {
	return newEpochRequest{Sink: sink, Logger: l, Actor: "alice", Reason: "database restored from backup", Confirm: true, IsRoot: true}
}

func TestAnchorNewEpoch_Refusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*newEpochRequest)
		want string
	}{
		{"no confirmation flag", func(r *newEpochRequest) { r.Confirm = false }, "--confirm-new-epoch"},
		{"not root", func(r *newEpochRequest) { r.IsRoot = false }, "root"},
		{"no reason", func(r *newEpochRequest) { r.Reason = "  " }, "reason"},
		{"no actor", func(r *newEpochRequest) { r.Actor = "" }, "actor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink, path := anchoredSink(t)
			before, _ := os.ReadFile(path)
			log := &fakeAuditLog{}
			r := req(sink, log)
			tc.mut(&r)
			err := runAnchorNewEpoch(context.Background(), r, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v; want it to mention %q", err, tc.want)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Error("the anchor file changed on a refused run")
			}
			if len(log.entries) != 0 {
				t.Error("a refused run wrote an audit entry")
			}
			if m, _ := filepath.Glob(path + ".archived-*"); len(m) != 0 {
				t.Errorf("a refused run left an archive: %v", m)
			}
		})
	}
}

func TestAnchorNewEpoch_ArchivesAndRecordsTheActorInTheChain(t *testing.T) {
	sink, path := anchoredSink(t)
	log := &fakeAuditLog{}
	var out bytes.Buffer
	if err := runAnchorNewEpoch(context.Background(), req(sink, log), &out); err != nil {
		t.Fatal(err)
	}
	archives, _ := filepath.Glob(path + ".archived-*")
	if len(archives) != 1 {
		t.Fatalf("archives = %v; want exactly one", archives)
	}
	breaks, err := sink.Breaks()
	if err != nil || len(breaks) != 1 {
		t.Fatalf("breaks = %v, %v", breaks, err)
	}
	if len(log.entries) != 1 {
		t.Fatalf("audit entries = %d; want 1", len(log.entries))
	}
	e := log.entries[0]
	if e.Action != "audit_anchor_new_epoch" || e.Username != "alice" {
		t.Errorf("entry action/user = %q/%q", e.Action, e.Username)
	}
	for _, want := range []string{breaks[0].ArchivedSHA256, archives[0], "database restored from backup"} {
		if !strings.Contains(e.Detail, want) {
			t.Errorf("audit detail %q lacks %q", e.Detail, want)
		}
	}
	if !strings.Contains(out.String(), archives[0]) {
		t.Errorf("output does not name the archive: %q", out.String())
	}
}

func TestAnchorNewEpoch_AuditFailureIsReportedLoudly(t *testing.T) {
	sink, _ := anchoredSink(t)
	log := &fakeAuditLog{err: errors.New("db down")}
	err := runAnchorNewEpoch(context.Background(), req(sink, log), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "db down") || !strings.Contains(err.Error(), "was changed") {
		t.Fatalf("err = %v; want a failure naming the db error and that the file was changed", err)
	}
	if b, _ := sink.Breaks(); len(b) != 1 {
		t.Error("the break should stand: the old file is archived either way")
	}
}
