//go:build !windows

package cmd

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardrailhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// waitFlushFixture is a state directory holding one finding, a token file and
// a server that counts the findings requests it accepts.
type waitFlushFixture struct {
	stateDir, tokenFile, server string
	posts                       *atomic.Int32
}

func newWaitFlushFixture(t *testing.T) waitFlushFixture {
	t.Helper()
	t.Setenv(guardrailhook.ServerURLEnv, "")
	t.Setenv(guardrailhook.BoxTokenFileEnv, "")
	const org = "11111111-2222-3333-4444-555555555555"
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	token := enc(`{"alg":"none"}`) + "." + enc(`{"org_id":"`+org+`"}`) + ".sig"

	f := waitFlushFixture{stateDir: t.TempDir(), tokenFile: filepath.Join(t.TempDir(), "run.token"), posts: &atomic.Int32{}}
	if err := os.Chmod(f.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.posts.Add(1)
		_, _ = w.Write([]byte(`{"accepted":1,"dropped":0}`))
	}))
	t.Cleanup(srv.Close)
	f.server = srv.URL

	row, err := protojson.Marshal(&pb.GuardrailHookRecord{
		SessionId:  "s1",
		Event:      pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE,
		Source:     pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
		Outcome:    pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED,
		Kind:       pb.GuardrailKind_GUARDRAIL_KIND_SECRET,
		Type:       "API_KEY",
		ObservedAt: timestamppb.New(time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.stateDir, guardrailhook.SpoolFileName), append(row, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// holdFlushLockFor holds the flush lock in dir, as a background flush that is
// still running does, and releases it after d.
func holdFlushLockFor(t *testing.T, dir string, d time.Duration) {
	t.Helper()
	lf, err := os.OpenFile(filepath.Join(dir, "flush.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(d)
		_ = lf.Close()
	}()
	t.Cleanup(func() { <-released })
}

// A run's end flush (#4310) must not lose a finding to a background flush
// that is still running: with --wait it waits for that flush to end and then
// sends what is left. Without it, a busy lock is reported and nothing waits.
func TestFlushFindings_WaitsForARunningFlush(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hold      time.Duration
		wait      time.Duration
		wantSent  int
		wantBusy  bool
		wantPosts int32
	}{
		{name: "no wait: busy, nothing sent", hold: 2 * time.Second, wait: 0, wantBusy: true},
		{name: "short wait observes a lock released in time: sent", hold: 20 * time.Millisecond, wait: 90 * time.Millisecond, wantSent: 1, wantPosts: 1},
		{name: "wait uses the last partial retry interval: sent", hold: 120 * time.Millisecond, wait: 180 * time.Millisecond, wantSent: 1, wantPosts: 1},
		{name: "wait outlasts the running flush: sent", hold: 300 * time.Millisecond, wait: 5 * time.Second, wantSent: 1, wantPosts: 1},
		{name: "wait shorter than the running flush: busy", hold: 2 * time.Second, wait: 200 * time.Millisecond, wantBusy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWaitFlushFixture(t)
			holdFlushLockFor(t, f.stateDir, tc.hold)
			res, err := flushFindings(context.Background(), f.stateDir, f.server, f.tokenFile, tc.wait)
			if err != nil {
				t.Fatalf("flushFindings: %v", err)
			}
			if res.Busy != tc.wantBusy || res.Sent != tc.wantSent || f.posts.Load() != tc.wantPosts {
				t.Errorf("got %+v posts=%d, want busy=%v sent=%d posts=%d",
					res, f.posts.Load(), tc.wantBusy, tc.wantSent, tc.wantPosts)
			}
		})
	}
}
