//go:build !windows

package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/guardrailhook"
)

// Tests for the places that start a findings flush (#4308): the hook, the
// background trigger, `guardrail chat` and the flush command's own setup.

// Rows left by a failed flush (findings.sending) are retried even when no new
// row arrived, so a pending file alone starts a flusher.
func TestStartBackgroundFlush_OnlyAPendingFileStartsOneFlusher(t *testing.T) {
	got := recordFlushers(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, guardrailhook.SendingFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	startBackgroundFlush(dir)
	if len(*got) != 1 || (*got)[0] != dir {
		t.Errorf("flushers started for %q, want one for %q", *got, dir)
	}
}

// The hook starts a background flush after it has answered. TestMain makes the
// real spawn a no-op, so the test observes the call through startFlusher.
func TestGuardrailHook_StartsABackgroundFlush(t *testing.T) {
	got := recordFlushers(t)
	state := t.TempDir()
	must(t, os.Chmod(state, 0o700)) // the hook refuses a state directory open to others
	if err := os.WriteFile(filepath.Join(state, guardrailhook.SendingFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := serveEngineOnSocket(t)
	if _, stderr, code := runHook(t, hookBashResult, "PostToolUse", "--engine", sock, "--state-dir", state); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(*got) != 1 || (*got)[0] != state {
		t.Errorf("flushers started for %q, want one for the hook's state directory %q", *got, state)
	}
}

// The flush command sets its own PersistentPreRunE: the root's would resolve a
// server and a token from the credentials file, and the flush must take its
// server only from its flag or the environment.
func TestGuardrailFlush_DoesNotRunTheRootCommandsPreRun(t *testing.T) {
	prevExplicit, prevServer, prevToken := explicitServerAddr, serverAddr, authToken
	t.Cleanup(func() { explicitServerAddr, serverAddr, authToken = prevExplicit, prevServer, prevToken })
	const sentinel = "sentinel-not-overwritten"
	explicitServerAddr, serverAddr = sentinel, "other.invalid"
	t.Setenv(guardrailhook.ServerURLEnv, "")
	t.Setenv(guardrailhook.BoxTokenFileEnv, filepath.Join(t.TempDir(), "no-token"))

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SetArgs([]string{"guardrail", "flush", "--state-dir", t.TempDir()})
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		guardrailFlushStateDir = ""
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if explicitServerAddr != sentinel {
		t.Errorf("the root command's pre-run ran for guardrail flush: explicitServerAddr = %q", explicitServerAddr)
	}
}

// findingsServer is a loopback server that accepts the sink's posts and counts
// them. It sets the environment flushFindings reads.
type findingsServer struct {
	posts atomic.Int32
}

func newFindingsServer(t *testing.T) *findingsServer {
	t.Helper()
	const org = "11111111-2222-3333-4444-555555555555"
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	token := enc(`{"alg":"none"}`) + "." + enc(`{"org_id":"`+org+`"}`) + ".sig"
	fs := &findingsServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("Authorization") != "Bearer "+token || !strings.HasSuffix(r.URL.Path, "/guardrail/agent-traffic/findings") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fs.posts.Add(1)
		_, _ = w.Write([]byte(`{"accepted":1,"dropped":0}`))
	}))
	t.Cleanup(srv.Close)
	tokenFile := filepath.Join(t.TempDir(), "box-token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(guardrailhook.ServerURLEnv, srv.URL)
	t.Setenv(guardrailhook.BoxTokenFileEnv, tokenFile)
	return fs
}

// seedChatSpool writes one sendable finding to the chat state directory's
// spool, so a flush has something to post.
func seedChatSpool(t *testing.T, stateDir string) {
	t.Helper()
	must(t, os.MkdirAll(stateDir, 0o700))
	row := `{"sessionId":"s1","event":"GUARDRAIL_HOOK_EVENT_WRAPPER","source":"GUARDRAIL_HOOK_SOURCE_PROMPT",` +
		`"outcome":"GUARDRAIL_HOOK_OUTCOME_REDACTED","kind":"GUARDRAIL_KIND_PII","type":"EMAIL","observedAt":"2026-12-12T01:02:03Z"}` + "\n"
	must(t, os.WriteFile(filepath.Join(stateDir, guardrailhook.SpoolFileName), []byte(row), 0o600))
}

// runChatOnce runs `guardrail chat` with piped stdin through runGuardrailChat
// and returns its stderr.
func runChatOnce(t *testing.T, stateDir, stdin string) string {
	t.Helper()
	prevEngine, prevClaude, prevSession, prevState := guardrailChatEngine, guardrailChatClaude, guardrailChatSession, guardrailChatStateDir
	t.Cleanup(func() {
		guardrailChatEngine, guardrailChatClaude, guardrailChatSession, guardrailChatStateDir = prevEngine, prevClaude, prevSession, prevState
	})
	guardrailChatEngine, guardrailChatClaude, guardrailChatSession, guardrailChatStateDir = serveEngineOnSocket(t), "/nonexistent/claude", "", stateDir
	var errb bytes.Buffer
	c := &cobra.Command{}
	c.SetContext(context.Background())
	c.SetIn(strings.NewReader(stdin))
	c.SetOut(io.Discard)
	c.SetErr(&errb)
	if err := runGuardrailChat(c, nil); err != nil {
		t.Logf("runGuardrailChat: %v", err)
	}
	return errb.String()
}

// A chat session that ends without a turn still sends what its spool holds:
// the flush is deferred in runGuardrailChat.
func TestGuardrailChat_FlushesTheSpoolWhenTheSessionEnds(t *testing.T) {
	fs := newFindingsServer(t)
	stateDir := filepath.Join(privateStateHome(t), "chat")
	seedChatSpool(t, stateDir)
	stderr := runChatOnce(t, stateDir, "")
	if fs.posts.Load() != 1 || !strings.Contains(stderr, "1 finding(s) sent to the server") {
		t.Errorf("posts = %d, stderr %q; want one post and the sent notice", fs.posts.Load(), stderr)
	}
}

// A one-shot refusal exits the process, which skips a deferred call, so
// chatFinish runs the flush before it exits (status 3).
func TestGuardrailChat_ARefusedOneShotFlushesBeforeExiting(t *testing.T) {
	fs := newFindingsServer(t)
	stateDir := filepath.Join(privateStateHome(t), "chat")
	seedChatSpool(t, stateDir)
	var postsAtExit int32 = -1
	var exitCode int
	prev := guardrailChatExit
	guardrailChatExit = func(code int) { exitCode, postsAtExit = code, fs.posts.Load() }
	t.Cleanup(func() { guardrailChatExit = prev })
	runChatOnce(t, stateDir, "key "+hookSynthKey)
	if exitCode != 3 {
		t.Fatalf("exit status %d, want 3 for a refused prompt", exitCode)
	}
	if postsAtExit != 1 {
		t.Errorf("posts at the time of exit = %d, want 1: the flush must run before the process exits", postsAtExit)
	}
}

// chatFinish runs beforeExit, then exits, for a refusal, and does neither for
// any other outcome.
func TestChatFinish_RunsBeforeExitOnlyForARefusal(t *testing.T) {
	var order []string
	prev := guardrailChatExit
	guardrailChatExit = func(int) { order = append(order, "exit") }
	t.Cleanup(func() { guardrailChatExit = prev })
	before := func() { order = append(order, "before") }

	refusal := &chatRefusedError{}
	if err := chatFinish(refusal, &cobra.Command{}, io.Discard, before); err != nil {
		t.Fatalf("a refusal returns nil after exiting: %v", err)
	}
	if strings.Join(order, ",") != "before,exit" {
		t.Errorf("order = %v, want before then exit", order)
	}
	order = nil
	other := errors.New("claude failed")
	if err := chatFinish(other, &cobra.Command{}, io.Discard, before); !errors.Is(err, other) || len(order) != 0 {
		t.Errorf("other error: returned %v, calls %v; want the error back and no calls", err, order)
	}
	if err := chatFinish(nil, &cobra.Command{}, io.Discard, before); err != nil || len(order) != 0 {
		t.Errorf("no error: returned %v, calls %v", err, order)
	}
}
