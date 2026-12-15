package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/guardrailhook"
)

// `containarium guardrail flush` (#4260): the findings sink. It reads the
// hook's findings spool and posts what the server can store to the server's
// report endpoint, with the box's own token (never a new credential).

var guardrailFlushCmd = &cobra.Command{
	Use:   "flush",
	Short: "Send the guardrail findings spool to the server",
	Long: `Post the findings the guardrail hook and 'guardrail chat' wrote to their
local spool to the server, so the organisation's owner can see them.

It uses the token this box already holds: the file named by
CONTAINARIUM_JWT_TOKEN_FILE, or ~/.config/containarium/box-token. A user who
cannot read a token reports nothing and nothing is lost: the spool stays as it
is. A finding carries its kind, type, outcome and a short redacted excerpt,
never a flagged value, and a blocked prompt carries no excerpt. Rows the server
has no type for (coverage rows, a tool's input) are counted and not sent.

A row the server could not store (a kind the proto does not define, or a
type, tool name, session or agent id over 256 characters) is not sent: it is
moved to findings.rejected in the state directory. So is a batch the server
refuses for good (a 4xx such as an invalid request or a token it will not
take), and the later batches are still sent (exit status 1). The file is
capped at 1 MiB. When it is full, a refused batch stays for the next flush
and an invalid row, which can never be sent, is dropped and counted; either
way the flush fails (exit status 1). To send quarantined rows again (after
the token is renewed, say), append the file to the spool and remove it, in
the state directory:
  cat findings.rejected >> findings.jsonl && rm findings.rejected
A failure that may pass (the network, a 5xx, a 408, 425 or 429) keeps the
unsent rows for the next flush (exit status 1). Only one flush runs at a time:
without --wait, a flush that finds another running reports it and sends
nothing; with --wait, it waits up to that long for the other to end and then
sends what is left. A daemon-started run flushes this way when it ends, before
its token file is removed. The last failure is written to flush.error in the state
directory, since the hook discards a background flush's output; a clean flush
removes it.`,
	Args:              cobra.NoArgs,
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE:              runGuardrailFlush,
}

var (
	guardrailFlushServer   string
	guardrailFlushToken    string
	guardrailFlushStateDir string
	guardrailFlushWait     time.Duration
)

func init() {
	guardrailCmd.AddCommand(guardrailFlushCmd)
	f := guardrailFlushCmd.Flags()
	f.StringVar(&guardrailFlushServer, "server", "", "The server's URL (default CONTAINARIUM_SERVER_URL; https only, except a loopback address)")
	f.StringVar(&guardrailFlushToken, "token-file", "", "The box or run token file (default CONTAINARIUM_JWT_TOKEN_FILE, else ~/.config/containarium/box-token)")
	f.StringVar(&guardrailFlushStateDir, "state-dir", "", "The hook's state directory (default as for 'guardrail hook')")
	f.DurationVar(&guardrailFlushWait, "wait", 0, "When another flush is running, wait up to this long for it to end, then flush (default: do not wait)")
}

func runGuardrailFlush(cmd *cobra.Command, _ []string) error {
	res, err := flushFindings(cmd.Context(), guardrailFlushStateDir, guardrailFlushServer, guardrailFlushToken, guardrailFlushWait)
	describeFlush(cmd.ErrOrStderr(), res, err)
	return err
}

// flushFindings runs one flush with the box's configuration. When another
// flush holds the lock it tries again every flushBusyRetry for up to wait, so
// a run's end flush (#4310) also sends the rows that arrived after the running
// flush took the spool; wait 0 reports the busy lock at once.
func flushFindings(ctx context.Context, stateDir, server, tokenFile string, wait time.Duration) (guardrailhook.SinkResult, error) {
	// The server comes from the flag or CONTAINARIUM_SERVER_URL only, never
	// from a login's default server: the box token must go to the control plane
	// the box belongs to, not to whichever server a user last logged in to.
	cfg := guardrailhook.SinkConfig{StateDir: stateDir, ServerURL: server, TokenFile: tokenFile}
	deadline := time.Now().Add(wait)
	for {
		res, err := flushOnce(ctx, cfg)
		if !res.Busy || err != nil || wait <= 0 {
			return res, err
		}
		left := time.Until(deadline)
		if left <= 0 {
			return res, err
		}
		select {
		case <-ctx.Done():
			return res, nil
		case <-time.After(min(flushBusyRetry, left)):
		}
	}
}

// flushBusyRetry is how often a waiting flush tries the lock again.
const flushBusyRetry = 100 * time.Millisecond

// flushOnce is one flush attempt, bounded by its own deadline.
func flushOnce(ctx context.Context, cfg guardrailhook.SinkConfig) (guardrailhook.SinkResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return guardrailhook.Flush(ctx, cfg)
}

// describeFlush prints the flush's summary. The last-error file is named only
// when the flush failed and wrote it: a clean flush removes it, and a flush
// that failed before it could write it has nothing there.
func describeFlush(w io.Writer, r guardrailhook.SinkResult, err error) {
	switch {
	case r.Skipped:
		fmt.Fprintln(w, "guardrail flush: nothing sent: no server or no readable box token for this user; the spool is unchanged")
	case r.Busy:
		fmt.Fprintln(w, "guardrail flush: another flush is running")
	default:
		fmt.Fprintf(w, "guardrail flush: %d sent, %d not sendable, %d refused (organisation does not enforce)\n", r.Sent, r.Dropped, r.Refused)
		if r.Quarantined > 0 {
			fmt.Fprintf(w, "guardrail flush: %d quarantined in %s (invalid, or rejected by the server)\n",
				r.Quarantined, guardrailhook.RejectedFileName)
		}
		if err != nil && r.ErrorRecorded {
			fmt.Fprintf(w, "guardrail flush: the error is also in %s in the state directory\n", guardrailhook.FlushErrorFileName)
		}
	}
}

// flushStampFile records when the hook last started a background flush.
const flushStampFile = "flush.started"

// startFlusher is the spawn startBackgroundFlush uses. It is a variable so
// tests can replace it: under `go test`, os.Executable is the test binary.
var startFlusher = spawnFlusher

// startBackgroundFlush starts one detached `guardrail flush` when the spool
// holds rows, at most once a minute, and never waits for it: the agent's turn
// must not slow down or fail because of reporting. Any failure to start one
// is ignored; the rows stay in the spool for the next try.
func startBackgroundFlush(stateDir string) {
	spool := filepath.Join(stateDir, guardrailhook.SpoolFileName)
	// Rows left by a failed flush count: they are retried even when no new row came.
	pending := filepath.Join(stateDir, guardrailhook.SendingFileName)
	if _, perr := os.Stat(pending); perr != nil {
		if info, err := os.Stat(spool); err != nil || info.Size() == 0 {
			return
		}
	}
	stamp := filepath.Join(stateDir, flushStampFile)
	if info, err := os.Stat(stamp); err == nil && time.Since(info.ModTime()) < time.Minute {
		return
	}
	if err := os.WriteFile(stamp, nil, 0o600); err != nil {
		return
	}
	startFlusher(stateDir)
}

// spawnFlusher runs `<this binary> guardrail flush` detached and does not wait.
func spawnFlusher(stateDir string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	c := exec.Command(exe, "guardrail", "flush", "--state-dir", stateDir) // #nosec G204 -- this binary, with a fixed subcommand and the hook's own state directory
	detachProcess(c)
	if err := c.Start(); err != nil {
		return
	}
	_ = c.Process.Release()
}
