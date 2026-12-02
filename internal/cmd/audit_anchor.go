//go:build !containarium_client

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/audit"
)

// auditAnchorNewEpochAction is the audit_logs action a new anchor epoch is
// recorded under, so `audit query --action audit_anchor_new_epoch` lists every
// time the anchor was deliberately broken.
const auditAnchorNewEpochAction = "audit_anchor_new_epoch"

var (
	auditAnchorNewEpochReason  string
	auditAnchorNewEpochConfirm bool
)

var auditAnchorCmd = &cobra.Command{
	Use:   "anchor",
	Short: "Manage the audit anchor file",
}

var auditAnchorNewEpochCmd = &cobra.Command{
	Use:   "new-epoch",
	Short: "Start a new anchor epoch after the audit database was recreated or restored",
	Long: `Recovery for an audit anchor that refuses to publish because the audit
chain is behind it (the database was recreated, or restored from an older
backup). The refusal exists to defeat rollback, so this is a recorded break,
not a reset:

  * the old anchor file is archived beside the live one (<path>.archived-<time>,
    mode 0600) and never deleted; its sha256 is recorded;
  * the new anchor file starts with a break record naming the archive, its
    sha256, the last anchor it held, who ran this and why;
  * who ran it and why is also written to the audit chain
    (action ` + auditAnchorNewEpochAction + `).

It must run as root, needs --reason, and does nothing without
--confirm-new-epoch. Stop the daemon first or run it while it is refusing to
anchor; a publish that lands mid-way aborts the break and changes nothing.

An unexplained drop in the anchor still fails 'audit verify-anchor'. Do not
use this to hide one: the break record, the archive and the audit entry all
stay as evidence.`,
	Example: `  sudo containarium audit anchor new-epoch \
      --reason "audit database restored from the 2026-11-30 backup" \
      --confirm-new-epoch`,
	Args: cobra.NoArgs,
	RunE: runAuditAnchorNewEpoch,
}

func init() {
	auditCmd.AddCommand(auditAnchorCmd)
	auditAnchorCmd.AddCommand(auditAnchorNewEpochCmd)
	auditAnchorNewEpochCmd.Flags().StringVar(&auditAnchorPath, "anchor-path", "",
		"Path to the anchor file (default: $CONTAINARIUM_AUDIT_ANCHOR_PATH, or the daemon's own default)")
	auditAnchorNewEpochCmd.Flags().StringVar(&auditAnchorNewEpochReason, "reason", "",
		"Why the anchor is being broken (required; recorded in the break record and the audit chain)")
	auditAnchorNewEpochCmd.Flags().BoolVar(&auditAnchorNewEpochConfirm, "confirm-new-epoch", false,
		"Confirm you want to archive the current anchor file and start a new epoch (required)")
}

// anchorEpochLogger is the slice of the audit store the command writes to.
type anchorEpochLogger interface {
	Log(ctx context.Context, entry *audit.AuditEntry) error
}

type newEpochRequest struct {
	Sink    *audit.FileSink
	Logger  anchorEpochLogger
	Actor   string
	Reason  string
	Confirm bool
	IsRoot  bool
}

// validate runs every refusal that needs neither the anchor file nor the
// database, so a missing flag is reported as that and not as a connection error.
func (req newEpochRequest) validate() error {
	if !req.Confirm {
		return errors.New("refusing to start a new anchor epoch without --confirm-new-epoch: this archives the current anchor file and restarts rollback protection from the next anchor")
	}
	if !req.IsRoot {
		return errors.New("a new anchor epoch must be started by root: re-run with sudo")
	}
	if strings.TrimSpace(req.Actor) == "" {
		return errors.New("cannot tell who is running this: no actor could be determined")
	}
	if strings.TrimSpace(req.Reason) == "" {
		return errors.New("--reason is required: say why the anchor is being broken")
	}
	return nil
}

// runAnchorNewEpoch is the command's testable core. Every refusal happens
// before the anchor file is touched. The audit entry is written after the
// break, because an entry for a break that then failed would be a false record;
// if the write fails the error says the file was changed, and the break record
// in the file still names the actor.
func runAnchorNewEpoch(ctx context.Context, req newEpochRequest, out io.Writer) error {
	if err := req.validate(); err != nil {
		return err
	}

	b, err := req.Sink.NewEpoch(audit.EpochOptions{Actor: req.Actor, Reason: req.Reason})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Archived the old anchor file to %s\n  sha256 %s\n  last anchor: checkpoint %d\n", b.ArchivedTo, b.ArchivedSHA256, b.LastCheckpoint)

	entry := &audit.AuditEntry{
		Username:     req.Actor,
		Action:       auditAnchorNewEpochAction,
		ResourceType: "audit_anchor",
		ResourceID:   b.ArchivedTo,
		Detail: fmt.Sprintf("reason=%q archived_to=%s archived_sha256=%s last_checkpoint=%d last_root=%s",
			b.Reason, b.ArchivedTo, b.ArchivedSHA256, b.LastCheckpoint, b.LastRoot),
	}
	if err := req.Logger.Log(ctx, entry); err != nil {
		return fmt.Errorf("the anchor file was changed (old file archived to %s, sha256 %s) but recording it in the audit chain failed: %w; the break record in the anchor file names %s as the actor",
			b.ArchivedTo, b.ArchivedSHA256, err, b.Actor)
	}
	fmt.Fprintln(out, "Recorded in the audit chain. The next anchoring tick starts the new epoch.")
	return nil
}

// invokingActor names who is running the command: the user behind sudo when
// there is one, since "root" says nothing about who decided.
func invokingActor() string {
	if u := strings.TrimSpace(os.Getenv("SUDO_USER")); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

func runAuditAnchorNewEpoch(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	path := auditAnchorPath
	if path == "" {
		path = os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_PATH")
	}
	if path == "" {
		path = defaultAuditAnchorPath
	}
	req := newEpochRequest{
		Actor:   invokingActor(),
		Reason:  auditAnchorNewEpochReason,
		Confirm: auditAnchorNewEpochConfirm,
		IsRoot:  os.Geteuid() == 0,
	}
	if err := req.validate(); err != nil {
		return err
	}
	sink, err := audit.NewFileSink(path)
	if err != nil {
		return fmt.Errorf("open anchor sink %q: %w", path, err)
	}
	req.Sink = sink
	store, cleanup, err := openAuditStore(ctx)
	if err != nil {
		return err
	}
	defer cleanup()
	req.Logger = store
	return runAnchorNewEpoch(ctx, req, cmd.OutOrStdout())
}

// reportAnchorBreaks prints every recorded epoch break in the anchor file, as a
// break and not as tampering, and fails when a break's archive is missing,
// changed, or does not end where the break says. A drop in the anchor with no
// break record is not touched here: the chain check still fails it.
func reportAnchorBreaks(sink *audit.FileSink, out, errOut io.Writer) error {
	checks, err := sink.VerifyBreaks()
	if err != nil {
		return fmt.Errorf("check anchor epoch breaks: %w", err)
	}
	var bad int
	for _, c := range checks {
		b := c.Break
		fmt.Fprintf(out, "\n  ⚠ Anchor epoch break recorded %s by %s: %q\n", b.At, b.Actor, b.Reason)
		fmt.Fprintf(out, "    The earlier anchors (last: checkpoint %d) are archived at %s (sha256 %s).\n", b.LastCheckpoint, b.ArchivedTo, b.ArchivedSHA256)
		if c.Problem != "" {
			bad++
			fmt.Fprintf(errOut, "  ✗ %s\n", c.Problem)
		} else {
			fmt.Fprintln(out, "    Archive present and unchanged. This is a recorded break, not tampering.")
		}
	}
	if len(checks) > 0 {
		fmt.Fprintln(out)
	}
	if bad > 0 {
		return fmt.Errorf("%d anchor epoch break(s) are not backed by their archive", bad)
	}
	return nil
}

// printSealedEpochReport prints the check of the epochs before the current one
// against one external copy (kind is "bucket" or "timestamp token"). Failures
// fail the run; warnings do not.
func printSealedEpochReport(out, errOut io.Writer, kind string, r audit.SealedEpochReport) error {
	if r.Epochs == 0 {
		return nil
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(out, "  ⚠ %s copy, epoch %d: %s\n", kind, w.Epoch, w.Detail)
	}
	if r.OK() {
		fmt.Fprintf(out, "  ✓ %d earlier epoch(s) match their archives in the %s copy (not compared with the database, which was reset)\n\n", r.Epochs, kind)
		return nil
	}
	for _, f := range r.Failures {
		if f.Checkpoint != 0 {
			fmt.Fprintf(errOut, "  ✗ %s copy, epoch %d, checkpoint %d: %s\n", kind, f.Epoch, f.Checkpoint, f.Detail)
		} else {
			fmt.Fprintf(errOut, "  ✗ %s copy, epoch %d: %s\n", kind, f.Epoch, f.Detail)
		}
	}
	return fmt.Errorf("%d earlier-epoch finding(s) in the %s copy", len(r.Failures), kind)
}
