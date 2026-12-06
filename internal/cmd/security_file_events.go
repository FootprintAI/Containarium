// `containarium security file-events [--container] [--since] [--follow]
// [--json]` — the host-side eBPF file-open telemetry (#3906, #3913): every
// successful open of a sensitive file name (credential and key locations) in
// a tenant box, attributed to the container. CLI-first per the repo
// convention; shares the gateway-stream transport with `exec-events`.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const fileEventsPath = "/v1/security/file-events"

var (
	fileEventsContainer string
	fileEventsSince     string
	fileEventsFollow    bool
	fileEventsJSONOut   bool
)

var securityFileEventsCmd = &cobra.Command{
	Use:   "file-events",
	Short: "Show sensitive-file opens observed in tenant boxes by the host-side eBPF file-open telemetry (#3913)",
	Long: `Show every successful open of a sensitive file name (credential and key
locations such as ~/.ssh/id_rsa or ~/.aws/credentials) that the host-side eBPF
telemetry observed in tenant boxes, attributed to the container: host pid,
uid, the opening command, the access mode, and the file's basename and parent
directory name. Never a full path and never file contents.

This is detection, not enforcement or an audit log: matching is by name, so a
hardlink, a rename or an already-open descriptor is not seen, and opens that
fail before the kernel's file-open hook are not reported.

The daemon keeps only a short in-memory buffer of recent events (they are not
written to the audit log). --since replays that buffer for the window;
--follow keeps the stream open for new events. With neither, the last 5
minutes are printed and the command returns. Admin only. When the telemetry
is not running on the daemon this command fails with the daemon's reason; the
flow rules and exec telemetry keep running either way.`,
	Example: `  # the last five minutes of sensitive opens across all boxes
  containarium security file-events

  # one box, live
  containarium security file-events --container box-a --follow

  # the last hour, machine-readable (one FileOpenEvent JSON per line)
  containarium security file-events --since 1h --json`,
	Args: cobra.NoArgs,
	RunE: runSecurityFileEvents,
}

func runSecurityFileEvents(cmd *cobra.Command, _ []string) error {
	if serverAddr == "" {
		return errServerRequired()
	}
	rawURL, err := buildEventsURL(serverAddr, fileEventsPath, fileEventsContainer, fileEventsSince, fileEventsFollow)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return streamGatewayEvents(ctx, rawURL, cmd.OutOrStdout(), fileEventsJSONOut, func(result json.RawMessage) (string, error) {
		var msg pb.StreamFileOpenEventsResponse
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(result, &msg); err != nil {
			return "", fmt.Errorf("decode file-open event: %w", err)
		}
		if msg.GetEvent() == nil {
			return "", nil
		}
		return formatFileOpenEvent(msg.GetEvent()), nil
	})
}

// formatFileOpenEvent renders one event on one line:
//
//	2026-12-04T05:07:18Z  box-a  pid=4242 uid=1000 cat  read  .ssh/id_rsa
//
// comm, name and parent are tenant-controlled bytes (the tenant has root in
// the box); control characters are escaped so a crafted file name cannot
// rewrite or spoof lines of a --follow terminal. --json passes the raw event
// through.
func formatFileOpenEvent(ev *pb.FileOpenEvent) string {
	at := ""
	if ev.GetAt() != nil {
		at = ev.GetAt().AsTime().UTC().Format(time.RFC3339)
	}
	o := ev.GetOpen()
	access := strings.ToLower(strings.TrimPrefix(o.GetAccess().String(), "FILE_OPEN_ACCESS_"))
	access = strings.ReplaceAll(access, "_", "-")
	return fmt.Sprintf("%s  %s  pid=%d uid=%d %s  %s  %s/%s", at, escapeControl(ev.GetContainer()), o.GetPid(), o.GetUid(),
		escapeControl(o.GetComm()), access, escapeControl(o.GetParent()), escapeControl(o.GetName()))
}

func init() {
	securityFileEventsCmd.Flags().StringVar(&fileEventsContainer, "container", "", "Only this container's opens (default: every watched box)")
	securityFileEventsCmd.Flags().StringVar(&fileEventsSince, "since", "5m", "Replay the daemon's recent-event buffer for this window first (0 = no replay)")
	securityFileEventsCmd.Flags().BoolVar(&fileEventsFollow, "follow", false, "Keep the stream open and print new opens as they happen (Ctrl-C to stop)")
	securityFileEventsCmd.Flags().BoolVar(&fileEventsJSONOut, "json", false, "Print one FileOpenEvent JSON object per line instead of the formatted line")
	securityCmd.AddCommand(securityFileEventsCmd)
}
