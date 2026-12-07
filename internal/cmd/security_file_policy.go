// `containarium security file-policy get|set|clear|events` — which paths a box
// may not open or execute, and which executables are excepted (#4006, design
// #4002). CLI-first per the repo convention: the platform MCP tools wrap the same
// internal/filepolicy functions and the same REST routes. Talks to the
// grpc-gateway routes with the generated protobuf types (protojson), so the mode
// and the operation are parsed to enums and never sent as free text.
//
// Refusal needs two opt-ins: the box policy is `enforce` AND the daemon runs with
// CONTAINARIUM_FILE_POLICY_ENFORCE=1. Without both, matches are only recorded.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/filepolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const filePolicyPath = "/v1/security/file-policy"

var securityFilePolicyCmd = &cobra.Command{
	Use:   "file-policy",
	Short: "Which paths a box may not open or execute, with per-path allowed programs (#4002)",
	Long: `A box's file policy lists paths by inode (so a hardlink or rename of a listed
file is still matched) and the programs allowed to touch each one anyway. It is
stored per backend (the default) with an optional per-container override;
the effective policy is override -> default -> built-in {log-only, no entries}.

Refusal needs two opt-ins: the policy mode is "enforce" AND the daemon runs with
CONTAINARIUM_FILE_POLICY_ENFORCE=1. Otherwise matches are only recorded.`,
}

func newFilePolicyGetCmd() *cobra.Command {
	var container string
	var jsonOut bool
	c := &cobra.Command{
		Use:   "get",
		Short: "Show the stored file policy and the effective policy a box gets",
		Long: `Without --container, shows the backend default. With --container, shows that
container's override (if any) and the effective policy after override -> default
-> built-in.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if serverAddr == "" {
				return errServerRequired()
			}
			u := strings.TrimSuffix(serverAddr, "/") + filePolicyPath
			if container != "" {
				u += "?" + url.Values{"container": {container}}.Encode()
			}
			var out pb.GetFilePolicyResponse
			if err := policyRoundTrip(http.MethodGet, u, nil, &out); err != nil {
				return err
			}
			if jsonOut {
				b, err := protojson.MarshalOptions{Multiline: true}.Marshal(&out)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return err
			}
			filepolicy.RenderPolicy(cmd.OutOrStdout(), container, &out)
			return nil
		},
	}
	c.Flags().StringVar(&container, "container", "", "Read this container's override instead of the backend default")
	c.Flags().BoolVar(&jsonOut, "json", false, "Output raw JSON")
	return c
}

func newFilePolicySetCmd() *cobra.Command {
	var in filepolicy.SetInput
	c := &cobra.Command{
		Use:   "set",
		Short: "Set the backend default or a container's file policy (admin)",
		Long: `Replaces the policy at one level wholesale: name ALL the entries you want.

  containarium security file-policy set --mode log-only --entry open:/home/dev/.ssh/id_ed25519
  containarium security file-policy set --mode enforce \
      --entry open:/home/dev/.ssh/id_ed25519=/usr/bin/ssh,/usr/bin/git \
      --entry exec:/usr/bin/nc --container box-1

An entry is OP:PATH or OP:PATH=EXE[,EXE...]. OP is open or exec; the programs
after = may touch the path despite the listing, matched by the program's own
inode, never by name. A file listed for exec only stays readable. Paths are
absolute and clean. Omitting --mode inherits the backend default's mode (an
unset mode never enforces).

--exec-allow turns the box into an allow-list box: it can execute, or load as
code, only the named files, their ELF loader and shared libraries, and cannot
write to any of them. A copy of a listed program is refused. Each file is pinned
by the SHA-256 it has in the running box now, unless you give one; after a
package upgrade, set the policy again. Libraries a program loads at run time
(dlopen) must be named. Try --mode log-only first and watch "events". It does
not stop an allowed interpreter or shell from running a script.

  containarium security file-policy set --mode log-only --container box-1 \
      --exec-allow /usr/bin/python3 --exec-allow /usr/bin/dash`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if serverAddr == "" {
				return errServerRequired()
			}
			req, err := filepolicy.BuildSetRequest(in)
			if err != nil {
				return err
			}
			var out pb.SetFilePolicyResponse
			if err := policyRoundTrip(http.MethodPut, strings.TrimSuffix(serverAddr, "/")+filePolicyPath, req, &out); err != nil {
				return err
			}
			filepolicy.RenderSet(cmd.OutOrStdout(), in.Container, false, &out)
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&in.Mode, "mode", "", "log-only (record matches) or enforce (refuse them; also needs the daemon switch)")
	f.StringArrayVar(&in.Entries, "entry", nil, "OP:PATH[=EXE,EXE] (repeatable): open or exec a path, with programs allowed to touch it")
	f.StringVar(&in.Container, "container", "", "Write this container's override instead of the backend default")
	f.StringArrayVar(&in.ExecAllow, "exec-allow", nil, "PATH[=SHA256] (repeatable, needs --container): the box may run only these programs and their libraries")
	return c
}

func newFilePolicyClearCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "clear <container>",
		Short: "Remove a container's file-policy override so it inherits the backend default (admin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if serverAddr == "" {
				return errServerRequired()
			}
			req, err := filepolicy.BuildSetRequest(filepolicy.SetInput{Container: args[0], ClearOverride: true})
			if err != nil {
				return err
			}
			var out pb.SetFilePolicyResponse
			if err := policyRoundTrip(http.MethodPut, strings.TrimSuffix(serverAddr, "/")+filePolicyPath, req, &out); err != nil {
				return err
			}
			filepolicy.RenderSet(cmd.OutOrStdout(), args[0], true, &out)
			return nil
		},
	}
}

// filePolicyEventsURL builds the events URL. The request's `since` is a
// google.protobuf.Timestamp, so a window like 5m is sent as the RFC 3339 time
// that far back (the sibling event streams take a Duration instead).
func filePolicyEventsURL(server, container, since string, follow bool) (string, error) {
	q := url.Values{}
	if container != "" {
		q.Set("container", container)
	}
	if since != "" {
		d, err := time.ParseDuration(since)
		if err != nil || d < 0 {
			return "", fmt.Errorf("invalid --since %q: want a duration such as 5m or 1h (0 for no replay)", since)
		}
		if d > 0 {
			q.Set("since", time.Now().Add(-d).UTC().Format(time.RFC3339Nano))
		}
	}
	if follow {
		q.Set("follow", "true")
	}
	rawURL := strings.TrimSuffix(server, "/") + filePolicyPath + "/events"
	if enc := q.Encode(); enc != "" {
		rawURL += "?" + enc
	}
	return rawURL, nil
}

func newFilePolicyEventsCmd() *cobra.Command {
	var container, since string
	var follow, jsonOut bool
	c := &cobra.Command{
		Use:   "events",
		Short: "Show operations that matched a box's file policy (logged or refused)",
		Long: `Streams matches of the file policy: the box, whether the operation was only
LOGGED or DENIED, the operation, the listed path, and the caller's pid and
command. The daemon keeps a short in-memory buffer (events are not written to
the audit log); --since replays it and --follow keeps the stream open. Admin only.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if serverAddr == "" {
				return errServerRequired()
			}
			rawURL, err := filePolicyEventsURL(serverAddr, container, since, follow)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			return streamGatewayEvents(ctx, rawURL, cmd.OutOrStdout(), jsonOut, func(result json.RawMessage) (string, error) {
				var msg pb.StreamFilePolicyEventsResponse
				if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(result, &msg); err != nil {
					return "", fmt.Errorf("decode file-policy event: %w", err)
				}
				if msg.GetEvent() == nil {
					return "", nil
				}
				return filepolicy.RenderEvent(msg.GetEvent()), nil
			})
		},
	}
	f := c.Flags()
	f.StringVar(&container, "container", "", "Only this container's events (default: every box)")
	f.StringVar(&since, "since", "5m", "Replay the daemon's recent-event buffer for this window first (0 = no replay)")
	f.BoolVar(&follow, "follow", false, "Keep the stream open and print new events (Ctrl-C to stop)")
	f.BoolVar(&jsonOut, "json", false, "Print one FilePolicyEvent JSON object per line")
	return c
}

func init() {
	securityFilePolicyCmd.AddCommand(newFilePolicyGetCmd(), newFilePolicySetCmd(), newFilePolicyClearCmd(), newFilePolicyEventsCmd())
	securityCmd.AddCommand(securityFilePolicyCmd)
}
