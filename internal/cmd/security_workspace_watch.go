// `containarium security workspace-watch get|set|off <container>` — record
// every open under a path prefix in a box as trace records (#4377). CLI-first:
// the platform MCP tools wrap the same internal/workspacewatch functions and
// the same REST routes.
package cmd

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/workspacewatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var securityWorkspaceWatchCmd = &cobra.Command{
	Use:   "workspace-watch",
	Short: "Record every open under a path prefix in a box (#4377)",
	Long: `While a box's workspace watch is on, opens under its prefix
(default /workspace) are stored as trace records: path, access mode (opened for
reading, for writing, or both), process and file identity. File contents are
never recorded, and an open does not show that data was read or written.
Repeated opens of a file by one process are merged into one record with a
count. Record only: nothing is refused.

The switch is kept in the daemon's database, so it survives a restart, and it
takes effect on the daemon's next reconcile pass. A daemon without a database
cannot record, and refuses the switch.`,
}

func workspaceWatchURL(container string) string {
	return strings.TrimSuffix(serverAddr, "/") + workspacewatch.Path(container)
}

func newWorkspaceWatchGetCmd() *cobra.Command {
	var jsonOut bool
	c := &cobra.Command{
		Use:   "get <container>",
		Short: "Show whether a box's workspace watch is on, and its prefix",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if serverAddr == "" {
				return errServerRequired()
			}
			var out pb.GetWorkspaceWatchResponse
			if err := policyRoundTrip(http.MethodGet, workspaceWatchURL(args[0]), nil, &out); err != nil {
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
			workspacewatch.Render(cmd.OutOrStdout(), args[0], out.GetWatch())
			workspacewatch.RenderFileIdentity(cmd.OutOrStdout(), out.GetFileIdentity())
			return nil
		},
	}
	c.Flags().BoolVar(&jsonOut, "json", false, "Output raw JSON")
	return c
}

// runWorkspaceWatchSet sends one set request and prints the stored watch.
func runWorkspaceWatchSet(cmd *cobra.Command, in workspacewatch.SetInput) error {
	if serverAddr == "" {
		return errServerRequired()
	}
	req, err := workspacewatch.BuildSetRequest(in)
	if err != nil {
		return err
	}
	var out pb.SetWorkspaceWatchResponse
	// The route takes the container from the path and the watch as the body.
	if err := policyRoundTrip(http.MethodPut, workspaceWatchURL(req.GetContainer()), req.GetWatch(), &out); err != nil {
		return err
	}
	workspacewatch.Render(cmd.OutOrStdout(), req.GetContainer(), out.GetWatch())
	return nil
}

func newWorkspaceWatchSetCmd() *cobra.Command {
	var prefix string
	c := &cobra.Command{
		Use:   "set <container>",
		Short: "Turn a box's workspace watch on (admin)",
		Long: `Turns the watch on, or changes its prefix:

  containarium security workspace-watch set box-1
  containarium security workspace-watch set box-1 --prefix /srv/app

The prefix is an absolute path as seen inside the box, at most 255 bytes.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWorkspaceWatchSet(cmd, workspacewatch.SetInput{Container: args[0], Prefix: prefix})
		},
	}
	c.Flags().StringVar(&prefix, "prefix", "", "Path prefix inside the box (default /workspace)")
	return c
}

func newWorkspaceWatchOffCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "off <container>",
		Short: "Turn a box's workspace watch off (admin); records already stored are kept",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWorkspaceWatchSet(cmd, workspacewatch.SetInput{Container: args[0], Off: true})
		},
	}
}

func init() {
	securityWorkspaceWatchCmd.AddCommand(newWorkspaceWatchGetCmd(), newWorkspaceWatchSetCmd(), newWorkspaceWatchOffCmd())
	securityCmd.AddCommand(securityWorkspaceWatchCmd)
}
