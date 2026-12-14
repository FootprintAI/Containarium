package cmd

import (
	"fmt"
	"io"

	"github.com/footprintai/containarium/internal/runlog"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

var codeHookCmd = &cobra.Command{
	Use:   "hook <box>",
	Short: "Show the version of a box's in-box agent-box",
	Long: `Show which agent-box a policed run on the box would use: its version and
sha256, or why there is none (not installed, not trusted because it is not
root-owned or is group/world-writable, or its version cannot be read).

The box must be running; a stopped box is not started. The answer is a
diagnostic only: the box's root user controls the binary.

Reads it through the daemon API (capability box_hook_info), so it needs no SSH
access, only a token with the containers:read scope for the box.

Example:
  containarium code hook alice --server <host>`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := validateBoxName(args[0]); err != nil {
			return err
		}
		api, err := newBoxRunsClient()
		if err != nil {
			return err
		}
		defer func() { _ = api.Close() }()
		return codeHook(api, args[0], cmd.OutOrStdout())
	},
}

func init() {
	codeCmd.AddCommand(codeHookCmd)
}

type boxHookAPI interface {
	GetBoxHook(username string) (*pb.GetBoxHookResponse, error)
}

func codeHook(api boxHookAPI, box string, out io.Writer) error {
	resp, err := api.GetBoxHook(box)
	if err != nil {
		return fmt.Errorf("read the agent-box of %s: %w", box, err)
	}
	return runlog.WriteBoxHook(out, box, resp)
}
