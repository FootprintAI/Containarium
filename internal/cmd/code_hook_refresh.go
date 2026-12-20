package cmd

import (
	"fmt"
	"io"

	"github.com/footprintai/containarium/internal/runlog"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

var codeHookRefreshFlags struct {
	release, sha256 string
	allowDowngrade  bool
}

var codeHookRefreshCmd = &cobra.Command{
	Use:   "refresh <box> --release <tag> --sha256 <hex>",
	Short: "Replace a box's in-box agent-box with a release",
	Long: `Replace the agent-box of a running box with the one from a release, without
restarting the box. The daemon downloads it, checks it against --sha256 before
the box is touched, and renames it over the old file. A run already in progress
finishes on the copy it started with.

Refused: a stopped box (it is not started), a box whose agent-box is missing or
not trusted (recreate that box), and an older version than the box has unless
--allow-downgrade is set. --allow-downgrade needs the admin role.

Take the sha256 from the release's SHA256SUMS.txt, after verifying its
signature. Needs a token with the containers:write scope for the box.

Example:
  containarium code hook refresh alice --release v1.2.3 --sha256 <hex> --server <host>`,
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
		return codeHookRefresh(api, &pb.RefreshBoxHookRequest{
			Username: args[0], Release: codeHookRefreshFlags.release,
			Sha256: codeHookRefreshFlags.sha256, AllowDowngrade: codeHookRefreshFlags.allowDowngrade,
		}, cmd.OutOrStdout())
	},
}

func init() {
	f := codeHookRefreshCmd.Flags()
	f.StringVar(&codeHookRefreshFlags.release, "release", "", "release tag to install, e.g. v1.2.3")
	f.StringVar(&codeHookRefreshFlags.sha256, "sha256", "", "sha256 of that release's agent-box-linux-amd64")
	f.BoolVar(&codeHookRefreshFlags.allowDowngrade, "allow-downgrade", false, "install even if older than the box's version (admin only)")
	_ = codeHookRefreshCmd.MarkFlagRequired("release")
	_ = codeHookRefreshCmd.MarkFlagRequired("sha256")
	codeHookCmd.AddCommand(codeHookRefreshCmd)
}

type boxHookRefreshAPI interface {
	RefreshBoxHook(req *pb.RefreshBoxHookRequest) (*pb.RefreshBoxHookResponse, error)
}

func codeHookRefresh(api boxHookRefreshAPI, req *pb.RefreshBoxHookRequest, out io.Writer) error {
	resp, err := api.RefreshBoxHook(req)
	if err != nil {
		return fmt.Errorf("refresh the agent-box of %s: %w", req.GetUsername(), err)
	}
	return runlog.WriteBoxHookRefresh(out, req.GetUsername(), resp)
}
