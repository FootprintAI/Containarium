//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/boxexec"
	"github.com/footprintai/containarium/pkg/core/boxaccount"
)

var boxExecCmd = &cobra.Command{
	Use:   "box-exec status|ready|has-account|shell|run <command>",
	Short: "Reach your own box as root (run through sudo by the SSH login wrapper)",
	Long: `The one command a box login may run as root on a backend host.

It acts on the box recorded for the login that invoked sudo. It takes no box or
user name, and parses no flags.`,
	// The arguments come from an unprivileged login: no flag parsing, and none
	// of the root command's set-up (credentials file, server address).
	DisableFlagParsing: true,
	PersistentPreRunE:  func(*cobra.Command, []string) error { return nil },
	RunE:               runBoxExec,
}

func init() { rootCmd.AddCommand(boxExecCmd) }

func runBoxExec(cmd *cobra.Command, args []string) error {
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	// version lets the setup script check this binary supports the helper
	// before it installs a wrapper that needs it.
	if len(args) == 1 && args[0] == "version" {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "1")
		return nil
	}
	// Not the caller's directory: the sudoers rule cannot say so on old sudo.
	if err := os.Chdir("/"); err != nil {
		return err
	}
	incus, err := rootIncusPath()
	if err != nil {
		return err
	}
	c, err := boxexec.Build(boxExecEnv(incus), args)
	if err != nil {
		return err
	}
	// Replace this process so the terminal, signals and exit status pass through.
	return syscall.Exec(c.Path, c.Argv, c.Env) // #nosec G204 -- fixed path, argv built by boxexec
}

// boxExecEnv is what the helper trusts: the root-owned records and the uid
// sudo reports.
func boxExecEnv(incus string) boxexec.Env {
	return boxexec.Env{
		RecordDir: boxaccount.Dir,
		OwnerUID:  0,
		SudoUID:   os.Getenv("SUDO_UID"),
		LoginOf: func(uid uint32) (string, error) {
			u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
			if err != nil {
				return "", err
			}
			return u.Username, nil
		},
		Getenv: os.Getenv,
		Incus:  incus,
	}
}

// incusCandidates are fixed system locations.
var incusCandidates = []string{"/usr/bin/incus", "/opt/incus/bin/incus", "/usr/local/bin/incus", "/snap/bin/incus"}

// rootIncusPath looks only in fixed system locations, never in PATH.
func rootIncusPath() (string, error) {
	for _, p := range incusCandidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("box-exec: incus not found")
}
