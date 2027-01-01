package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

var (
	pruneState        string
	pruneNameContains string
	pruneOlderThan    string
	pruneLabels       []string
	pruneDryRun       bool
	pruneYes          bool
	pruneForce        bool
)

var pruneCmd = &cobra.Command{
	Use:   "prune",
	Short: "Bulk-delete containers matching a filter (fleet cleanup)",
	Long: `Delete every container matching a filter in one command, instead of
deleting them one by one.

Built for fleet hygiene: reaping a pile of leaked/finished ephemeral boxes
(e.g. CI debug boxes that outlived their run). It LISTs containers, narrows by
the filters you pass, shows exactly which boxes match, and — after you confirm —
deletes each. Core platform containers and protected boxes are never eligible.

A box on another backend is also skipped, and listed, when the daemon does not
report its delete protection: a daemon older than this command, or a box that a
backend relays from another backend.

At least one filter is required (refusing to prune everything by accident).
Filters combine with AND. By default you're prompted to confirm; use --yes to
skip the prompt (e.g. in scripts) or --dry-run to only preview.

Examples:
  # Preview which stopped boxes would be deleted (no deletion)
  containarium prune --state stopped --dry-run

  # Delete all stopped boxes created over an hour ago, after confirming
  containarium prune --state stopped --older-than 1h

  # Reap all CI boxes by label, no prompt (scripted)
  containarium prune --label managed_by=ci --yes

  # Delete boxes whose name contains "pr-" older than a day
  containarium prune --name-contains pr- --older-than 24h --yes`,
	Args: cobra.NoArgs,
	RunE: runPrune,
}

func init() {
	rootCmd.AddCommand(pruneCmd)
	pruneCmd.Flags().StringVar(&pruneState, "state", "", "Only containers in this state: running | stopped")
	pruneCmd.Flags().StringVar(&pruneNameContains, "name-contains", "", "Only containers whose name/username contains this substring")
	pruneCmd.Flags().StringVar(&pruneOlderThan, "older-than", "", "Only containers created longer ago than this (Go duration: '1h', '24h', '7d' is not valid — use '168h')")
	pruneCmd.Flags().StringSliceVar(&pruneLabels, "label", nil, "Only containers with this label (key=value); repeatable, all must match")
	pruneCmd.Flags().BoolVar(&pruneDryRun, "dry-run", false, "Show what would be deleted and exit without deleting")
	pruneCmd.Flags().BoolVarP(&pruneYes, "yes", "y", false, "Skip the confirmation prompt (delete immediately)")
	pruneCmd.Flags().BoolVar(&pruneForce, "force", false, "Force-stop running containers before deleting (passed to each delete)")
}

func runPrune(_ *cobra.Command, _ []string) error {
	// Require at least one narrowing filter. Without this guard a bare
	// `prune` would match (and offer to delete) every container — exactly the
	// foot-gun bulk delete must not have.
	if pruneState == "" && pruneNameContains == "" && pruneOlderThan == "" && len(pruneLabels) == 0 {
		return fmt.Errorf("refusing to prune without a filter: pass at least one of --state, --name-contains, --older-than, --label (they combine with AND to narrow the set)")
	}

	var state pb.ContainerState // UNSPECIFIED = don't filter on state
	switch pruneState {
	case "":
	case "running", "stopped":
		state = containerState(pruneState)
	default:
		return fmt.Errorf("--state must be 'running' or 'stopped', got %q", pruneState)
	}

	var olderThan time.Duration
	if pruneOlderThan != "" {
		d, err := time.ParseDuration(pruneOlderThan)
		if err != nil {
			return fmt.Errorf("invalid --older-than %q: %w (expected Go duration like '1h', '24h', '168h')", pruneOlderThan, err)
		}
		if d <= 0 {
			return fmt.Errorf("--older-than must be positive, got %s", pruneOlderThan)
		}
		olderThan = d
	}

	labelFilter := parseLabels(pruneLabels)

	containers, err := pruneList()
	if err != nil {
		return fmt.Errorf("failed to list containers: %w", err)
	}

	now := time.Now()
	matches := filterForPrune(containers, state, pruneNameContains, olderThan, labelFilter, now)

	if len(matches) == 0 {
		fmt.Println("No containers match the filter — nothing to prune.")
		return nil
	}

	matches, unvouched, ownErr := splitUnvouched(matches, pruneOwnBackendID)
	if len(unvouched) > 0 {
		printUnvouched(unvouched, ownErr)
	}
	if len(matches) == 0 {
		fmt.Println("Nothing to prune.")
		return nil
	}

	fmt.Printf("%d container(s) match:\n", len(matches))
	for _, c := range matches {
		fmt.Printf("  - %-24s state=%-8s %s\n", pruneDeleteKey(c), c.State, ageString(now, c.CreatedAt))
	}

	if pruneDryRun {
		fmt.Printf("\ndry-run: would delete %d container(s). Re-run without --dry-run to delete.\n", len(matches))
		return nil
	}

	if !pruneYes {
		fmt.Printf("\nDelete these %d container(s)? [y/N]: ", len(matches))
		reader := bufio.NewReader(os.Stdin)
		resp, _ := reader.ReadString('\n')
		if r := strings.TrimSpace(strings.ToLower(resp)); r != "y" && r != "yes" {
			fmt.Println("Cancelled — nothing deleted.")
			return nil
		}
	}

	var deleted, failed int
	for _, c := range matches {
		key := pruneDeleteKey(c)
		if err := pruneDelete(key, c.BackendID, pruneForce); err != nil {
			fmt.Printf("  ✗ %s: %v\n", key, err)
			failed++
			continue
		}
		fmt.Printf("  ✓ %s deleted\n", key)
		deleted++
	}
	fmt.Printf("\nPruned %d/%d container(s).\n", deleted, len(matches))
	if failed > 0 {
		return fmt.Errorf("%d container(s) failed to delete", failed)
	}
	return nil
}

// filterForPrune is the pure selection logic: which containers match the
// filters. Core containers and protected boxes (#284) are NEVER matched
// (infrastructure + runner safety, regardless of the other filters). Filters
// combine with AND. olderThan == 0 / state UNSPECIFIED / nameContains == "" /
// empty labels each mean "don't filter on that". A box with no CreatedAt is
// excluded by an olderThan filter (can't prove it's old enough). Pure — no IO,
// `now` injected — so it's unit-tested directly.
func filterForPrune(containers []incus.ContainerInfo, state pb.ContainerState, nameContains string, olderThan time.Duration, labels map[string]string, now time.Time) []incus.ContainerInfo {
	var matches []incus.ContainerInfo
	for _, c := range containers {
		if c.Role.IsCoreRole() {
			continue
		}
		// Protected boxes (#284, e.g. persistent runners) are never bulk-deleted
		// — a "clean up leaked boxes" sweep must not take out a runner. Removing
		// one takes a deliberate single-box `containarium delete`.
		if c.DeletePolicy == incus.DeletePolicyProtected {
			continue
		}
		if state != pb.ContainerState_CONTAINER_STATE_UNSPECIFIED && containerState(c.State) != state {
			continue
		}
		if nameContains != "" &&
			!strings.Contains(c.Name, nameContains) &&
			!strings.Contains(c.Username, nameContains) {
			continue
		}
		if olderThan > 0 {
			if c.CreatedAt.IsZero() || now.Sub(c.CreatedAt) < olderThan {
				continue
			}
		}
		if len(labels) > 0 && !incus.MatchLabels(c.Labels, labels) {
			continue
		}
		matches = append(matches, c)
	}
	return matches
}

// splitUnvouched separates out the matches whose delete protection the listing
// cannot be trusted for: the daemon did not report it (#4876) and the box is on
// a backend that is not the daemon's own, where an older daemon drops it. A box
// with no backend ID, or on the daemon's own, is kept. ownBackendID is asked
// only when some box needs it; when it fails, every box with a backend ID that
// the daemon did not report is separated out, and its error is returned.
func splitUnvouched(matches []incus.ContainerInfo, ownBackendID func() (string, error)) (kept, unvouched []incus.ContainerInfo, ownErr error) {
	var own string
	asked := false
	for _, c := range matches {
		if c.DeletePolicyReported || c.BackendID == "" {
			kept = append(kept, c)
			continue
		}
		if !asked {
			asked = true
			own, ownErr = ownBackendID()
		}
		if own != "" && c.BackendID == own {
			kept = append(kept, c)
		} else {
			unvouched = append(unvouched, c)
		}
	}
	return kept, unvouched, ownErr
}

func printUnvouched(unvouched []incus.ContainerInfo, ownErr error) {
	fmt.Printf("Skipped %d matching container(s): the daemon does not report their delete protection, so they may be protected.\n", len(unvouched))
	for _, c := range unvouched {
		fmt.Printf("  - %-24s backend=%s\n", pruneDeleteKey(c), c.BackendID)
	}
	if ownErr != nil {
		fmt.Printf("The daemon's own backend could not be determined (%v), so its boxes are skipped too.\n", ownErr)
	}
	fmt.Println("Upgrading an older daemon lets prune handle the boxes on its direct peers. A box that a backend")
	fmt.Println("relays from another backend is always skipped: prune it on a daemon that reaches its backend directly.")
}

// pruneOwnBackendID asks the daemon for its own backend ID.
func pruneOwnBackendID() (string, error) {
	if httpMode && serverAddr != "" {
		c, err := client.NewHTTPClient(serverAddr, authToken)
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		return c.LocalBackendID()
	}
	if serverAddr != "" {
		c, err := client.NewGRPCClient(serverAddr, certsDir, insecure)
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		return c.LocalBackendID()
	}
	return "", nil
}

// containerState reads a ContainerInfo.State as the proto enum. The spelling
// depends on where the listing came from: a daemon answers the enum name
// ("CONTAINER_STATE_RUNNING") over HTTP and gRPC, local mode answers Incus's
// "Running". An unknown spelling is UNSPECIFIED, so it matches no filter.
func containerState(s string) pb.ContainerState {
	name := strings.TrimPrefix(strings.ToUpper(s), "CONTAINER_STATE_")
	return pb.ContainerState(pb.ContainerState_value["CONTAINER_STATE_"+name])
}

// pruneDeleteKey is the identifier delete is addressed by: the container's
// Username (the cloud-assigned cld-<id> on a cloud backend, or the bare
// username on an OSS daemon) — NOT the friendly name. Falls back to the
// name with the "-container" suffix stripped when Username is empty.
func pruneDeleteKey(c incus.ContainerInfo) string {
	if c.Username != "" {
		return c.Username
	}
	return strings.TrimSuffix(c.Name, "-container")
}

// ageString renders how long ago the box was created, for the preview list.
func ageString(now, created time.Time) string {
	if created.IsZero() {
		return "age=unknown"
	}
	return fmt.Sprintf("age=%s", now.Sub(created).Round(time.Minute))
}

// pruneList / pruneDelete reuse the exact gRPC / HTTP / local dispatch the
// list and delete commands use, so prune is purely a filter+loop over the
// existing per-container surface — no new server endpoint.
func pruneList() ([]incus.ContainerInfo, error) {
	if httpMode && serverAddr != "" {
		return listRemoteHTTP()
	}
	if serverAddr != "" {
		return listRemote()
	}
	return listLocal()
}

// pruneDelete names the backend the matched box was listed on: a user can have
// another box elsewhere that the filter did not match (#4803).
func pruneDelete(username, backendID string, force bool) error {
	if httpMode && serverAddr != "" {
		return deleteRemoteHTTP(username, backendID, force)
	}
	if serverAddr != "" {
		return deleteRemote(username, backendID, force)
	}
	return deleteLocal(username, force)
}
