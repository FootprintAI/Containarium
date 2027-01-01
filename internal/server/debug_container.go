package server

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/footprintai/containarium/pkg/version"
)

// SourceRepo is the public source repository for this daemon. Surfaced in
// DebugContainer responses so an agent can grep the code that produced a
// given symptom when the structured fields are inconclusive.
const SourceRepo = "https://github.com/FootprintAI/Containarium"

// DebugContainer inspects backend-local state for a container's SSH path and
// returns a structured diagnostic with a likely_cause and next_actions list.
// Catches the failure modes that previously hid behind opaque ssh client errors:
//
//   - Container missing / stopped
//   - Host user account missing (daemon should have created it but didn't)
//   - User's shell field in /etc/passwd points at a file that doesn't exist
//     (the containarium-shell wrapper, in particular)
//   - sshd journal lines explicitly showing why the most recent attempts
//     were rejected
//
// All inspections are read-only.
func (s *ContainerServer) DebugContainer(ctx context.Context, req *pb.DebugContainerRequest) (*pb.DebugContainerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.Username); err != nil {
		return nil, err
	}

	resp := &pb.DebugContainerResponse{}

	resp.ContainerState = s.debugContainerState(req.Username)

	// Not found on this backend's local manager — the container may live on
	// a peer. Forward the whole diagnostic there instead of reporting
	// "missing" against this host's (irrelevant) host-user/sshd state. Not for
	// a peer's request: that is about this host (#4869).
	if resp.ContainerState == "missing" && s.peerPool != nil && !isPeerFetch(ctx) {
		authToken := extractAuthToken(ctx)
		peer, unreachablePeers := s.peerPool.FindContainerPeer(req.Username, authToken)
		if peer != nil {
			if body, err := peer.ForwardDebugContainer(authToken, req.Username); err == nil {
				var peerResp pb.DebugContainerResponse
				if jsonErr := protojson.Unmarshal(body, &peerResp); jsonErr == nil {
					return &peerResp, nil
				}
			}
		}
		if peer == nil && len(unreachablePeers) > 0 {
			// #1905: this daemon's own diagnosis (local host-user/sshd
			// state) is guaranteed irrelevant for a container that isn't
			// local — reporting "missing" here would be actively wrong,
			// not just uninformative.
			names := make([]string, len(unreachablePeers))
			for i, u := range unreachablePeers {
				names[i] = u.BackendID
			}
			resp.ContainerState = "unknown (backend unreachable)"
			resp.LikelyCause = fmt.Sprintf("container may be on an unreachable backend: %s", strings.Join(names, ", "))
			resp.NextActions = []string{"retry once the backend's health recovers", "check the backend's own daemon/tunnel status directly"}
			return resp, nil
		}
	}

	exists, shell, _ := lookupHostUserShell(req.Username)
	resp.HostUserExists = exists
	resp.HostUserShell = shell
	if exists && shell != "" {
		resp.HostUserShellExists = isExecutableFile(shell)
	}

	// #1487: the host account can exist, look healthy, and still be
	// unreachable because containarium-shell `su`s into the SAME username
	// INSIDE the container — and in-container user creation is a separate
	// provisioning step that can silently fail to run. Only worth checking
	// once the box is actually running and the host half is confirmed
	// present; a stopped/missing container or missing host user is already
	// diagnosed by the checks above.
	if exists && resp.ContainerState == "running" {
		resp.InContainerUserMissing = s.inContainerUserMissing(req.Username)
	}

	resp.RecentSshdRejections = recentSshdLines(req.Username, 8)

	// Advertised SSH entrypoint (sentinel host), or empty for direct/in-network
	// mode. Populated before Diagnose() so the remediation hints can drop the
	// sentinel boilerplate when there is no sentinel to check (#1011).
	resp.SshIngressHost = s.sshHost

	resp.LikelyCause, resp.NextActions = Diagnose(req.Username, resp)

	resp.SourceRepo = SourceRepo
	resp.DaemonVersion = version.GetVersion()

	return resp, nil
}

// debugContainerState returns a short string describing the container's state
// as the daemon sees it: "running", "stopped", "missing", or "error: <reason>".
func (s *ContainerServer) debugContainerState(username string) string {
	info, err := s.manager.Get(username)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			return "missing"
		}
		return "error: " + err.Error()
	}
	state := strings.ToLower(strings.TrimSpace(info.State))
	if state == "" {
		return "unknown"
	}
	return state
}

// inContainerUserMissing reports whether the in-container Linux user does
// NOT exist inside username's container (#1487). It runs `id <username>`
// via incus exec and reads the exit code, not err: err means the exec
// itself couldn't run (transport/backend problem, or a mock backend in
// tests) — that's "we don't know", not "missing", so it deliberately
// returns false rather than risk a false positive that sends an operator
// down the wrong remediation path. A non-zero exit with no error means the
// command ran and `id` genuinely found no such user.
func (s *ContainerServer) inContainerUserMissing(username string) bool {
	containerName := username + "-container"
	_, _, exitCode, err := s.manager.ExecWithExitCode(containerName, []string{"id", username})
	if err != nil {
		return false
	}
	return exitCode != 0
}

// lookupHostUserShell returns (exists, shell, homedir) for the host user with
// this username. Uses os/user first; falls back to scanning /etc/passwd because
// containarium creates users with NSS entries that some os/user implementations
// miss on glibc systems.
func lookupHostUserShell(username string) (bool, string, string) {
	if u, err := user.Lookup(username); err == nil {
		shell := readShellForUID(u.Uid)
		return true, shell, u.HomeDir
	}
	return scanPasswd(username)
}

func scanPasswd(username string) (bool, string, string) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return false, "", ""
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) >= 7 && parts[0] == username {
			return true, parts[6], parts[5]
		}
	}
	return false, "", ""
}

// readShellForUID reads /etc/passwd for the given uid and returns the shell
// field. Returns "" if not found.
func readShellForUID(uid string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) >= 7 && parts[2] == uid {
			return parts[6]
		}
	}
	return ""
}

// isExecutableFile returns true if path resolves to a regular file with at
// least one executable bit set. Symlinks are followed.
func isExecutableFile(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	if !st.Mode().IsRegular() {
		return false
	}
	return st.Mode().Perm()&0o111 != 0
}

// recentSshdLines pulls the last `limit` sshd journal lines mentioning the
// username. Empty slice if journalctl is not available or returns nothing.
// Best-effort — errors are swallowed because debug shouldn't fail on a missing
// systemd journal.
func recentSshdLines(username string, limit int) []string {
	if username == "" {
		return nil
	}
	cmd := exec.Command(
		"journalctl",
		"-u", "ssh.service",
		"-u", "sshd",
		"--since", "5 minutes ago",
		"--no-pager",
		"-q",
	)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var matches []string
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
	target := " " + username + " " // exact username, not a prefix
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, target) {
			// Also accept "for <user>" pattern (Accepted publickey for X from ...)
			if !strings.Contains(line, "for "+username) && !strings.Contains(line, "User "+username+" ") {
				continue
			}
		}
		matches = append(matches, line)
	}
	if len(matches) > limit {
		matches = matches[len(matches)-limit:]
	}
	return matches
}

// Diagnose looks at the collected facts and produces a one-line likely_cause
// plus an ordered list of next_actions for the caller. The ordering encodes
// what to try first — least destructive first.
//
// Exported (and pure) so the CLI package can assert that every containarium
// command this prints actually parses against the real command tree. It once
// recommended a flag that did not exist, which fails at the worst possible
// moment: read by someone already locked out, following it literally (#1478).
func Diagnose(username string, r *pb.DebugContainerResponse) (string, []string) {
	switch r.ContainerState {
	case "missing":
		return "container does not exist on this backend",
			[]string{
				fmt.Sprintf("create the container: containarium create %s --ssh-key <path-to-pubkey>", username),
				"check that you're connecting to the right backend (the daemon may be on a different host)",
			}
	case "stopped":
		return "container exists but is stopped",
			[]string{
				// `wake`, not `start` — `start` is app-scoped
				// (`containarium app start <app>`) and does not exist at the
				// top level, so the old hint died with "unknown command".
				fmt.Sprintf("start the container: containarium wake %s", username),
				"if start fails, inspect with: containarium info " + username,
			}
	case "running":
		// keep going — runtime state is fine, may still be a host-level issue
	default:
		if strings.HasPrefix(r.ContainerState, "error:") {
			return "daemon failed to query container state: " + strings.TrimPrefix(r.ContainerState, "error:"),
				[]string{
					"check daemon logs: journalctl -u containarium -e --no-pager",
				}
		}
	}

	if !r.HostUserExists {
		// Non-destructive repair FIRST. This list is read by someone who is
		// locked out and working down it in order; leading with delete+recreate
		// puts "destroy the box" ahead of "restore the account it lost", for a
		// fault where the container and its data are perfectly intact.
		return "host-level Linux user is missing — the daemon never created the account or it was deleted",
			[]string{
				fmt.Sprintf("preview the repair: containarium sync-accounts --user %s --dry-run", username),
				fmt.Sprintf("sync host accounts from incus: containarium sync-accounts --user %s", username),
				fmt.Sprintf("DESTRUCTIVE, last resort — this deletes the box and its data: containarium delete %s && containarium create %s --ssh-key <path-to-pubkey>", username, username),
			}
	}

	if r.HostUserShell != "" && !r.HostUserShellExists {
		return fmt.Sprintf("host user's shell %q does not exist on this backend — sshd will reject every login", r.HostUserShell),
			[]string{
				"install the containarium-shell wrapper on the backend (see scripts/setup-ssh-container-proxy.sh)",
				"this is a deploy-time gap, not a per-container issue — fix the backend image/startup",
			}
	}

	if r.InContainerUserMissing {
		// #1487: every host-side signal is healthy — user, shell, sshd — but
		// containarium-shell's `su - username` dies INSIDE the container
		// because create never ran (or failed) its in-container user step.
		// `containarium connect`/SSH cannot repair this themselves: both
		// route through the same broken containarium-shell su. The fix has
		// to run on the BACKEND HOST as an operator (or via a future daemon
		// RPC — no such repair endpoint exists yet), directly against Incus.
		return fmt.Sprintf("host user exists, but %q was never created INSIDE the container — containarium-shell's su fails there, not at the host; SSH cannot repair this, only an operator on the backend host can", username),
			[]string{
				fmt.Sprintf("on the backend host: sudo incus exec %s-container -- useradd -m -s /bin/bash -G sudo,users %s", username, username),
				fmt.Sprintf("then: sudo incus exec %s-container -- sh -c 'printf \"%%s ALL=(ALL) NOPASSWD:ALL\\n\" %s > /etc/sudoers.d/%s && chmod 440 /etc/sudoers.d/%s'", username, username, username, username),
				"this is a create-time provisioning gap (OSS #1487) — if it recurs across boxes, the create path itself needs fixing, not each box repaired one at a time",
			}
	}

	// Walk sshd journal for known patterns the agent can act on.
	for _, line := range r.RecentSshdRejections {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "does not exist"):
			return "sshd refused login: " + extractReason(line),
				[]string{"see host_user_shell_exists in this report"}
		case strings.Contains(lower, "invalid user"):
			return "sshd reports the user as invalid (account exists but not allowed)",
				[]string{"check AllowUsers in /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/"}
		case strings.Contains(lower, "accepted publickey"):
			if host := strings.TrimSpace(r.SshIngressHost); host != "" {
				return "sshd accepted publickey for this user recently — the path through sshd works; if your client still fails, the problem is in the sentinel/sshpiper hop or the client's own ssh options",
					[]string{
						fmt.Sprintf("retry with: ssh -i <key> -o IdentitiesOnly=yes %s@%s", username, host),
						fmt.Sprintf("check sshpiper sync on the sentinel %s (the user must appear in /etc/sshpiper/users/%s/)", host, username),
					}
			}
			return "sshd accepted publickey for this user recently — the path through sshd works. This backend advertises no external SSH entrypoint (direct/in-network mode): there is no sentinel/sshpiper hop to check",
				[]string{
					"connect directly to the container's IP (see ip_address in its container record); no sentinel fronts this backend",
					"if you reach this backend through an in-network CI/CD pipeline, verify that path — external SSH from outside the backend's network isn't the route here",
				}
		}
	}

	// No host-side problem found. Whether there's a sentinel to check next
	// depends on ssh_ingress_host — don't emit sentinel boilerplate when this
	// backend advertises no external entrypoint (#1011).
	if host := strings.TrimSpace(r.SshIngressHost); host != "" {
		return fmt.Sprintf("no obvious host-side problem; check sentinel-side state on %s (sshpiper sync, fail2ban ban table) — these are not visible to the daemon yet", host),
			[]string{
				fmt.Sprintf("verify the user appears in the sentinel's /etc/sshpiper/users/%s/ (sshpiper sync is on a 2 min interval)", username),
				"verify your client IP is not in the sentinel's fail2ban ban table",
				fmt.Sprintf("retry with: ssh -i <key> -o IdentitiesOnly=yes %s@%s", username, host),
				"for deeper investigation, see source_repo + daemon_version in this report — grep internal/sentinel/ for the keysync code path",
			}
	}
	return "no obvious host-side problem, and this backend advertises no external SSH entrypoint (ssh_ingress_host is empty: direct/in-network mode) — there is no sentinel to check",
		[]string{
			"connect directly to the container's IP (see ip_address in its container record); no sentinel/sshpiper fronts this backend",
			"if this backend is deployed to via an in-network CI/CD pipeline, route through that pipeline — external SSH isn't the path here",
			"if you expected an external SSH host, the daemon's --ssh-host is unset; set it so ssh_ingress_host is advertised",
		}
}

// extractReason pulls the part after the first ": " from an sshd log line.
func extractReason(line string) string {
	if i := strings.Index(line, ": "); i != -1 {
		return strings.TrimSpace(line[i+2:])
	}
	return line
}
