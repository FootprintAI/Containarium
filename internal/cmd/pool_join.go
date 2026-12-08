//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/cloud"
	"github.com/footprintai/containarium/internal/hostcheck"
	"github.com/footprintai/containarium/internal/hostharden"
	"github.com/footprintai/containarium/internal/secretfile"
	"github.com/footprintai/containarium/internal/sentinel"
	"github.com/footprintai/containarium/internal/wafunit"
)

// pool join — the turnkey, one-command path that turns a fresh Linux host
// into a member of YOUR pool (prd/oss/byo-compute-pool-join.md). It
// productizes the manual install-lab-*.sh ritual: it ensures the canonical
// hardened daemon unit (reusing the same template `service install` writes —
// no hand-authored, capability-trap-prone unit), drops in the --pool config,
// and writes + starts the tunnel unit that dials the sentinel.
//
// MVP scope: it assumes the binary is already at /usr/local/bin/containariumd
// (#1780; ensureDaemonUnitAndSecret's compat symlink covers the old name) and
// that the operator passes a join token. Deferred to follow-ups (per the
// PRD): the `doctor` capability self-check, scoped short-lived token minting,
// binary fetch/--binary-src, and a --role=tunnel-only variant.

const (
	tunnelUnitPath  = "/etc/systemd/system/containarium-tunnel.service"
	daemonDropInDir = "/etc/systemd/system/containarium.service.d"
	daemonDropIn    = daemonDropInDir + "/pool.conf"
	daemonBinPath   = "/usr/local/bin/containariumd"

	// sentinelAuthSecretFile holds CONTAINARIUM_SENTINEL_AUTH_SECRET for the
	// EnvironmentFile= directive in the pool drop-in (see renderPoolDropIn).
	// Separate from daemonDropIn (which stays 0644/no-secrets by convention,
	// #341) so the fleet-wide HMAC secret this host needs to authenticate
	// the sentinel's keysync/certsync requests never lands in a
	// world-readable file.
	sentinelAuthSecretFile = "/etc/containarium/sentinel-auth.env" // #nosec G101 -- a file PATH, not a credential

	// tunnelTokenSecretFile holds CONTAINARIUM_TUNNEL_TOKEN for the
	// EnvironmentFile= directive in the tunnel unit (see renderTunnelUnit).
	// #935: the tunnel-handshake token used to be baked straight into the
	// unit's world-readable (0644) ExecStart line — visible to any local
	// user via `systemctl cat`/`systemctl show -p ExecStart`/`ps`. It's a
	// bearer-equivalent credential (the tunnel-server's TokenPolicy grants
	// standing tunnel access to whoever presents it), so it gets the same
	// root-only-file treatment sentinelAuthSecretFile already established.
	tunnelTokenSecretFile = "/etc/containarium/tunnel-token.env" // #nosec G101 -- a file PATH, not a credential

	// sentinelAuthSecretDocPath is docs/SENTINEL-AUTH-SECRET.md's own
	// canonical path for a manually-provisioned secret (its "Manual setup"
	// section), distinct from sentinelAuthSecretFile above (what THIS CLI
	// writes when --sentinel-auth-secret is passed). Checked alongside it
	// in sentinelAuthSecretCandidatePaths (#959) so a host provisioned via
	// the documented manual path isn't treated as unprovisioned just
	// because pool join itself never wrote sentinelAuthSecretFile there.
	sentinelAuthSecretDocPath = "/etc/containarium/env.secrets" // #nosec G101 -- a file PATH, not a credential
)

// minimalDaemonArgv is the baseline daemon command used when no existing
// ExecStart can be read (a fresh host). On a host that already runs the daemon
// with extra flags, those flags are preserved instead (see resolvePoolDaemonArgv).
func minimalDaemonArgv() []string {
	return []string{daemonBinPath, "daemon", "--rest", "--jwt-secret-file", "/etc/containarium/jwt.secret"}
}

var (
	poolJoinSentinels          []string
	poolJoinSentinelPins       []string
	poolJoinRegion             string
	poolJoinToken              string
	poolJoinTokenFile          string
	poolJoinPool               string
	poolJoinSpotID             string
	poolJoinPorts              string
	poolJoinPublicHostname     string
	poolJoinPublicPort         int
	poolJoinBaseDomain         string
	poolJoinBYOC               bool
	poolJoinDryRun             bool
	poolJoinDaemonFlags        []string
	poolJoinCloudControlPlane  string
	poolJoinCloudInsecure      bool
	poolJoinSentinelAuthSecret string
)

var poolJoinCmd = &cobra.Command{
	Use:   "join",
	Short: "Turn THIS host into a member of your pool (run on the host, as root)",
	Long: `Join this host to your compute pool in one command. Writes the canonical
hardened daemon unit (same template as 'service install'), a --pool
drop-in, and the tunnel unit that dials your sentinel — then enables and
starts both. It also installs and enables the in-host WAF unit
(containarium-waf.service), as 'service install' does. Idempotent: re-running re-applies the config.

Run ON the host you're adding, as root. Use --dry-run to print the unit
files without writing anything.

The join token is resolved in this order — first one present wins:
  1. --token-file <path>          (read, trimmed; never lands on argv or in shell history)
  2. $CONTAINARIUM_TUNNEL_TOKEN    (same env var 'containarium tunnel' itself reads)
  3. --token <value>               (kept for interactive use and backward compatibility)

Example:
  sudo containarium pool join \
    --sentinel sentinel.example.com:443 \
    --sentinel-pin sha256:<64 hex> \
    --pool prod \
    --token-file /etc/containarium/join-token \
    --public-hostname node1.example.com --public-port 443

Multi-region (probe + pick the closest sentinel from the host):
  sudo containarium pool join --region auto \
    --sentinel us=us.sentinel.example.com:443 \
    --sentinel eu=eu.sentinel.example.com:443 \
    --pool prod --token-file /etc/containarium/join-token

BYO-compute (also register with a cloud control plane, using the same
token — the webui's "Add compute" one-liner sets this automatically):
  sudo containarium pool join \
    --sentinel asia-east1.containarium.dev:443 \
    --token-file /etc/containarium/join-token \
    --cloud-control-plane https://cloud.containarium.dev`,
	RunE: runPoolJoin,
}

func init() {
	poolCmd.AddCommand(poolJoinCmd)
	poolJoinCmd.Flags().StringArrayVar(&poolJoinSentinels, "sentinel", nil, "Sentinel this host dials, as host:port or region=host:port (repeatable). Pass several with --region auto to probe-and-select the closest (required)")
	poolJoinCmd.Flags().StringArrayVar(&poolJoinSentinelPins, "sentinel-pin", nil, "Public-key pin of a sentinel's tunnel identity, sha256:<hex> (repeatable, or comma-separated; or "+sentinelPinEnv+" env). With several --sentinel candidates, pass one pin per candidate; the tunnel accepts any pin in the list (required)")
	poolJoinCmd.Flags().StringVar(&poolJoinRegion, "region", "", "With multiple --sentinel candidates: 'auto' probes RTT and picks the closest, or a region name picks that one. Single --sentinel ignores this")
	poolJoinCmd.Flags().StringVar(&poolJoinToken, "token", "", "Scoped join token for the tunnel handshake. Lowest-precedence of the three token sources (see --token-file); lands on argv and in shell history, so prefer --token-file or $CONTAINARIUM_TUNNEL_TOKEN. Required if neither of those is set")
	poolJoinCmd.Flags().StringVar(&poolJoinTokenFile, "token-file", "", "File containing the scoped join token (read, trailing whitespace trimmed; error if empty). Takes precedence over $CONTAINARIUM_TUNNEL_TOKEN and --token — the recommended way to pass the token so it never lands on argv or in shell history")
	poolJoinCmd.Flags().StringVar(&poolJoinPool, "pool", "", "Pool to join (scopes daemon discovery + tunnel registration)")
	poolJoinCmd.Flags().StringVar(&poolJoinSpotID, "spot-id", "", "Unique id for this host in the pool (default: hostname)")
	poolJoinCmd.Flags().StringVar(&poolJoinPorts, "ports", "22,8080,443", "Comma-separated local ports to expose through the tunnel")
	poolJoinCmd.Flags().StringVar(&poolJoinPublicHostname, "public-hostname", "", "If set, register this host as the pool's public-routed primary for this hostname (needs --public-port)")
	poolJoinCmd.Flags().IntVar(&poolJoinPublicPort, "public-port", 0, "Public TLS port the sentinel forwards via this tunnel (typically 443; required with --public-hostname)")
	poolJoinCmd.Flags().StringVar(&poolJoinBaseDomain, "base-domain", "", "Base domain the daemon's Caddy auto-provisions HTTPS for (optional)")
	poolJoinCmd.Flags().BoolVar(&poolJoinBYOC, "byoc", false, "This host is a customer's own machine (BYOC): the control plane owns every public domain. Marks the daemon --byoc-backend, so it serves no base domain, passed or stored (#2262). Cannot be combined with --base-domain. Managed like --base-domain: re-running pool join without --byoc removes the mark")
	poolJoinCmd.Flags().BoolVar(&poolJoinDryRun, "dry-run", false, "Print the unit files that would be written, then exit (no changes)")
	poolJoinCmd.Flags().StringArrayVar(&poolJoinDaemonFlags, "daemon-flag", nil, "Extra daemon flag to carry into the unit (repeatable), e.g. --daemon-flag=--app-hosting --daemon-flag=--network-subnet=10.0.0.0/24. Use to add/override flags on top of the preserved/baseline set")
	poolJoinCmd.Flags().StringVar(&poolJoinCloudControlPlane, "cloud-control-plane", "", "Also self-register this host with a cloud control plane (e.g. https://cloud.containarium.dev) using the same --token, right after the tunnel comes up. Optional — omit for a plain OSS pool join with no cloud involvement. A failure here is a warning, not a join failure: the tunnel is joined either way.")
	poolJoinCmd.Flags().BoolVar(&poolJoinCloudInsecure, "cloud-insecure", false, "INSECURE: use --cloud-control-plane without TLS, including an http:// URL off this host (local dev only; ignored unless --cloud-control-plane is set)")
	secretEnvFlag(poolJoinCmd.Flags(), &poolJoinSentinelAuthSecret, "sentinel-auth-secret", "CONTAINARIUM_SENTINEL_AUTH_SECRET", "Fleet-wide HMAC secret (32+ bytes) matching the sentinel's CONTAINARIUM_SENTINEL_AUTH_SECRET. Without it, the sentinel's keysync/certsync requests to this host's /authorized-keys get rejected with 401 — this host stays joined to the tunnel but never gets an SSH pipe (#687). Defaults to $CONTAINARIUM_SENTINEL_AUTH_SECRET; written to a root-only env file, never into the world-readable drop-in")
}

// tunnelUnitParams are the inputs to the tunnel systemd unit. The token
// itself is NOT a field here (#935) — it never appears in the rendered
// unit text. It's written separately to tunnelTokenSecretFile (root-only,
// 0600) and referenced via EnvironmentFile=, which `containarium tunnel`
// already reads via $CONTAINARIUM_TUNNEL_TOKEN (see internal/cmd/tunnel.go).
type tunnelUnitParams struct {
	SentinelAddr   string
	SpotID         string
	Ports          string
	Pool           string
	PublicHostname string
	PublicPort     int
	// SentinelPins are public (unlike the token), so they are rendered on
	// ExecStart rather than into the root-only token env file.
	SentinelPins []sentinel.TunnelPin
}

// resolvePoolJoinPins validates the --sentinel-pin values (each may itself be
// comma-separated) and falls back to the tunnel client's env var. No pin is an
// error: the rendered tunnel client refuses to start without one.
func resolvePoolJoinPins(flagValues []string) ([]sentinel.TunnelPin, error) {
	return resolveSentinelPins(strings.Join(flagValues, ","))
}

// renderTunnelUnit renders the containarium-tunnel.service unit. Pure (no
// I/O) so the rendering is unit-tested without touching systemd.
func renderTunnelUnit(p tunnelUnitParams) string {
	var b strings.Builder
	desc := "Containarium Tunnel Client"
	if p.Pool != "" {
		desc = fmt.Sprintf("Containarium Tunnel Client (%s pool)", p.Pool)
	}
	fmt.Fprintf(&b, "[Unit]\nDescription=%s\n", desc)
	b.WriteString("Documentation=https://github.com/footprintai/Containarium\n")
	b.WriteString("After=network-online.target\nWants=network-online.target\n\n")
	b.WriteString("[Service]\nType=simple\n")
	fmt.Fprintf(&b, "EnvironmentFile=%s\n", tunnelTokenSecretFile)
	b.WriteString("ExecStart=/usr/local/bin/containariumd tunnel \\\n")
	fmt.Fprintf(&b, "  --sentinel-addr %s \\\n", p.SentinelAddr)
	if len(p.SentinelPins) > 0 {
		pins := make([]string, len(p.SentinelPins))
		for i, pin := range p.SentinelPins {
			pins[i] = string(pin)
		}
		fmt.Fprintf(&b, "  --sentinel-pin %s \\\n", strings.Join(pins, ","))
	}
	fmt.Fprintf(&b, "  --spot-id %s \\\n", p.SpotID)
	fmt.Fprintf(&b, "  --ports %s", p.Ports)
	if p.Pool != "" {
		fmt.Fprintf(&b, " \\\n  --pool %s", p.Pool)
	}
	if p.PublicHostname != "" {
		fmt.Fprintf(&b, " \\\n  --public-hostname %s", p.PublicHostname)
		if p.PublicPort > 0 {
			fmt.Fprintf(&b, " \\\n  --public-port %d", p.PublicPort)
		}
	}
	b.WriteString("\n")
	b.WriteString("Restart=always\nRestartSec=5s\nTimeoutStopSec=10s\n")
	b.WriteString("User=root\nGroup=root\n")
	b.WriteString("StandardOutput=journal\nStandardError=journal\nSyslogIdentifier=containarium-tunnel\n")
	b.WriteString("LimitNOFILE=65536\n\n")
	b.WriteString("[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

// renderPoolDropIn renders the daemon drop-in that sets ExecStart to the
// resolved argv (which already carries the preserved/baseline flags + --pool /
// --base-domain). Pure. systemd override semantics: clear then re-set.
//
// authSecretFile, when non-empty, adds an EnvironmentFile= directive pointing
// at the root-only file holding CONTAINARIUM_SENTINEL_AUTH_SECRET (#687) —
// never inline as Environment=, since this drop-in itself stays 0644/no-secrets
// by convention (#341).
func renderPoolDropIn(argv []string, authSecretFile string) string {
	var b strings.Builder
	b.WriteString("[Service]\n")
	if authSecretFile != "" {
		fmt.Fprintf(&b, "EnvironmentFile=%s\n", authSecretFile)
	}
	b.WriteString("ExecStart=\n")
	b.WriteString("ExecStart=" + strings.Join(argv, " ") + "\n")
	return b.String()
}

// sentinelAuthSecretCandidatePaths are checked, in order, for an
// already-provisioned CONTAINARIUM_SENTINEL_AUTH_SECRET when
// --sentinel-auth-secret isn't passed to THIS pool join invocation (#959):
// this CLI's own canonical path, then the doc's manual-setup path.
func sentinelAuthSecretCandidatePaths() []string {
	return []string{sentinelAuthSecretFile, sentinelAuthSecretDocPath}
}

// findExistingSentinelAuthSecretFile returns the first candidate path that
// already has a usable (non-empty) CONTAINARIUM_SENTINEL_AUTH_SECRET=, or ""
// if none does.
func findExistingSentinelAuthSecretFile(candidates []string) string {
	for _, path := range candidates {
		if sentinelAuthSecretFileHasValue(path) {
			return path
		}
	}
	return ""
}

// sentinelAuthSecretFileHasValue reports whether path exists and contains a
// CONTAINARIUM_SENTINEL_AUTH_SECRET= line whose value is non-empty once
// trimmed. A missing file, an unreadable one, or a present-but-empty value
// (the "provisioned the file but never actually set a secret" case) all
// report false — the caller must not treat any of those as durably wired.
func sentinelAuthSecretFileHasValue(path string) bool {
	data, err := os.ReadFile(path) // #nosec G304 -- path is one of this program's own hardcoded candidate paths, not attacker input
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "CONTAINARIUM_SENTINEL_AUTH_SECRET="); ok {
			return strings.TrimSpace(v) != ""
		}
	}
	return false
}

// parseExecStartArgv extracts the daemon argv from `systemctl show -p ExecStart
// --value containarium` output, whose value looks like:
//
//	{ path=/usr/local/bin/containariumd ; argv[]=/usr/local/bin/containariumd daemon --rest … ; ignore_errors=no ; … }
//
// Returns (argv, true) only when the value clearly is the containarium daemon
// command; (nil, false) otherwise (no unit, empty, or unrecognized). Pure.
// Note: values containing spaces aren't recovered (systemd doesn't re-quote
// them here) — daemon flag values (CIDRs, file paths, domains) don't have spaces.
//
// Accepts either the pre-#1780 "containarium" path or the post-#1780
// "containariumd" one: a host mid-rollout may still be running the unit
// this replaced when pool join re-runs, and #702's flag-preservation must
// keep working across that transition, not just after it.
func parseExecStartArgv(showOutput string) ([]string, bool) {
	i := strings.Index(showOutput, "argv[]=")
	if i < 0 {
		return nil, false
	}
	rest := showOutput[i+len("argv[]="):]
	if j := strings.Index(rest, " ; "); j >= 0 {
		rest = rest[:j]
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 || fields[1] != "daemon" {
		return nil, false
	}
	isDaemonBinary := strings.HasSuffix(fields[0], "containarium") || strings.HasSuffix(fields[0], "containariumd")
	if !isDaemonBinary {
		return nil, false
	}
	return fields, true
}

// stripValuedFlag removes occurrences of a value-taking flag from argv, in both
// `--flag value` and `--flag=value` forms, so a managed flag (--pool /
// --base-domain) can be re-set to the current invocation's value without
// duplicating it. Pure.
func stripValuedFlag(argv []string, flag string) []string {
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == flag {
			// Skip the following value token too, if present and not itself a flag.
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, flag+"=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// setBoolFlag removes every form of a boolean flag from argv (`--flag`,
// `--flag=true`, `--flag=false`) and appends `--flag` when on, so a managed
// bool (--byoc-backend) follows this invocation like --pool does. Pure.
func setBoolFlag(argv []string, flag string, on bool) []string {
	out := make([]string, 0, len(argv)+1)
	for _, a := range argv {
		if a == flag || strings.HasPrefix(a, flag+"=") {
			continue
		}
		out = append(out, a)
	}
	if on {
		out = append(out, flag)
	}
	return out
}

// validatePoolJoinBYOC rejects --byoc with --base-domain: a BYOC backend
// serves no base domain (#2262), so the pair is a contradiction the operator
// should see at join time rather than as a warning in the daemon log.
func validatePoolJoinBYOC(byoc bool, baseDomain string) error {
	if byoc && baseDomain != "" {
		return fmt.Errorf("--byoc cannot be combined with --base-domain: a BYOC backend serves no base domain; the control plane owns its public domains (#2262)")
	}
	return nil
}

// resolvePoolDaemonArgv builds the daemon ExecStart argv for the pool drop-in.
// It PRESERVES the host's existing daemon flags (#702) — so onboarding a host
// that already runs e.g. `--app-hosting --network-subnet <cidr>` doesn't
// silently drop them — then re-sets the managed flags (--pool, --base-domain)
// to this invocation's values, and finally appends any operator --daemon-flag
// overrides. When no existing ExecStart is readable (fresh host), the minimal
// baseline is used. Pure.
func resolvePoolDaemonArgv(current []string, found bool, pool, baseDomain string, extra []string) []string {
	var argv []string
	if found && len(current) >= 2 {
		argv = append(argv, current...)
	} else {
		argv = append(argv, minimalDaemonArgv()...)
	}
	// Re-set the flags we own so re-running is idempotent and value-updates take.
	argv = stripValuedFlag(argv, "--pool")
	argv = stripValuedFlag(argv, "--base-domain")
	if pool != "" {
		argv = append(argv, "--pool", pool)
	}
	if baseDomain != "" {
		argv = append(argv, "--base-domain", baseDomain)
	}
	argv = append(argv, extra...)
	return argv
}

// resolvePoolJoinToken resolves the scoped join token from the three
// sources pool join accepts (#1961), in precedence order:
//
//  1. --token-file — read and trimmed, mirroring `cloud enroll`'s own
//     --token-file semantics (internal/cmd/cloud.go) so there is one
//     behaviour across the CLI to learn. An empty (or missing) file is
//     always an error here, even if a lower-precedence source could
//     otherwise supply a token — a provisioner that got the path wrong
//     should see that immediately, not silently fall through.
//  2. $CONTAINARIUM_TUNNEL_TOKEN — the SAME env var `containarium tunnel`
//     itself reads (internal/cmd/tunnel.go) and the same one this command
//     writes into tunnelTokenSecretFile's EnvironmentFile= for the tunnel
//     unit to consume. It's semantically the same tunnel-handshake token,
//     just supplied ahead of time instead of via that generated file, so
//     reusing the name (rather than minting a pool-join-specific one) is
//     the least surprising choice. /proc/<pid>/environ is owner-only
//     (0400), unlike the world-readable (0444) /proc/<pid>/cmdline an
//     argv-supplied --token ends up in.
//  3. --token — kept for interactive use and backward compatibility.
//
// Pure aside from the token-file read, so it's unit-tested without any
// systemd/root machinery.
func resolvePoolJoinToken(tokenFlag, tokenFile string) (string, error) {
	if tokenFile != "" {
		tokenBytes, err := os.ReadFile(tokenFile) // #nosec G304 -- operator-provided token path
		if err != nil {
			return "", fmt.Errorf("read --token-file: %w", err)
		}
		token := strings.TrimSpace(string(tokenBytes))
		if token == "" {
			return "", fmt.Errorf("--token-file %q is empty", tokenFile)
		}
		return token, nil
	}
	if envToken := strings.TrimSpace(os.Getenv("CONTAINARIUM_TUNNEL_TOKEN")); envToken != "" {
		return envToken, nil
	}
	if tokenFlag != "" {
		return tokenFlag, nil
	}
	return "", fmt.Errorf("--token, --token-file, or $CONTAINARIUM_TUNNEL_TOKEN is required (the scoped join token)")
}

// currentDaemonArgv reads the effective daemon ExecStart via systemctl. Returns
// (nil, false) when the unit doesn't exist / isn't readable / isn't recognized
// — the caller then falls back to the minimal baseline (and warns).
func currentDaemonArgv() ([]string, bool) {
	out, err := exec.Command("systemctl", "show", "-p", "ExecStart", "--value", "containarium").Output()
	if err != nil {
		return nil, false
	}
	return parseExecStartArgv(string(out))
}

func runPoolJoin(cmd *cobra.Command, args []string) error {
	if len(poolJoinSentinels) == 0 {
		return fmt.Errorf("--sentinel is required (the sentinel host:port this host dials; repeatable with --region auto)")
	}
	pins, err := resolvePoolJoinPins(poolJoinSentinelPins)
	if err != nil {
		return err
	}
	token, err := resolvePoolJoinToken(poolJoinToken, poolJoinTokenFile)
	if err != nil {
		return err
	}
	poolJoinToken = token
	if poolJoinPublicHostname != "" && poolJoinPublicPort == 0 {
		return fmt.Errorf("--public-port is required when --public-hostname is set")
	}
	if err := validatePoolJoinBYOC(poolJoinBYOC, poolJoinBaseDomain); err != nil {
		return err
	}
	if poolJoinSentinelAuthSecret != "" && len(poolJoinSentinelAuthSecret) < 32 {
		return fmt.Errorf("--sentinel-auth-secret must be at least 32 characters (got %d)", len(poolJoinSentinelAuthSecret))
	}
	spotID := poolJoinSpotID
	if spotID == "" {
		h, err := os.Hostname()
		if err != nil || h == "" {
			return fmt.Errorf("--spot-id is required (could not derive a default from the hostname)")
		}
		spotID = h
	}

	// Resolve which sentinel to dial (#699). With one candidate this is a no-op;
	// with several + --region auto the host probes RTT and self-selects the
	// closest (latency can only be measured from here, not the control plane).
	cands, err := parseSentinelCandidates(poolJoinSentinels)
	if err != nil {
		return err
	}
	chosen, rows, err := resolveSentinel(cands, poolJoinRegion, nil)
	if err != nil {
		return err
	}
	if len(rows) > 0 { // probed (--region auto with >1 candidate)
		fmt.Printf("# Sentinel RTT probe:\n%s", formatRTTTable(rows))
	}
	if len(cands) > 1 {
		fmt.Printf("# Selected sentinel %s (region %q)\n", chosen.Addr, chosen.Region)
	}
	sentinelAddr := chosen.Addr

	// Preserve the host's existing daemon flags (#702): read the effective
	// ExecStart and carry its flags forward, rather than resetting to a minimal
	// command and silently dropping e.g. --app-hosting / --network-subnet.
	current, found := currentDaemonArgv()
	daemonArgv := setBoolFlag(resolvePoolDaemonArgv(current, found, poolJoinPool, poolJoinBaseDomain, poolJoinDaemonFlags),
		"--byoc-backend", poolJoinBYOC)
	authSecretFile := ""
	if poolJoinSentinelAuthSecret != "" {
		authSecretFile = sentinelAuthSecretFile
	} else if existing := findExistingSentinelAuthSecretFile(sentinelAuthSecretCandidatePaths()); existing != "" {
		// Already durably provisioned per docs/SENTINEL-AUTH-SECRET.md — you
		// set this once, not on every join. Keep the drop-in referencing the
		// existing file (below) instead of silently dropping its
		// EnvironmentFile= line on a re-join, and skip the false-positive
		// warning (#959). poolJoinSentinelAuthSecret stays "" — the write
		// step below must not overwrite this file with an empty secret.
		authSecretFile = existing
		fmt.Printf("# Sentinel auth secret already provisioned at %s (#959); keeping it as-is.\n", existing)
	}
	dropIn := renderPoolDropIn(daemonArgv, authSecretFile)
	if !found {
		fmt.Println("# WARNING: could not read an existing daemon ExecStart.")
		fmt.Println("#   Using the minimal baseline (--rest --jwt-secret-file). If this host")
		fmt.Println("#   already ran the daemon with extra flags (e.g. --app-hosting,")
		fmt.Println("#   --network-subnet), pass them via --daemon-flag to preserve them.")
	} else {
		fmt.Printf("# Preserving existing daemon ExecStart flags; resulting command:\n#   %s\n", strings.Join(daemonArgv, " "))
	}
	if authSecretFile == "" {
		fmt.Println("# WARNING: --sentinel-auth-secret not set (and $CONTAINARIUM_SENTINEL_AUTH_SECRET is")
		fmt.Println("#   empty). This host will join the tunnel but the sentinel's keysync/certsync")
		fmt.Println("#   requests to it will be rejected with 401 — SSH to containers on this host")
		fmt.Println("#   will silently never work (#687). Pass --sentinel-auth-secret matching the")
		fmt.Println("#   sentinel's value to fix this now, or re-run with it set later.")
	}
	tunnel := renderTunnelUnit(tunnelUnitParams{
		SentinelAddr:   sentinelAddr,
		SpotID:         spotID,
		Ports:          poolJoinPorts,
		Pool:           poolJoinPool,
		PublicHostname: poolJoinPublicHostname,
		PublicPort:     poolJoinPublicPort,
		SentinelPins:   pins,
	})

	if poolJoinDryRun {
		fmt.Printf("# would ensure the canonical daemon unit (%s) + JWT secret\n", systemdServicePath)
		fmt.Printf("# would install and enable %s, the in-host WAF process (left alone if masked)\n\n", wafunit.Name)
		if poolJoinSentinelAuthSecret != "" {
			fmt.Printf("# %s (mode 0600, contents redacted)\nCONTAINARIUM_SENTINEL_AUTH_SECRET=<redacted, %d bytes>\n\n", authSecretFile, len(poolJoinSentinelAuthSecret))
		} else if authSecretFile != "" {
			fmt.Printf("# %s already provisioned (#959) — would keep the existing secret, not rewrite it\n\n", authSecretFile)
		}
		fmt.Printf("# %s (mode 0600, contents redacted)\nCONTAINARIUM_TUNNEL_TOKEN=<redacted, %d bytes>\n\n", tunnelTokenSecretFile, len(poolJoinToken))
		fmt.Printf("# %s\n%s\n", daemonDropIn, dropIn)
		fmt.Printf("# %s\n%s\n", tunnelUnitPath, tunnel)
		fmt.Println("# (dry-run: nothing written; re-run without --dry-run as root to apply)")
		return nil
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("this command requires root privileges (use sudo), or pass --dry-run to preview")
	}

	// 1. Canonical hardened daemon unit + JWT secret (shared with `service install`).
	if err := ensureDaemonUnitAndSecret(); err != nil {
		return err
	}
	// 1b. Sentinel HMAC auth secret (#687) — root-only, referenced by the
	// drop-in's EnvironmentFile= rather than embedded in it. Only written
	// when THIS invocation was actually given a value: an already-provisioned
	// file found above (authSecretFile set, poolJoinSentinelAuthSecret still
	// "") must be left untouched, not overwritten with an empty secret (#959).
	if poolJoinSentinelAuthSecret != "" {
		if err := os.MkdirAll("/etc/containarium", 0700); err != nil {
			return fmt.Errorf("create config directory: %w", err)
		}
		content := fmt.Sprintf("CONTAINARIUM_SENTINEL_AUTH_SECRET=%s\n", poolJoinSentinelAuthSecret)
		if err := secretfile.Write(authSecretFile, []byte(content)); err != nil {
			return fmt.Errorf("write sentinel auth secret file: %w", err)
		}
	}
	// 1c. Tunnel-handshake token (#935) — root-only, referenced by the
	// tunnel unit's EnvironmentFile= rather than embedded in its
	// world-readable ExecStart line.
	if err := os.MkdirAll("/etc/containarium", 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	tokenContent := fmt.Sprintf("CONTAINARIUM_TUNNEL_TOKEN=%s\n", poolJoinToken)
	if err := secretfile.Write(tunnelTokenSecretFile, []byte(tokenContent)); err != nil {
		return fmt.Errorf("write tunnel token secret file: %w", err)
	}
	// 2. --pool drop-in on the daemon unit.
	// #nosec G301 -- systemd drop-in dir, world-readable config by convention (no secrets)
	if err := os.MkdirAll(daemonDropInDir, 0755); err != nil {
		return fmt.Errorf("create drop-in dir: %w", err)
	}
	// #nosec G306 -- systemd unit/drop-in, world-readable config by convention (matches `service install`); no secrets
	if err := os.WriteFile(daemonDropIn, []byte(dropIn), 0644); err != nil {
		return fmt.Errorf("write pool drop-in: %w", err)
	}
	// 3. Tunnel unit (dials the sentinel; this is what joins the pool).
	// #nosec G306 -- systemd unit, world-readable config by convention; no secrets (the token lives in the unit but is operator-scoped, same as the manual install)
	if err := os.WriteFile(tunnelUnitPath, []byte(tunnel), 0644); err != nil {
		return fmt.Errorf("write tunnel unit: %w", err)
	}
	// 4. Reload + enable --now both, idempotently. Unit names are fixed
	// literals (not user input), kept as separate calls so the args are
	// constant.
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	// ensureDaemonUnitAndSecret wrote the incusd CPU-weight drop-in; apply it
	// to the already-running incusd too (#2284) — same as `service install`.
	applyPlatformCPUWeightNow()
	convergeWAFUnit()
	if err := exec.Command("systemctl", "enable", "--now", "containarium").Run(); err != nil {
		return fmt.Errorf("systemctl enable --now containarium: %w", err)
	}
	tunnelStartedAt := time.Now().Add(-2 * time.Second) // small skew allowance
	if err := exec.Command("systemctl", "enable", "--now", "containarium-tunnel").Run(); err != nil {
		return fmt.Errorf("systemctl enable --now containarium-tunnel: %w", err)
	}

	// 5. Capability self-check (deploy-contract): refuse to report "joined" if
	// this host can't actually run the daemon's user management. NOTE: run
	// from this (root) process, so it catches missing paths / incus / useradd
	// / non-root — but NOT the daemon-unit capability trap (this shell has
	// full caps). The daemon's own startup self-check is the definitive
	// unit-constrained check.
	fmt.Println()
	fmt.Println("Host capability self-check (containarium doctor):")
	if failed := printDoctor(hostDoctorChecks()); failed > 0 {
		return fmt.Errorf("pool join: %d required capability check(s) FAILED — units were installed but this host is NOT a healthy pool member yet; fix the above and re-run", failed)
	}

	// Host security posture (#1103) — printed loudly at the moment this host
	// joins the pool, not just discoverable later via a separate `doctor` run
	// or the cloud webui. Advisory only, same as `doctor`: it does not block
	// the join. The metadata block goes first so the posture printed reports
	// whether it took, not the state just before it ran (#2298).
	applyMetadataBlock(cmd, hostharden.DefaultBridge)
	printPosture(hostcheck.RunPosture())

	// 5b. Verify the tunnel handshake was actually ACCEPTED before claiming
	// the host joined (#1051). Everything above is host-side: units enabled,
	// capabilities present. None of it asks the sentinel whether it took the
	// tunnel, which is why a host rejected on every reconnect for 11 days
	// still saw "Joined pool" and exit 0.
	fmt.Println()
	fmt.Println("Verifying the sentinel accepted the tunnel...")
	outcome, detail := waitForTunnelHandshake(readUnitJournal, "containarium-tunnel",
		tunnelStartedAt, 20*time.Second, time.Second)
	switch outcome {
	case tunnelHandshakeRejected:
		return tunnelRejectedError(sentinelAddr, spotID, detail)
	case tunnelHandshakeRegistered:
		fmt.Printf("  ✓ sentinel accepted the tunnel (%s)\n", detail)
	default:
		// Not a failure: journald may be absent, or the first handshake may
		// still be in flight. Say so plainly rather than implying success —
		// an unverified join is exactly what this check exists to stop being
		// silent.
		fmt.Fprintf(cmd.ErrOrStderr(),
			"  ⚠ could not confirm the tunnel handshake within 20s — the units are installed, but this\n"+
				"    host is not confirmed joined. Check with:\n"+
				"      sudo journalctl -u containarium-tunnel -n 50\n"+
				"    A repeating \"handshake rejected\" there means the join token needs registering on the\n"+
				"    sentinel (`containarium sentinel register-token`); re-running `pool join` will not help,\n"+
				"    because join tokens do not expire.\n")
	}

	fmt.Println()
	fmt.Printf("Joined pool %q via sentinel %s (spot-id %s).\n", poolJoinPool, sentinelAddr, spotID)

	// 6. Cloud self-registration (opt-in, --cloud-control-plane). Chains the
	// same join token into `cloud enroll` so a BYOC host shows up in the
	// cloud's own host list right away, instead of tunnel-connected-but-
	// invisible until an operator separately discovers and runs `cloud
	// enroll` by hand (containarium-cloud#799). Best-effort: the tunnel is
	// already joined by this point regardless of how this goes.
	if cp := strings.TrimSpace(poolJoinCloudControlPlane); cp != "" {
		fmt.Println()
		if err := cloudEnrollAfterPoolJoin(cmd, cp, poolJoinToken, "tunnel-"+spotID, poolJoinCloudInsecure); err != nil {
			// A refusal here is expected when the host already runs other orgs'
			// cloud-managed containers (cloud #1006) — surface --adopt-foreign
			// as the deliberate way through, since the automated join
			// intentionally never sets it.
			fmt.Fprintf(cmd.ErrOrStderr(), "⚠ cloud enrollment failed (%v)\n  the tunnel is joined regardless; re-run `containarium cloud enroll --control-plane %s --token-file <token-file> --oss-backend-id tunnel-%s` once fixed\n  (if the cloud refused because this host already runs OTHER organizations' containers, add --adopt-foreign only if that co-residency is intended)\n", err, cp, spotID)
		}
	}

	fmt.Println()
	fmt.Println("  Daemon:  sudo systemctl status containarium")
	fmt.Println("  Tunnel:  sudo systemctl status containarium-tunnel")
	fmt.Println("  Verify:  containarium pool list --server http://localhost:8080")
	fmt.Println()
	fmt.Println("NOTE (MVP): scoped-token minting and binary fetch are not yet wired.")
	return nil
}

// cloudEnrollAfterPoolJoin redeems the same join token used for the tunnel
// handshake against a cloud control plane's EnrollHost, mirroring `cloud
// enroll` (internal/cmd/cloud.go) — the join-token format (`<host_id>.
// <secret>`) is shared between the two steps, so no separate token is
// needed. Mints a driver token best-effort (same as `cloud enroll`); a
// mint failure is a warning inside cloud.Enroll's caller pattern, not
// treated as fatal here either.
func cloudEnrollAfterPoolJoin(cmd *cobra.Command, controlPlane, token, ossBackendID string, insecure bool) error {
	opts := cloud.EnrollOptions{OSSBackendID: ossBackendID}
	if driverTok, mintErr := mintDriverToken(defaultDaemonJWTSecretFile, 30*24*time.Hour); mintErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "⚠ no driver token minted (%v)\n  host will cloud-enroll but the cloud can't place workloads on it yet\n", mintErr)
	} else {
		opts.DriverToken = driverTok
	}

	hostID, bearer, err := cloud.Enroll(cmd.Context(), controlPlane, token, insecure, opts)
	if err != nil {
		return err
	}
	cfg := &cloud.Config{
		ControlPlane: controlPlane,
		HostID:       hostID,
		Token:        bearer,
		Insecure:     insecure,
		JWTSecretFile: func() string {
			if opts.DriverToken == "" {
				return ""
			}
			return defaultDaemonJWTSecretFile
		}(),
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	path, err := cloud.DefaultPath()
	if err != nil {
		return err
	}
	if err := cloud.Save(path, cfg); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "✓ also enrolled with cloud control plane %s\n  host-id: %s\n  config:  %s (restart the daemon to start actuating + reporting)\n",
		controlPlane, hostID, path)
	return nil
}
