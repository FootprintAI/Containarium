package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	pgConfPath = "/etc/postgresql/16/main/postgresql.conf"
	pgHbaPath  = "/etc/postgresql/16/main/pg_hba.conf"

	// hbaMarker tags every pg_hba.conf line this code writes, so a later run
	// can find and remove exactly those lines and nothing an operator added.
	hbaMarker = "# containarium-core"

	// replaceHBAScript replaces the managed lines of a pg_hba.conf with the
	// given ones. Arguments: the file, the tag that ends a managed line, the
	// exact lines that are managed although they have no tag (one argument,
	// separated by newlines), then the new lines.
	// The result is built next to the file and moved over it, so a failure
	// part-way leaves the old rules, not a file with none; cp -p keeps the
	// owner and mode Postgres needs.
	replaceHBAScript = `set -e
nl=$'\n'
f=$1 tag=$2 untagged=$nl$3$nl; shift 3
tmp=$f.containarium
cp -p "$f" "$tmp"
while IFS= read -r l || [ -n "$l" ]; do
  case $l in *"$tag") continue ;; esac
  case $untagged in *"$nl$l$nl"*) continue ;; esac
  printf '%s\n' "$l"
done <"$f" >"$tmp"
printf '%s\n' "$@" >>"$tmp"
mv -f "$tmp" "$f"`
)

var (
	// postgresProbeAttempts and postgresProbeRetryDelay bound how long a fresh
	// Postgres gets to accept the daemon's first login after a restart.
	postgresProbeAttempts   = 5
	postgresProbeRetryDelay = 2 * time.Second
	postgresRoleName        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	localAddrFor            = defaultLocalAddrFor // overridden in tests
)

// defaultLocalAddrFor returns the source address the kernel would use to reach
// remote. A UDP "connection" sends nothing; it only makes the kernel pick a
// route, which is exactly the address Postgres will see the daemon connect from
// (the bridge address). Reading it beats assuming the gateway is ".1".
func defaultLocalAddrFor(remote string) (string, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(remote, strconv.Itoa(DefaultPostgresPort)))
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	addr, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return "", fmt.Errorf("no local address towards %s", remote)
	}
	return addr.IP.String(), nil
}

// postgresHBALines returns the pg_hba.conf lines that let exactly the core
// clients in: the daemon, for the databases its role owns, and the metrics
// container's Grafana for its own database. Each is one address (/32) and uses
// scram-sha-256. grafanaIP may be empty, in which case only the daemon line is
// returned.
//
// Every value ends up inside a shell command, so each is validated first:
// addresses must parse as IPv4 and the role name must be a plain identifier.
func postgresHBALines(user, daemonIP, grafanaIP string) ([]string, error) {
	if !postgresRoleName.MatchString(user) {
		return nil, fmt.Errorf("postgres role %q is not a plain identifier", user)
	}
	d, err := ipv4(daemonIP)
	if err != nil {
		return nil, fmt.Errorf("daemon address: %w", err)
	}
	lines := []string{hbaLine("all", user, d)}
	if grafanaIP != "" {
		g, err := ipv4(grafanaIP)
		if err != nil {
			return nil, fmt.Errorf("metrics container address: %w", err)
		}
		lines = append(lines, hbaLine(grafanaDBName, user, g))
	}
	return lines, nil
}

func ipv4(s string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("%q is not an IPv4 address", s)
	}
	return ip.To4().String(), nil
}

func hbaLine(db, user, ip string) string {
	return fmt.Sprintf("host    %-15s %-15s %-18s scram-sha-256   %s", db, user, ip+"/32", hbaMarker)
}

// postgresHBABroadLine is the original subnet-wide rule, kept only as the
// fallback when the scoped rules cannot be applied or the daemon cannot log in.
func postgresHBABroadLine(cidr string) string {
	return postgresHBAUntaggedBroadLine(cidr) + "   " + hbaMarker
}

// postgresHBAUntaggedBroadLine is that rule as releases before #4257 wrote it.
func postgresHBAUntaggedBroadLine(cidr string) string {
	return fmt.Sprintf("host    all             all             %s            md5", cidr)
}

// subnetSpellings returns the ways an earlier run may have written the core
// subnet: cidr as configured, its network form, and the bridge's own address
// with the same prefix. The configured value is normally the bridge address
// ("10.100.0.1/24"), but the network form when looking it up failed, so one
// start can differ from the next. bridgeIP may be empty.
//
// The bridge address also decides a subnet the configured value does not name:
// when the bridge cannot be looked up the daemon falls back to the built-in
// default CIDR, while the untagged rule an earlier release left holds the
// subnet the bridge is really on (#4696).
func subnetSpellings(cidr, bridgeIP string) []string {
	out := []string{cidr}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return out
	}
	out = append(out, network.String())
	ip := net.ParseIP(strings.TrimSpace(bridgeIP))
	if ip == nil || ip.To4() == nil {
		return out
	}
	ones, _ := network.Mask.Size()
	if network.Contains(ip) {
		return append(out, fmt.Sprintf("%s/%d", ip, ones))
	}
	bridgeCIDR := fmt.Sprintf("%s/%d", ip, ones)
	if _, bridgeNet, err := net.ParseCIDR(bridgeCIDR); err == nil {
		return append(out, bridgeCIDR, bridgeNet.String())
	}
	return out
}

// grafanaClientIP is the address Grafana will connect from: the metrics
// container's actual address if it already exists, otherwise the address it is
// pinned to when it is created. Empty when neither is known.
func (cs *CoreServices) grafanaClientIP() string {
	if info, err := cs.incusClient.GetContainer(CoreVictoriaMetricsContainer); err == nil && info != nil && info.IPAddress != "" {
		return info.IPAddress
	}
	ip, err := coreStaticIP(cs.config.NetworkCIDR, CoreVictoriaMetricsContainer)
	if err != nil {
		return ""
	}
	return ip
}

// configurePostgresAccess is the access half of first-time setup: it turns on
// connection logging and writes pg_hba.conf so that only the core clients, not
// every box on the bridge, can try to log in.
//
// Tenants share the bridge with the core containers, and the previous rule
// admitted the whole subnet, so any tenant could reach a login prompt for the
// platform database. This narrows it to the daemon and Grafana.
//
// A wrong rule would lock the daemon out of its own database, and pg_isready
// (which waitForPostgres runs) cannot see that, so after applying the scoped
// rules it logs in as the daemon would. If that fails, the scoped lines are
// removed and the subnet rule is written instead: the install keeps working
// exactly as it did before, and the ERROR says what to look at. limited reports
// which of the two is in place.
//
// It can run any number of times on one container (#4257): each run replaces the
// lines earlier runs wrote, the subnet rule included.
func (cs *CoreServices) configurePostgresAccess(ctx context.Context) (limited bool, err error) {
	if err := cs.incusClient.Exec(CorePostgresContainer, []string{
		"bash", "-c", fmt.Sprintf("grep -q '^log_connections' %s || echo 'log_connections = on' >> %s", pgConfPath, pgConfPath),
	}); err != nil {
		return false, fmt.Errorf("failed to update postgresql.conf: %w", err)
	}

	daemonIP, err := localAddrFor(cs.postgresIP)
	if err != nil {
		log.Printf("Warning: not limiting pg_hba.conf to the core clients: cannot tell which address the daemon connects from (%v); using the subnet-wide rule", err)
		return false, cs.applyBroadHBA(ctx)
	}
	lines, err := postgresHBALines(cs.config.PostgresUser, daemonIP, cs.grafanaClientIP())
	if err != nil {
		log.Printf("Warning: not limiting pg_hba.conf to the core clients: %v; using the subnet-wide rule", err)
		return false, cs.applyBroadHBA(ctx)
	}

	if err := cs.replaceManagedHBA(lines...); err != nil {
		return false, err
	}
	if err := cs.restartPostgresAndWait(ctx); err != nil {
		return false, err
	}

	if err := cs.probeDaemonLogin(ctx); err != nil {
		log.Printf("ERROR: the daemon cannot log in to PostgreSQL with the pg_hba.conf rules limited to %s (%v); "+
			"falling back to the subnet-wide rule. Check which address the daemon connects from.", daemonIP, err)
		return false, cs.applyBroadHBA(ctx)
	}

	log.Printf("PostgreSQL access limited to the daemon (%s) and the metrics container (%q); connection logging on", daemonIP, cs.grafanaClientIP())
	return true, nil
}

// applyBroadHBA puts the original subnet-wide rule in place of the managed
// lines. The scoped ones must go: pg_hba.conf is first-match, so one that still
// matches the daemon would keep rejecting it in front of the fallback.
func (cs *CoreServices) applyBroadHBA(ctx context.Context) error {
	if err := cs.replaceManagedHBA(postgresHBABroadLine(cs.config.NetworkCIDR)); err != nil {
		return err
	}
	return cs.restartPostgresAndWait(ctx)
}

// replaceManagedHBA makes lines the only pg_hba.conf lines written by this
// code, whatever earlier runs left. Other lines are kept as they are.
func (cs *CoreServices) replaceManagedHBA(lines ...string) error {
	// The daemon runs on the host, so its address towards Postgres is the
	// bridge's. Unknown means no scoped rules either: the caller falls back.
	bridgeIP, err := localAddrFor(cs.postgresIP)
	if err != nil {
		bridgeIP = ""
	}
	var untagged []string
	for _, cidr := range subnetSpellings(cs.config.NetworkCIDR, bridgeIP) {
		untagged = append(untagged, postgresHBAUntaggedBroadLine(cidr))
	}
	cmd := append([]string{
		"bash", "-c", replaceHBAScript, "bash",
		pgHbaPath, hbaMarker, strings.Join(untagged, "\n"),
	}, lines...)
	if err := cs.incusClient.Exec(CorePostgresContainer, cmd); err != nil {
		return fmt.Errorf("failed to update pg_hba.conf: %w", err)
	}
	return nil
}

func (cs *CoreServices) restartPostgresAndWait(ctx context.Context) error {
	if err := cs.incusClient.Exec(CorePostgresContainer, []string{"systemctl", "restart", "postgresql"}); err != nil {
		return fmt.Errorf("failed to restart postgresql: %w", err)
	}
	return cs.waitForPostgres(ctx)
}

// probeDaemonLogin logs in the way the daemon will, retrying briefly because a
// just-restarted Postgres can refuse connections for a moment.
func (cs *CoreServices) probeDaemonLogin(ctx context.Context) error {
	var err error
	for i := 0; i < postgresProbeAttempts; i++ {
		if err = cs.daemonLogin(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(postgresProbeRetryDelay):
		}
	}
	return err
}

// daemonLogin tries one login the way the daemon will.
func (cs *CoreServices) daemonLogin(ctx context.Context) error {
	if cs.pgLoginProbe != nil {
		return cs.pgLoginProbe(ctx)
	}
	return cs.postgresLogin(ctx)
}

// postgresLogin opens one real connection over the network with the daemon's
// credentials and pings it.
func (cs *CoreServices) postgresLogin(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return pgxPing(ctx, pgPingArgs{
		Host:     net.JoinHostPort(cs.postgresIP, strconv.Itoa(DefaultPostgresPort)),
		User:     cs.config.PostgresUser,
		Password: cs.config.PostgresPassword,
		Database: cs.config.PostgresDB,
	})
}
