package server

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
)

func TestPostgresHBALines(t *testing.T) {
	t.Run("daemon and grafana only, each a /32, scram, tagged", func(t *testing.T) {
		got, err := postgresHBALines("containarium", "10.100.0.1", "10.100.0.239")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 {
			t.Fatalf("got %d lines, want 2: %v", len(got), got)
		}
		want := []struct{ db, ip string }{{"all", "10.100.0.1/32"}, {"grafana", "10.100.0.239/32"}}
		for i, w := range want {
			f := strings.Fields(got[i])
			// host <db> <user> <addr> <method> # tag
			if len(f) < 5 || f[0] != "host" || f[1] != w.db || f[2] != "containarium" || f[3] != w.ip || f[4] != "scram-sha-256" {
				t.Errorf("line %d = %q, want host %s containarium %s scram-sha-256", i, got[i], w.db, w.ip)
			}
			if !strings.HasSuffix(got[i], hbaMarker) {
				t.Errorf("line %d is not tagged %q, so the fallback could not find it: %q", i, hbaMarker, got[i])
			}
		}
	})
	t.Run("no grafana address → the daemon line only", func(t *testing.T) {
		got, err := postgresHBALines("containarium", "10.100.0.1", "")
		if err != nil || len(got) != 1 {
			t.Fatalf("lines=%v err=%v; want exactly the daemon line", got, err)
		}
	})
	t.Run("a subnet-wide rule is never produced", func(t *testing.T) {
		got, _ := postgresHBALines("containarium", "10.100.0.1", "10.100.0.239")
		for _, l := range got {
			if strings.Contains(l, "/24") || strings.Contains(l, "/16") || strings.Contains(l, "0.0.0.0") {
				t.Errorf("line allows more than one address: %q", l)
			}
		}
	})
	t.Run("values that reach a shell are validated", func(t *testing.T) {
		for _, tc := range []struct{ name, user, daemon, grafana string }{
			{"empty daemon address", "containarium", "", "10.100.0.239"},
			{"daemon not an IP", "containarium", "10.100.0.1; rm -rf /", ""},
			{"daemon is IPv6", "containarium", "fe80::1", ""},
			{"grafana not an IP", "containarium", "10.100.0.1", "x' >> /etc/passwd #"},
			{"user with a quote", "o'brien", "10.100.0.1", ""},
			{"user with a space", "two words", "10.100.0.1", ""},
			{"empty user", "", "10.100.0.1", ""},
		} {
			if got, err := postgresHBALines(tc.user, tc.daemon, tc.grafana); err == nil {
				t.Errorf("%s: expected an error, got lines %v", tc.name, got)
			}
		}
	})
}

// hbaOperatorLines is what pg_hba.conf holds before this code touches it: lines
// that must survive every rewrite.
const hbaOperatorLines = "local   all             postgres                                peer\n" +
	"# added by an operator\n" +
	"host    reports         reader          192.0.2.7/32            scram-sha-256\n"

// hbaFile stands in for the container's pg_hba.conf. Commands that name the
// real path are run by a real bash against a temporary file, so tests assert on
// what the file ends up holding, not on how the command was spelled.
type hbaFile struct {
	path string
}

func newHBAFile(t *testing.T) *hbaFile {
	t.Helper()
	f := &hbaFile{path: filepath.Join(t.TempDir(), "pg_hba.conf")}
	f.write(t, hbaOperatorLines)
	return f
}

func (f *hbaFile) write(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(f.path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func (f *hbaFile) read(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// exec runs cmd against the temporary file if it names pg_hba.conf.
func (f *hbaFile) exec(cmd []string) error {
	if !strings.Contains(strings.Join(cmd, " "), pgHbaPath) {
		return nil
	}
	args := make([]string, len(cmd))
	for i, a := range cmd {
		args[i] = strings.ReplaceAll(a, pgHbaPath, f.path)
	}
	return exec.Command(args[0], args[1:]...).Run()
}

// accessBox records every command run in the Postgres container and serves a
// scripted metrics container. failRestart makes the Postgres restart fail.
type accessBox struct {
	*incustest.MockBackend
	execs       []string
	hba         *hbaFile
	failRestart bool
}

func newAccessBox(t *testing.T, vm *incus.ContainerInfo) *accessBox {
	b := &accessBox{MockBackend: incustest.NewMockBackend(), hba: newHBAFile(t)}
	if vm != nil {
		b.Containers[CoreVictoriaMetricsContainer] = vm
	}
	b.ExecFunc = func(_ string, cmd []string) error {
		line := strings.Join(cmd, " ")
		b.execs = append(b.execs, line)
		if b.failRestart && line == "systemctl restart postgresql" {
			return &incus.ExitError{Code: 1}
		}
		return b.hba.exec(cmd)
	}
	return b
}

// rules counts the pg_hba.conf lines containing substr.
func (b *accessBox) rules(t *testing.T, substr string) int {
	t.Helper()
	return strings.Count(b.hba.read(t), substr)
}

func (b *accessBox) ran(substr string) int {
	n := 0
	for _, e := range b.execs {
		if strings.Contains(e, substr) {
			n++
		}
	}
	return n
}

func (b *accessBox) restarts() int { return b.ran("systemctl restart postgresql") }

func newAccessServices(t *testing.T, b *accessBox, daemonIP string, daemonErr error, probe func(context.Context) error) *CoreServices {
	t.Helper()
	oldAddr, oldDelay := localAddrFor, postgresProbeRetryDelay
	localAddrFor = func(string) (string, error) { return daemonIP, daemonErr }
	postgresProbeRetryDelay = 0
	t.Cleanup(func() { localAddrFor, postgresProbeRetryDelay = oldAddr, oldDelay })

	cs := NewCoreServices(b, CoreServicesConfig{NetworkCIDR: "10.100.0.0/24", PostgresPassword: "pw"})
	cs.postgresIP = "10.100.0.242"
	cs.pgLoginProbe = probe
	return cs
}

func TestConfigurePostgresAccess(t *testing.T) {
	ok := func(context.Context) error { return nil }

	t.Run("scoped to the daemon and the running metrics container", func(t *testing.T) {
		b := newAccessBox(t, &incus.ContainerInfo{Name: CoreVictoriaMetricsContainer, IPAddress: "10.100.0.50", State: "Running"})
		cs := newAccessServices(t, b, "10.100.0.1", nil, ok)

		if _, err := cs.configurePostgresAccess(context.Background()); err != nil {
			t.Fatal(err)
		}
		if b.rules(t, "10.100.0.1/32") != 1 || b.rules(t, "10.100.0.50/32") != 1 {
			t.Fatalf("expected one rule each for the daemon and the metrics container (its actual address); file:\n%s", b.hba.read(t))
		}
		if b.rules(t, "10.100.0.0/24") != 0 {
			t.Errorf("a subnet-wide rule was written:\n%s", b.hba.read(t))
		}
		if b.rules(t, "scram-sha-256   "+hbaMarker) != 2 {
			t.Errorf("rules must use scram-sha-256:\n%s", b.hba.read(t))
		}
		if b.ran("log_connections = on") != 1 {
			t.Errorf("connection logging was not turned on:\n%s", strings.Join(b.execs, "\n"))
		}
		if b.restarts() != 1 {
			t.Errorf("restarts = %d, want 1", b.restarts())
		}
	})

	t.Run("no metrics container yet → its pinned address", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, "10.100.0.1", nil, ok)

		if _, err := cs.configurePostgresAccess(context.Background()); err != nil {
			t.Fatal(err)
		}
		pinned, _ := coreStaticIP("10.100.0.0/24", CoreVictoriaMetricsContainer)
		if pinned == "" || b.rules(t, pinned+"/32") != 1 {
			t.Fatalf("expected a rule for the pinned address %q; file:\n%s", pinned, b.hba.read(t))
		}
	})

	t.Run("daemon cannot log in → falls back to the subnet rule and removes the scoped ones", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, "10.100.0.1", nil, func(context.Context) error { return errors.New("no pg_hba.conf entry") })

		if _, err := cs.configurePostgresAccess(context.Background()); err != nil {
			t.Fatalf("a failed lockout probe must not fail the install: %v", err)
		}
		if b.rules(t, "10.100.0.0/24") != 1 {
			t.Fatalf("fallback rule missing:\n%s", b.hba.read(t))
		}
		// The scoped lines must be removed, not left in front of the fallback:
		// pg_hba.conf is first-match, so a stale scoped line that still matches
		// the daemon would keep rejecting it.
		if b.rules(t, "10.100.0.1/32") != 0 {
			t.Errorf("scoped rules were not removed before the fallback:\n%s", b.hba.read(t))
		}
		if b.restarts() != 2 {
			t.Errorf("restarts = %d, want 2 (scoped, then fallback)", b.restarts())
		}
	})

	t.Run("daemon address cannot be determined → no scoped attempt", func(t *testing.T) {
		probeCalled := false
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, "", errors.New("no route"), func(context.Context) error { probeCalled = true; return nil })

		if _, err := cs.configurePostgresAccess(context.Background()); err != nil {
			t.Fatal(err)
		}
		if b.rules(t, "10.100.0.1/32") != 0 {
			t.Errorf("scoped rules written without knowing the daemon's address:\n%s", b.hba.read(t))
		}
		if b.rules(t, "10.100.0.0/24") != 1 {
			t.Errorf("fallback rule missing:\n%s", b.hba.read(t))
		}
		if probeCalled {
			t.Error("the login probe ran although nothing scoped was applied")
		}
	})

	t.Run("an unusable user name falls back instead of reaching a shell", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, "10.100.0.1", nil, ok)
		cs.config.PostgresUser = "o'brien"

		if _, err := cs.configurePostgresAccess(context.Background()); err != nil {
			t.Fatal(err)
		}
		if b.ran("o'brien") != 0 {
			t.Errorf("an unvalidated user name reached a command:\n%s", strings.Join(b.execs, "\n"))
		}
	})

	t.Run("a flaky first probe is retried before giving up", func(t *testing.T) {
		calls := 0
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, "10.100.0.1", nil, func(context.Context) error {
			calls++
			if calls < 3 {
				return errors.New("connection refused")
			}
			return nil
		})

		if _, err := cs.configurePostgresAccess(context.Background()); err != nil {
			t.Fatal(err)
		}
		if b.rules(t, "10.100.0.0/24") != 0 {
			t.Errorf("fell back although the third attempt succeeded:\n%s", b.hba.read(t))
		}
	})
}

// Setup can run more than once on one container (#4257): whatever an earlier run
// left behind, pg_hba.conf must end up with one copy of each managed line.
func TestConfigurePostgresAccess_RunAgain(t *testing.T) {
	const (
		daemonIP = "10.100.0.1"
		cidr     = "10.100.0.0/24"
	)
	login := func(err error) func(context.Context) error {
		return func(context.Context) error { return err }
	}
	pinned, err := coreStaticIP(cidr, CoreVictoriaMetricsContainer)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := postgresHBALines(DefaultPostgresUser, daemonIP, pinned)
	if err != nil {
		t.Fatal(err)
	}
	wantScoped := hbaOperatorLines + strings.Join(scoped, "\n") + "\n"
	// The untagged line releases before #4257 wrote as the fallback.
	const oldBroad = "host    all             all             10.100.0.0/24            md5"

	t.Run("two scoped runs leave one copy of each line", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, daemonIP, nil, login(nil))
		for run := 1; run <= 2; run++ {
			limited, err := cs.configurePostgresAccess(t.Context())
			if err != nil || !limited {
				t.Fatalf("run %d: limited=%t err=%v", run, limited, err)
			}
			if got := b.hba.read(t); got != wantScoped {
				t.Fatalf("after run %d pg_hba.conf is:\n%s\nwant:\n%s", run, got, wantScoped)
			}
		}
	})

	t.Run("a fallback that failed at the restart is replaced by the scoped lines", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, "", errors.New("no route"), login(nil))
		b.failRestart = true
		if _, err := cs.configurePostgresAccess(t.Context()); err == nil {
			t.Fatal("first run: the restart failed but no error was returned")
		}
		if b.rules(t, cidr) != 1 {
			t.Fatalf("precondition: the first run must leave the subnet rule:\n%s", b.hba.read(t))
		}

		b.failRestart = false
		localAddrFor = func(string) (string, error) { return daemonIP, nil }
		if _, err := cs.configurePostgresAccess(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := b.hba.read(t); got != wantScoped {
			t.Errorf("pg_hba.conf is:\n%s\nwant:\n%s", got, wantScoped)
		}
	})

	t.Run("lines an older release left are cleaned up", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, daemonIP, nil, login(nil))
		// No newline at the end: the last line must still be recognized.
		b.hba.write(t, hbaOperatorLines+oldBroad+"\n"+scoped[0]+"\n"+scoped[0]+"\n"+oldBroad)
		if _, err := cs.configurePostgresAccess(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := b.hba.read(t); got != wantScoped {
			t.Errorf("pg_hba.conf is:\n%s\nwant:\n%s", got, wantScoped)
		}
	})

	// The configured CIDR is the bridge's own address, or the network form when
	// that lookup fails, so the old line can hold the other spelling.
	for _, tc := range []struct{ name, daemonIP, configured, old string }{
		{"network form configured, old line has the gateway address", daemonIP, cidr, "10.100.0.1/24"},
		{"gateway address configured, old line has the network form", daemonIP, "10.100.0.1/24", cidr},
		{"the gateway is not the first address", "10.100.0.254", cidr, "10.100.0.254/24"},
		{"default CIDR configured after failed bridge lookup, old line has real subnet", "10.200.0.1", cidr, "10.200.0.0/24"},
		{"default CIDR configured after failed bridge lookup, old line has real gateway", "10.200.0.1", cidr, "10.200.0.1/24"},
	} {
		t.Run("an old subnet line in the other spelling is removed: "+tc.name, func(t *testing.T) {
			b := newAccessBox(t, nil)
			cs := newAccessServices(t, b, tc.daemonIP, nil, login(nil))
			cs.config.NetworkCIDR = tc.configured
			operator := hbaOperatorLines + "\n" +
				postgresHBAUntaggedBroadLine("192.0.2.0/24") + "\n" +
				postgresHBAUntaggedBroadLine("10.100.0.0/16") + "\n"
			b.hba.write(t, operator+postgresHBAUntaggedBroadLine(tc.old)+"\n")

			limited, err := cs.configurePostgresAccess(t.Context())
			if err != nil || !limited {
				t.Fatalf("limited=%t err=%v", limited, err)
			}
			lines, err := postgresHBALines(DefaultPostgresUser, tc.daemonIP, pinned)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := b.hba.read(t), operator+strings.Join(lines, "\n")+"\n"; got != want {
				t.Errorf("pg_hba.conf is:\n%s\nwant:\n%s", got, want)
			}
		})
	}

	t.Run("two fallback runs leave one subnet rule and say access is not limited", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, daemonIP, nil, login(errors.New("no pg_hba.conf entry")))
		want := hbaOperatorLines + postgresHBABroadLine(cidr) + "\n"
		for run := 1; run <= 2; run++ {
			limited, err := cs.configurePostgresAccess(t.Context())
			if err != nil || limited {
				t.Fatalf("run %d: limited=%t err=%v, want the fallback", run, limited, err)
			}
			if got := b.hba.read(t); got != want {
				t.Fatalf("after run %d pg_hba.conf is:\n%s\nwant:\n%s", run, got, want)
			}
		}
	})

	t.Run("the file keeps its mode and nothing is left next to it", func(t *testing.T) {
		b := newAccessBox(t, nil)
		cs := newAccessServices(t, b, daemonIP, nil, login(nil))
		if _, err := cs.configurePostgresAccess(t.Context()); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(b.hba.path)
		if err != nil || st.Mode().Perm() != 0o640 {
			t.Errorf("mode = %v err = %v, want 0640", st.Mode(), err)
		}
		if left, _ := os.ReadDir(filepath.Dir(b.hba.path)); len(left) != 1 {
			t.Errorf("files next to pg_hba.conf: %v", left)
		}
	})
}

// The pg_hba rule for Grafana names an address before the metrics container
// exists, so creation must actually put the container on that address.
func TestPinCoreIP(t *testing.T) {
	cs := NewCoreServices(incustest.NewMockBackend(), CoreServicesConfig{NetworkCIDR: "10.100.0.0/24"})

	t.Run("a pinned container gets its address on the core bridge", func(t *testing.T) {
		cfg := incus.ContainerConfig{Name: CoreVictoriaMetricsContainer}
		cs.pinCoreIP(&cfg, CoreVictoriaMetricsContainer)

		if cfg.NIC == nil || cfg.NIC.Name != "eth0" || cfg.NIC.IPv4Address != "10.100.0.243" || cfg.NIC.Network != coreBridgeName {
			t.Fatalf("NIC = %+v, want 10.100.0.243 on %s", cfg.NIC, coreBridgeName)
		}
		// The address the pg_hba rule names must be the one the container gets.
		if want := cs.grafanaClientIP(); want != cfg.NIC.IPv4Address {
			t.Errorf("grafanaClientIP() = %q but the container is pinned to %q", want, cfg.NIC.IPv4Address)
		}
	})
	for _, tc := range []struct{ name, want string }{
		{CoreCaddyContainer, "10.100.0.241"},
		{CorePostgresContainer, "10.100.0.242"},
		{CoreOTelCollectorContainer, "10.100.0.244"},
		{CoreSecurityContainer, "10.100.0.245"},
		{CoreGuacamoleContainer, "10.100.0.246"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := incus.ContainerConfig{Name: tc.name}
			cs.pinCoreIP(&cfg, tc.name)
			if cfg.NIC == nil || cfg.NIC.Name != "eth0" || cfg.NIC.IPv4Address != tc.want || cfg.NIC.Network != coreBridgeName {
				t.Fatalf("NIC = %+v, want %s on %s", cfg.NIC, tc.want, coreBridgeName)
			}
		})
	}
	t.Run("an unpinned container stays on DHCP", func(t *testing.T) {
		cfg := incus.ContainerConfig{Name: "unknown-container"}
		cs.pinCoreIP(&cfg, cfg.Name)
		if cfg.NIC != nil {
			t.Fatalf("NIC = %+v, want none", cfg.NIC)
		}
	})
	t.Run("an address that cannot be computed falls back to DHCP", func(t *testing.T) {
		small := NewCoreServices(incustest.NewMockBackend(), CoreServicesConfig{NetworkCIDR: "10.0.0.0/28"})
		cfg := incus.ContainerConfig{Name: CorePostgresContainer}
		small.pinCoreIP(&cfg, CorePostgresContainer)
		if cfg.NIC != nil {
			t.Fatalf("NIC = %+v, want none on a subnet too small for the offset", cfg.NIC)
		}
	})
}
