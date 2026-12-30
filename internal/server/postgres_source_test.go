//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/footprintai/containarium/internal/policyreadiness"
)

// #4769: with no connection string the daemon uses the core Postgres container
// it finds, or keeps looking; it never dials an address nobody configured.

var errNoContainer = errors.New("no core-postgres container found; set CONTAINARIUM_POSTGRES_URL or CONTAINARIUM_POSTGRES_URL_FILE")

func TestPostgresSource_UsesTheContainerItFinds(t *testing.T) {
	const found = "postgres://u:p@192.0.2.10:5432/db"
	s := newPostgresSource("", true, func() (string, error) { return found, nil })
	if s.dsn != found || !s.wanted() {
		t.Fatalf("source = %q, wanted %v; want the found container", s.dsn, s.wanted())
	}
}

func TestPostgresSource_KnownDSNIsNotLookedUp(t *testing.T) {
	const known = "postgres://u:p@db.example.com:5432/db"
	s := newPostgresSource(known, true, func() (string, error) {
		t.Error("looked up a database although one was named")
		return "", nil
	})
	if got, err := s.resolve(); got != known || err != nil {
		t.Fatalf("resolve = %q, %v; want the known DSN", got, err)
	}
}

func TestPostgresSource_NotFoundNamesTheVariableAndKeepsLooking(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lookup func() (string, error)
	}{
		{"nothing found", func() (string, error) { return "", errNoContainer }},
		{"no lookup given", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureDaemonConfigLog(t)
			s := newPostgresSource("", true, tc.lookup)
			if s.dsn != "" {
				t.Fatalf("dsn = %q, want none", s.dsn)
			}
			if !s.wanted() {
				t.Error("not wanted: the in-memory stores would serve as the source of truth")
			}
			if dsn, err := s.resolve(); dsn != "" || err == nil {
				t.Errorf("resolve = %q, %v; want an error", dsn, err)
			}
			for _, want := range []string{"DEGRADED", envPostgresURL, envPostgresURLFile} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("log %q does not contain %q", logs, want)
				}
			}
		})
	}
}

// The Kubernetes runtime has no core Postgres container.
func TestPostgresSource_NotExpectedMeansNoDatabase(t *testing.T) {
	logs := captureDaemonConfigLog(t)
	s := newPostgresSource("", false, func() (string, error) { t.Error("looked up"); return "", nil })
	if s.wanted() || logs.Len() != 0 {
		t.Errorf("wanted = %v, logged %q; want a daemon with no database", s.wanted(), logs)
	}
	if dsn, err := s.resolve(); dsn != "" || err == nil {
		t.Errorf("resolve = %q, %v; want an error", dsn, err)
	}
}

// An empty connection string must not reach pgx, which would dial its own
// default address.
func TestPostgresStartupGate_NoDSNIsNotDialedAndIsDegraded(t *testing.T) {
	h := health.NewServer()
	g := newPostgresStartupGate(time.Minute, func(context.Context, string) error {
		t.Error("pinged with no connection string")
		return nil
	}, h)
	for range 2 {
		if _, err := g.connect("", 5, time.Minute); !errors.Is(err, errNoPostgresFound) {
			t.Fatalf("connect = %v, want errNoPostgresFound", err)
		}
	}
	if g.failedDSN() != "" {
		t.Errorf("failedDSN = %q, want none", g.failedDSN())
	}
	resp, err := h.Check(context.Background(), &healthpb.HealthCheckRequest{Service: policyreadiness.CorePostgresService})
	if err != nil || resp.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Errorf("core Postgres readiness = %v, %v; want NOT_SERVING", resp.GetStatus(), err)
	}
}

// Both retry loops look again on every attempt, dial nothing while there is
// nothing to dial, and dial the container once it is found.
func TestPostgresSource_RetryLoopsDialOnlyWhatTheLookupFinds(t *testing.T) {
	captureDaemonConfigLog(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()

	for name, connectOf := range map[string]func(postgresSource) func(context.Context) (*pgxpool.Pool, error){
		"store recovery": func(s postgresSource) func(context.Context) (*pgxpool.Pool, error) {
			return newStoreRecovery(health.NewServer(), s.resolve).connect
		},
		"policy store recovery": func(s postgresSource) func(context.Context) (*pgxpool.Pool, error) {
			return newPolicyStoreRecovery(nil, nil, health.NewServer(), s.resolve).connect
		},
	} {
		t.Run(name, func(t *testing.T) {
			dsn := ""
			s := newPostgresSource("", true, func() (string, error) {
				if dsn == "" {
					return "", errNoContainer
				}
				return dsn, nil
			})
			connect := connectOf(s)
			if _, err := connect(context.Background()); !errors.Is(err, errNoContainer) {
				t.Fatalf("connect with nothing found = %v, want the lookup's error", err)
			}
			if len(accepted) != 0 {
				t.Fatal("dialed before anything was found")
			}
			dsn = "postgres://u:p@" + ln.Addr().String() + "/db?sslmode=disable"
			if _, err := connect(context.Background()); err == nil {
				t.Fatal("connect succeeded against a listener that hangs up")
			}
			if len(accepted) == 0 {
				t.Error("the found database was not dialed")
			}
			for len(accepted) > 0 {
				<-accepted
			}
		})
	}
}

// A container that appears later brings the stores back with no restart.
func TestPostgresSource_StoreInstallsOnceTheContainerIsFound(t *testing.T) {
	captureDaemonConfigLog(t)
	lookups := 0
	s := newPostgresSource("", true, func() (string, error) {
		if lookups++; lookups <= 3 { // startup, then two retries
			return "", errNoContainer
		}
		return "postgres://u:p@192.0.2.10:5432/db", nil
	})
	pg := &fakePostgres{}
	f := newStoreRecoveryFixture(t, pg)
	f.r.connect = func(ctx context.Context) (*pgxpool.Pool, error) {
		if _, err := s.resolve(); err != nil {
			return nil, err
		}
		return pg.connect(ctx)
	}
	fam := newFakeFamily(0)
	f.r.Register(fam.family("test.late"))
	if got := f.status(t, "test.late"); got != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("readiness before = %v, want NOT_SERVING", got)
	}

	f.r.Run(f.ctx, nil)

	if got := f.status(t, "test.late"); got != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("readiness after = %v, want SERVING", got)
	}
	if lookups != 4 || pg.dialCount() != 1 {
		t.Errorf("lookups = %d, dials = %d; want 4 and 1", lookups, pg.dialCount())
	}
	if !strings.Contains(strings.Join(f.logs.all(), "\n"), envPostgresURL) {
		t.Error("the retry log does not name the variable to set")
	}
}

// NewDualServer needs Incus, so its wiring is checked in the source: no
// compiled-in connection string, and the source above decides instead.
func TestNewDualServer_HasNoCompiledInPostgres(t *testing.T) {
	src, err := os.ReadFile("dual_server.go")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Join(strings.Fields(string(src)), " ")
	if strings.Contains(code, "postgres://") {
		t.Error("dual_server.go contains a connection string")
	}
	for _, want := range []string{
		"newStoreRecovery(policyStoreHealth, func() (string, error) { return pgSource.resolve() })",
		"pgSource = newPostgresSource(postgresConnString, config.Runtime != RuntimeK8s, config.PostgresLookup)",
		"npServer.SetDurable(!postgresWanted)",
		// The collaborator store registers for late install while the lookup
		// is still pending.
		"collabFamily.onLateInstall = containerServer.syncBoxAccess if postgresWanted { if st, cerr := gatedStore(pgGate, postgresConnString, collaborator.NewStore); cerr != nil {",
	} {
		if !strings.Contains(code, want) {
			t.Errorf("dual_server.go does not have %q", want)
		}
	}
}
