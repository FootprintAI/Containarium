package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// FindContainerByRole matches the real client: only a running container whose
// role key is set is found.
func (b *setupBox) FindContainerByRole(role incus.Role) (*incus.ContainerInfo, error) {
	for name, c := range b.Containers {
		if c.State == "Running" && incus.Role(b.config[name][incus.RoleKey]) == role {
			return c, nil
		}
	}
	return nil, errors.New("no container with role")
}

// The second start of a daemon without app hosting finds the container the
// failed first start left behind, and must not accept it as ready (#4255).
func TestLocalPostgres_FailedFirstSetupIsRunAgainOnNextStart(t *testing.T) {
	for _, stillFailing := range []bool{false, true} {
		name := "second setup succeeds"
		if stillFailing {
			name = "second setup fails: no connection string"
		}
		t.Run(name, func(t *testing.T) {
			b := newSetupBox(t)
			cs := newSetupServices(t, b)

			b.failCreate = true
			if _, _, err := cs.localPostgres(t.Context(), b); err == nil {
				t.Fatal("first start: setup failed but localPostgres returned success")
			}
			if _, err := b.FindContainerByRole(incus.RolePostgres); err != nil {
				t.Fatalf("precondition: the second start must find the container by role: %v", err)
			}

			b.failCreate = stillFailing
			installsBefore := b.ran(postgresInstallStep)
			dsn, setupRan, err := cs.localPostgres(t.Context(), b)
			if b.ran(postgresInstallStep) != installsBefore+1 {
				t.Errorf("second start did not run setup again; execs:\n%s", strings.Join(b.execs, "\n"))
			}
			if stillFailing {
				if err == nil || dsn != "" {
					t.Fatalf("unfinished Postgres was reported ready: dsn set=%t err=%v", dsn != "", err)
				}
				return
			}
			if err != nil || dsn == "" || !setupRan {
				t.Fatalf("dsn set=%t setupRan=%t err=%v", dsn != "", setupRan, err)
			}
			if got := b.setupState(CorePostgresContainer); got != coreSetupComplete {
				t.Errorf("marker = %q, want %q", got, coreSetupComplete)
			}
		})
	}
}

func TestLocalPostgres_DetectedSetUpContainerIsUsedAsBefore(t *testing.T) {
	for name, state := range map[string]coreSetupState{
		"marked complete":                   coreSetupComplete,
		"created before the marker existed": "",
	} {
		t.Run(name, func(t *testing.T) {
			b := newSetupBox(t)
			b.addRunning(CorePostgresContainer, state)
			b.config[CorePostgresContainer][incus.RoleKey] = string(incus.RolePostgres)
			cs := newSetupServices(t, b)
			t.Setenv("CONTAINARIUM_POSTGRES_PASSWORD_FILE", "")
			t.Setenv("CONTAINARIUM_POSTGRES_PASSWORD", "s3cret")

			dsn, setupRan, err := cs.localPostgres(t.Context(), b)
			if err != nil {
				t.Fatal(err)
			}
			want := PostgresDSN(DefaultPostgresUser, "s3cret", b.WaitNetworkIP, DefaultPostgresPort, DefaultPostgresDB)
			if dsn != want || setupRan {
				t.Errorf("want the default DSN and no setup; matches=%t setupRan=%t", dsn == want, setupRan)
			}
			if got := b.ran(postgresInstallStep); got != 0 {
				t.Errorf("setup ran %d times on a set up container", got)
			}
			if b.ran("Restart=on-failure") != 1 {
				t.Errorf("the restart policy was not re-applied; execs:\n%s", strings.Join(b.execs, "\n"))
			}
		})
	}
}

func TestLocalPostgres_UnreadableMarkerIsNotReady(t *testing.T) {
	b := newSetupBox(t)
	b.addRunning(CorePostgresContainer, coreSetupPending)
	b.config[CorePostgresContainer][incus.RoleKey] = string(incus.RolePostgres)
	b.GetRawInstanceFunc = func(string) (map[string]string, string, error) {
		return nil, "", errors.New("incus unavailable")
	}
	cs := newSetupServices(t, b)
	if dsn, _, err := cs.localPostgres(t.Context(), b); err == nil || dsn != "" {
		t.Fatalf("reported ready without knowing whether setup completed: dsn set=%t err=%v", dsn != "", err)
	}
}
