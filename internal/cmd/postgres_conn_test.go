//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// stubCorePostgresHost replaces the Incus lookup and clears every variable
// that could name a database. It returns how often the lookup was opened.
func stubCorePostgresHost(t *testing.T, host corePostgresHost, openErr error) *int {
	t.Helper()
	for _, k := range []string{
		"CONTAINARIUM_POSTGRES_URL", "CONTAINARIUM_POSTGRES_URL_FILE",
		"CONTAINARIUM_POSTGRES_PASSWORD", "CONTAINARIUM_POSTGRES_PASSWORD_FILE",
	} {
		t.Setenv(k, "")
	}
	opened := 0
	orig := openCorePostgresHost
	t.Cleanup(func() { openCorePostgresHost = orig })
	openCorePostgresHost = func() (corePostgresHost, error) {
		opened++
		return host, openErr
	}
	return &opened
}

func TestGetPostgresConnStringUsesTheCorePostgresContainer(t *testing.T) {
	stubCorePostgresHost(t, fakePostgresHost{ip: "192.0.2.242"}, nil)
	t.Setenv("CONTAINARIUM_POSTGRES_PASSWORD", "s3cret")

	dsn, err := getPostgresConnString()
	if err != nil {
		t.Fatalf("getPostgresConnString: %v", err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	if got := u.Host; got != "192.0.2.242:5432" {
		t.Errorf("host = %q, want the detected container", got)
	}
	if pw, _ := u.User.Password(); pw != "s3cret" {
		t.Errorf("password was not the one from the environment")
	}
}

func TestGetPostgresConnStringNamesTheVariableWhenNothingIsFound(t *testing.T) {
	cases := []struct {
		name    string
		host    corePostgresHost
		openErr error
	}{
		{name: "no core postgres container", host: fakePostgresHost{findErr: errors.New("not found")}},
		{name: "container without an address", host: fakePostgresHost{}},
		{name: "setup unfinished", host: fakePostgresHost{ip: "192.0.2.242", config: map[string]string{"user.containarium.setup": "pending"}}},
		{name: "incus unreachable", openErr: errors.New("permission denied")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubCorePostgresHost(t, tc.host, tc.openErr)
			dsn, err := getPostgresConnString()
			if err == nil || dsn != "" {
				t.Fatalf("got dsn set=%t err=%v, want no DSN and an error", dsn != "", err)
			}
			for _, want := range []string{"CONTAINARIUM_POSTGRES_URL", "CONTAINARIUM_POSTGRES_URL_FILE"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %s", err, want)
				}
			}
		})
	}
}

func TestGetPostgresConnStringPrefersTheEnvironment(t *testing.T) {
	opened := stubCorePostgresHost(t, nil, errors.New("must not be asked"))
	const want = "postgres://u:p@db.example.com:5432/x"
	t.Setenv("CONTAINARIUM_POSTGRES_URL", want)

	dsn, err := getPostgresConnString()
	if err != nil || dsn != want {
		t.Fatalf("got (%q, %v), want the environment DSN", dsn, err)
	}
	if *opened != 0 {
		t.Errorf("Incus was asked although the environment names the database")
	}
}

// audit query must stop before it dials anything when no database is found.
func TestAuditStoreNotOpenedWithoutADatabase(t *testing.T) {
	stubCorePostgresHost(t, fakePostgresHost{findErr: errors.New("not found")}, nil)

	store, cleanup, err := openAuditStore(context.Background())
	if err == nil {
		cleanup()
		t.Fatalf("openAuditStore succeeded (store=%v), want an error", store)
	}
	if !strings.Contains(err.Error(), "CONTAINARIUM_POSTGRES_URL") {
		t.Errorf("error %q does not name the variable to set", err)
	}
}

// slowPostgresHost answers like a ready core Postgres, but each call first
// waits for delay or until release is closed, whichever comes first.
type slowPostgresHost struct {
	delay   time.Duration
	release chan struct{}
}

func (s slowPostgresHost) wait() {
	select {
	case <-time.After(s.delay):
	case <-s.release:
	}
}

func (s slowPostgresHost) FindContainerByRole(role incus.Role) (*incus.ContainerInfo, error) {
	s.wait()
	return fakePostgresHost{ip: "192.0.2.242"}.FindContainerByRole(role)
}

func (s slowPostgresHost) GetRawInstance(name string) (map[string]string, string, error) {
	s.wait()
	return map[string]string{}, "", nil
}

// The timeout bounds the whole lookup, not each Incus request (#4775).
func TestGetPostgresConnStringTimesOutTheWholeLookup(t *testing.T) {
	const timeout = 300 * time.Millisecond
	cases := []struct {
		name    string
		delay   time.Duration
		openErr bool // the open itself blocks
	}{
		// Each call is within the timeout, but together they are not.
		{name: "several slow calls", delay: 200 * time.Millisecond},
		{name: "one call that does not return", delay: time.Hour},
		{name: "open that does not return", openErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			host := slowPostgresHost{delay: tc.delay, release: release}
			stubCorePostgresHost(t, host, nil)
			t.Setenv("CONTAINARIUM_POSTGRES_PASSWORD", "s3cret")
			if tc.openErr {
				openCorePostgresHost = func() (corePostgresHost, error) {
					<-release
					return host, nil
				}
			}
			orig := corePostgresLookupTimeout
			t.Cleanup(func() { corePostgresLookupTimeout = orig })
			corePostgresLookupTimeout = timeout

			start := time.Now()
			dsn, err := getPostgresConnString()
			elapsed := time.Since(start)
			if err == nil || dsn != "" {
				t.Fatalf("got dsn set=%t err=%v, want no DSN and a timeout", dsn != "", err)
			}
			for _, want := range []string{"timed out after 300ms looking up the core PostgreSQL container", "CONTAINARIUM_POSTGRES_URL_FILE"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if n := strings.Count(err.Error(), "PostgreSQL container"); n != 1 {
				t.Errorf("error %q names the lookup %d times, want once", err, n)
			}
			if elapsed > 2*time.Second {
				t.Errorf("returned after %s, want soon after the %s timeout", elapsed, timeout)
			}
		})
	}
}

// A failed Incus call is reported, not read as "no container found" (#4775).
func TestGetPostgresConnStringKeepsTheIncusError(t *testing.T) {
	stubCorePostgresHost(t, fakePostgresHost{findErr: errors.New("incus: connection refused")}, nil)
	_, err := getPostgresConnString()
	if err == nil {
		t.Fatal("getPostgresConnString succeeded, want an error")
	}
	for _, want := range []string{"incus: connection refused", "CONTAINARIUM_POSTGRES_URL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "no core-postgres container found") {
		t.Errorf("error %q reads as a missing container", err)
	}
}
