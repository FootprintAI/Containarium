//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

type fakePostgresHost struct {
	ip        string
	findErr   error
	config    map[string]string
	configErr error
}

func (f fakePostgresHost) FindContainerByRole(incus.Role) (*incus.ContainerInfo, error) {
	if f.findErr != nil {
		return nil, f.findErr
	}
	return &incus.ContainerInfo{Name: "core-postgres", State: "Running", IPAddress: f.ip}, nil
}

func (f fakePostgresHost) GetRawInstance(string) (map[string]string, string, error) {
	return f.config, "", f.configErr
}

// The startup auto-detect sets the daemon's DSN before the server can read the
// setup marker, so it must skip an unfinished Postgres itself (#4255).
func TestDetectReadyCorePostgres(t *testing.T) {
	const key = "user.containarium.setup"
	tests := []struct {
		name   string
		host   fakePostgresHost
		wantIP string
	}{
		{"setup complete", fakePostgresHost{ip: "10.0.0.2", config: map[string]string{key: "complete"}}, "10.0.0.2"},
		{"created before the marker existed", fakePostgresHost{ip: "10.0.0.2", config: map[string]string{}}, "10.0.0.2"},
		{"setup unfinished", fakePostgresHost{ip: "10.0.0.2", config: map[string]string{key: "pending"}}, ""},
		{"marker unreadable", fakePostgresHost{ip: "10.0.0.2", configErr: errors.New("boom")}, ""},
		{"no IP", fakePostgresHost{}, ""},
		{"no container", fakePostgresHost{findErr: errors.New("none")}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := detectReadyCorePostgres(tt.host)
			if got != tt.wantIP {
				t.Errorf("IP = %q, want %q", got, tt.wantIP)
			}
			// runDaemon starts without a DSN on this error and refuses any other.
			if skipped := errors.Is(err, errNoReadyPostgres); skipped != (tt.wantIP == "") || !skipped && err != nil {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// The Incus error is kept, and runDaemon still starts without a DSN on it
// (#4775). Only a container that is absent or has no address reads as such.
func TestDetectReadyCorePostgresKeepsTheIncusError(t *testing.T) {
	findErr := errors.New("incus: connection refused")
	_, err := detectReadyCorePostgres(fakePostgresHost{findErr: findErr})
	if !errors.Is(err, errNoReadyPostgres) || !errors.Is(err, findErr) {
		t.Fatalf("err = %v, want both errNoReadyPostgres and the Incus error", err)
	}
	if got, want := err.Error(), "no PostgreSQL to use yet: look up core-postgres container: incus: connection refused"; got != want {
		t.Errorf("err = %q, want %q", got, want)
	}

	_, err = detectReadyCorePostgres(nilInfoHost{})
	if !errors.Is(err, errNoReadyPostgres) {
		t.Fatalf("err = %v, want errNoReadyPostgres", err)
	}
	if got, want := err.Error(), "no PostgreSQL to use yet: no core-postgres container found or has no IP"; got != want {
		t.Errorf("err = %q, want %q", got, want)
	}
}

// nilInfoHost reports neither a container nor an error.
type nilInfoHost struct{ fakePostgresHost }

func (nilInfoHost) FindContainerByRole(incus.Role) (*incus.ContainerInfo, error) { return nil, nil }

// The order a start resolves its DSN in. The saved-config probe uses the same
// function, so this is also what the opt-in self-restart decides on (#4609).
func TestResolvePostgresDSN(t *testing.T) {
	ready := fakePostgresHost{ip: "10.0.0.2", config: map[string]string{}}
	password := func() (string, string, error) { return "pw", "env", nil }
	badPassword := func() (string, string, error) { return "", "", errors.New("unreadable") }
	tests := []struct {
		name, flag, env string
		host            corePostgresHost
		password        func() (string, string, error)
		want            string
		wantErr         bool
		wantSkip        bool // the error is errNoReadyPostgres
	}{
		{"flag wins", "postgres://flag", "postgres://env", ready, password, "postgres://flag", false, false},
		{"environment before the container", "", "postgres://env", ready, password, "postgres://env", false, false},
		{"core container", "", "", ready, password, "postgres://containarium:pw@10.0.0.2:5432/containarium?sslmode=disable", false, false},
		{"core container stopped", "", "", fakePostgresHost{}, password, "", true, true},
		{"password unreadable", "", "", ready, badPassword, "", true, false},
		{"no Incus", "", "", nil, password, "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CONTAINARIUM_POSTGRES_URL", tt.env)
			t.Setenv("CONTAINARIUM_POSTGRES_URL_FILE", "")
			got, err := resolvePostgresDSN(tt.flag, tt.host, tt.password, t.Logf)
			if got != tt.want || (err != nil) != tt.wantErr || errors.Is(err, errNoReadyPostgres) != tt.wantSkip {
				t.Errorf("got %q, %v; want %q (error %v, skip %v)", got, err, tt.want, tt.wantErr, tt.wantSkip)
			}
		})
	}
}
