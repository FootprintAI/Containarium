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
			if got := detectReadyCorePostgres(tt.host); got != tt.wantIP {
				t.Errorf("IP = %q, want %q", got, tt.wantIP)
			}
		})
	}
}
