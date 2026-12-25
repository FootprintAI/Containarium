//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"errors"
	"testing"
)

// The opt-in self-restart acts on this probe, so it may only succeed when the
// next start would find Postgres by its own steps and read the config (#4609).
func TestSavedConfigProbe(t *testing.T) {
	const coreDSN = "postgres://containarium:pw@10.0.0.2:5432/containarium?sslmode=disable"
	ready := fakePostgresHost{ip: "10.0.0.2", config: map[string]string{}}
	tests := []struct {
		name    string
		flag    string
		host    corePostgresHost
		readErr error
		wantDSN string // "" when the read must not be reached
		wantOK  bool
	}{
		{"core Postgres is back", "", ready, nil, coreDSN, true},
		{"core Postgres is still stopped", "", fakePostgresHost{}, nil, "", false},
		{"core Postgres setup unfinished", "", fakePostgresHost{ip: "10.0.0.2", config: map[string]string{"user.containarium.setup": "pending"}}, nil, "", false},
		{"Postgres answers but the config cannot be read", "", ready, errors.New("permission denied"), coreDSN, false},
		{"explicit DSN", "postgres://flag", nil, nil, "postgres://flag", true},
		{"nothing names a Postgres", "", nil, nil, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, name := range []string{"CONTAINARIUM_POSTGRES_URL", "CONTAINARIUM_POSTGRES_URL_FILE", "CONTAINARIUM_POSTGRES_PASSWORD_FILE"} {
				t.Setenv(name, "")
			}
			t.Setenv("CONTAINARIUM_POSTGRES_PASSWORD", "pw")
			var readDSN string
			probe := newSavedConfigProbe(tt.flag, tt.host, func(_ context.Context, dsn string) error {
				readDSN = dsn
				return tt.readErr
			})
			err := probe(context.Background())
			if (err == nil) != tt.wantOK {
				t.Errorf("probe = %v, want success %v", err, tt.wantOK)
			}
			if readDSN != tt.wantDSN {
				t.Errorf("read from %q, want %q", readDSN, tt.wantDSN)
			}
		})
	}
}
