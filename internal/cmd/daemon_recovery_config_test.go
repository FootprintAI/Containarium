//go:build !windows && !containarium_client

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// A start that could not load the saved daemon config (core Postgres skipped
// as unfinished, or unreachable) holds only flag values, and must not replace
// the recovery file's saved ones with flag defaults (#4563).
func TestWriteRecoveryConfig(t *testing.T) {
	saved := DaemonConfig{
		Address: "10.1.2.3", Port: 6000, HTTPPort: 9000, BaseDomain: "apps.example.com",
		CaddyAdminURL: "http://10.0.0.9:2019", JWTSecretFile: "/old/jwt", AppHosting: true, SkipInfraInit: true,
	}
	// What this start runs with: flag defaults, plus values that never come
	// from the database.
	current := DaemonConfig{
		Address: "0.0.0.0", Port: 50051, HTTPPort: 8080, BaseDomain: "example.org",
		CaddyAdminURL: "http://10.0.0.5:2019", JWTSecretFile: "/new/jwt", SkipInfraInit: true,
	}
	kept := saved
	kept.CaddyAdminURL, kept.JWTSecretFile = current.CaddyAdminURL, current.JWTSecretFile
	keptButFlags := kept
	keptButFlags.BaseDomain, keptButFlags.AppHosting = current.BaseDomain, current.AppHosting

	noCaddy := current
	noCaddy.CaddyAdminURL = ""
	keptCaddy := kept
	keptCaddy.CaddyAdminURL = saved.CaddyAdminURL

	tests := []struct {
		name     string
		existing *DaemonConfig // nil = no file yet
		current  DaemonConfig
		loaded   bool
		flags    map[string]bool
		want     DaemonConfig
	}{
		{"not loaded keeps the saved values", &saved, current, false, nil, kept},
		{"not loaded, explicit flags still win", &saved, current, false, map[string]bool{"base-domain": true, "app-hosting": true}, keptButFlags},
		{"not loaded, Caddy not found either", &saved, noCaddy, false, nil, keptCaddy},
		{"not loaded, no file yet", nil, current, false, nil, current},
		{"not loaded, file has no daemon values", &DaemonConfig{}, current, false, nil, current},
		{"loaded replaces the file", &saved, current, true, nil, current},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "recovery.yaml")
			if tt.existing != nil {
				if err := SaveRecoveryConfig(&RecoveryConfig{NetworkCIDR: "10.9.0.1/24", DaemonFlags: *tt.existing}, path); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &RecoveryConfig{NetworkCIDR: "10.0.3.1/24", DaemonFlags: tt.current}
			if err := writeRecoveryConfig(cfg, path, tt.loaded, func(n string) bool { return tt.flags[n] }); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var got RecoveryConfig
			if err := yaml.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			if got.DaemonFlags != tt.want {
				t.Errorf("daemon values = %+v\nwant %+v", got.DaemonFlags, tt.want)
			}
			if got.NetworkCIDR != "10.0.3.1/24" {
				t.Errorf("network CIDR = %q, want this start's value", got.NetworkCIDR)
			}
		})
	}
}

// A file that cannot be parsed may still hold the only copy of the saved
// values, so a start without them leaves it alone.
func TestWriteRecoveryConfig_NotLoadedLeavesUnparsableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery.yaml")
	const broken = "daemon: [base_domain: apps.example.com\n"
	if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	err := writeRecoveryConfig(&RecoveryConfig{}, path, false, func(string) bool { return false })
	if err == nil {
		t.Error("want an error naming the unparsable file")
	}
	if data, _ := os.ReadFile(path); string(data) != broken {
		t.Errorf("file was overwritten: %q", data)
	}
}
