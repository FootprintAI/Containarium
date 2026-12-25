//go:build !containarium_client

package server

import (
	"bytes"
	"context"
	"log"
	"maps"
	"strings"
	"testing"
)

type fakeDaemonConfigSink struct{ saved map[string]string }

func (f *fakeDaemonConfigSink) SetAll(_ context.Context, config map[string]string) error {
	f.saved = maps.Clone(config)
	return nil
}

// A start that could not read the saved config runs on flag defaults, and
// must not save them over the rows it failed to read (#4617).
func TestPersistDaemonConfig(t *testing.T) {
	running := DualServerConfig{
		BaseDomain: "apps.example.com", HTTPPort: 9000, GRPCPort: 6000, GRPCAddress: "10.1.2.3",
		EnableREST: true, EnableMTLS: true, EnableAppHosting: true,
	}
	unread := running
	unread.DaemonConfigUnread = true
	saved := map[string]string{
		"base_domain": "apps.example.com", "http_port": "9000", "grpc_port": "6000", "listen_address": "10.1.2.3",
		"enable_rest": "true", "enable_mtls": "true", "enable_app_hosting": "true",
	}
	tests := []struct {
		name    string
		config  DualServerConfig
		noStore bool
		want    map[string]string
		wantLog string
	}{
		{"read succeeded: saved", running, false, saved, "Daemon config persisted to PostgreSQL"},
		{"read failed: not saved", unread, false, nil, "not saving this start's daemon config"},
		{"never connected: says so too", unread, true, nil, "not saving this start's daemon config"},
		{"no store configured: silent", running, true, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(old)

			fake := &fakeDaemonConfigSink{}
			var sink daemonConfigSink = fake
			if tt.noStore {
				sink = nil
			}
			persistDaemonConfig(context.Background(), sink, &tt.config)
			if !maps.Equal(fake.saved, tt.want) {
				t.Errorf("saved %v, want %v", fake.saved, tt.want)
			}
			if tt.wantLog == "" && logs.Len() != 0 || !strings.Contains(logs.String(), tt.wantLog) {
				t.Errorf("log = %q, want it to contain %q", logs.String(), tt.wantLog)
			}
		})
	}
}
