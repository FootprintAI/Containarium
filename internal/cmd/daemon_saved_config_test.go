//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeSavedConfig struct {
	values map[string]string
	err    error
}

func (f fakeSavedConfig) GetAll(context.Context) (map[string]string, error) { return f.values, f.err }

// daemonSettings are the settings a saved daemon config can replace.
type daemonSettings struct {
	Address                  string
	Port, HTTPPort           int
	BaseDomain               string
	MTLS, REST, AppHosting   bool
	WebhookURL, WebhookToken string
	BaseDomainSrc            baseDomainSource
}

// loadSavedInto runs loadSavedDaemonConfig with the daemon's settings set to
// start, and returns what they became.
func loadSavedInto(t *testing.T, start daemonSettings, store savedConfigReader, flags map[string]bool) (daemonSettings, savedConfigState) {
	t.Helper()
	get := func() daemonSettings {
		return daemonSettings{daemonAddress, daemonPort, daemonHTTPPort, baseDomain, enableMTLS, enableREST, enableAppHosting,
			alertWebhookURL, alertWebhookSecret, ""}
	}
	set := func(s daemonSettings) {
		daemonAddress, daemonPort, daemonHTTPPort, baseDomain = s.Address, s.Port, s.HTTPPort, s.BaseDomain
		enableMTLS, enableREST, enableAppHosting = s.MTLS, s.REST, s.AppHosting
		alertWebhookURL, alertWebhookSecret = s.WebhookURL, s.WebhookToken
	}
	old := get()
	defer set(old)
	set(start)
	src := start.BaseDomainSrc
	state := loadSavedDaemonConfig(context.Background(), store, func(n string) bool { return flags[n] }, &src)
	got := get()
	got.BaseDomainSrc = src
	return got, state
}

// The state decides whether this start may write the saved config and the
// recovery file, so a failed read must never look like an empty table (#4617).
func TestLoadSavedDaemonConfig(t *testing.T) {
	start := daemonSettings{
		Address: "0.0.0.0", Port: 50051, HTTPPort: 8080, BaseDomain: "example.org", REST: true,
		BaseDomainSrc: baseDomainFromDefault,
	}
	saved := map[string]string{
		"listen_address": "10.1.2.3", "grpc_port": "6000", "http_port": "9000", "base_domain": "apps.example.com",
		"enable_mtls": "true", "enable_rest": "false", "enable_app_hosting": "true",
		"alert_webhook_url": "https://hooks.example.com/a", "alert_webhook_secret": "placeholder",
	}
	fromDB := daemonSettings{
		Address: "10.1.2.3", Port: 6000, HTTPPort: 9000, BaseDomain: "apps.example.com", MTLS: true, AppHosting: true,
		WebhookURL: "https://hooks.example.com/a", WebhookToken: "placeholder", BaseDomainSrc: baseDomainFromDB,
	}

	type testCase struct {
		name      string
		store     fakeSavedConfig
		flags     map[string]bool
		want      daemonSettings
		wantState savedConfigState
	}
	tests := []testCase{
		{"read failed", fakeSavedConfig{err: errors.New("connection reset")}, nil, start, savedConfigUnread},
		{"empty table on first start", fakeSavedConfig{values: map[string]string{}}, nil, start, savedConfigEmpty},
		{"saved values applied", fakeSavedConfig{values: saved}, nil, fromDB, savedConfigLoaded},
		{"unparsable numbers and booleans are ignored", fakeSavedConfig{values: map[string]string{
			"grpc_port": "x", "http_port": "", "enable_rest": "maybe"}}, nil, start, savedConfigLoaded},
	}
	// Each explicit flag keeps its own value and nothing else.
	for flag, keep := range map[string]func(s *daemonSettings){
		"address":           func(s *daemonSettings) { s.Address = start.Address },
		"port":              func(s *daemonSettings) { s.Port = start.Port },
		"http-port":         func(s *daemonSettings) { s.HTTPPort = start.HTTPPort },
		"base-domain":       func(s *daemonSettings) { s.BaseDomain, s.BaseDomainSrc = start.BaseDomain, start.BaseDomainSrc },
		"app-hosting":       func(s *daemonSettings) { s.AppHosting = start.AppHosting },
		"mtls":              func(s *daemonSettings) { s.MTLS = start.MTLS },
		"rest":              func(s *daemonSettings) { s.REST = start.REST },
		"alert-webhook-url": func(s *daemonSettings) { s.WebhookURL = start.WebhookURL },
	} {
		if daemonCmd.Flags().Lookup(flag) == nil {
			t.Errorf("the daemon has no --%s flag", flag)
		}
		want := fromDB
		keep(&want)
		tests = append(tests, testCase{"explicit --" + flag, fakeSavedConfig{values: saved}, map[string]bool{flag: true}, want, savedConfigLoaded})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, state := loadSavedInto(t, start, tt.store, tt.flags)
			if got != tt.want {
				t.Errorf("settings = %+v\nwant %+v", got, tt.want)
			}
			if state != tt.wantState {
				t.Errorf("state = %d, want %d", state, tt.wantState)
			}
		})
	}
}

// runDaemon cannot run in a unit test, so check in its source that the read
// result reaches both writers.
func TestRunDaemonPassesSavedConfigState(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Join(strings.Fields(string(src)), " ")
	for _, want := range []string{
		"savedConfig := savedConfigUnread",
		"savedConfig = loadSavedDaemonConfig(",
		"enableAppHosting, savedConfig == savedConfigLoaded, cmd.Flags().Changed)",
		`DaemonConfigUnread: postgresConnString != "" && savedConfig == savedConfigUnread,`,
		"savedConfigProbe := newSavedConfigProbe(postgresConnString, ",
		"dsn, err := resolvePostgresDSN(postgresConnString, ",
		"DaemonConfigProbe: savedConfigProbe,",
	} {
		if !strings.Contains(code, want) {
			t.Errorf("daemon.go no longer contains %q", want)
		}
	}
}
