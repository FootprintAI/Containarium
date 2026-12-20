package server

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The relay token must reach Alertmanager's webhook config, and no token must
// be written for an external webhook.
func TestAlertmanagerConfigRelayToken(t *testing.T) {
	cs := &CoreServices{}

	var cfg struct {
		Receivers []struct {
			WebhookConfigs []struct {
				HTTPConfig struct {
					Authorization struct {
						Credentials string `yaml:"credentials"`
					} `yaml:"authorization"`
				} `yaml:"http_config"`
			} `yaml:"webhook_configs"`
		} `yaml:"receivers"`
	}
	out := cs.generateAlertmanagerConfig("http://192.0.2.1:8080/internal/alert-relay", "relay-token")
	if err := yaml.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatalf("invalid YAML: %v", err)
	}
	if got := cfg.Receivers[0].WebhookConfigs[0].HTTPConfig.Authorization.Credentials; got != "relay-token" {
		t.Fatalf("credentials = %q, want relay-token", got)
	}

	if out := cs.generateAlertmanagerConfig("https://hooks.example.com/ops", ""); strings.Contains(out, "authorization") {
		t.Fatalf("external webhook config carries a token:\n%s", out)
	}
}
