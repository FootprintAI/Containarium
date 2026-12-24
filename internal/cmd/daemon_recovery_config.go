//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"

	"gopkg.in/yaml.v3"
)

// writeRecoveryConfig writes config to the disaster-recovery file at path.
//
// savedConfigLoaded says whether this start read the saved daemon config from
// PostgreSQL. When it did not, config holds flag defaults where the saved
// values belong, so the values already in the file are kept, except for flags
// that were set explicitly (#4563).
func writeRecoveryConfig(config *RecoveryConfig, path string, savedConfigLoaded bool, flagSet func(name string) bool) error {
	if !savedConfigLoaded {
		if err := keepRecoveryDaemonFlags(&config.DaemonFlags, path, flagSet); err != nil {
			return fmt.Errorf("saved daemon config was not loaded, leaving %s unchanged: %w", path, err)
		}
	}
	return SaveRecoveryConfig(config, path)
}

// keepRecoveryDaemonFlags replaces the values in d that were not set by an
// explicit flag with those in the recovery file at path, if it has any.
func keepRecoveryDaemonFlags(d *DaemonConfig, path string, flagSet func(name string) bool) error {
	data, err := os.ReadFile(path) // #nosec G304 -- fixed recovery path, a temp file in tests
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var file RecoveryConfig
	if err := yaml.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	old := file.DaemonFlags
	if old == (DaemonConfig{}) {
		return nil
	}
	if old.Address != "" && !flagSet("address") {
		d.Address = old.Address
	}
	if old.Port != 0 && !flagSet("port") {
		d.Port = old.Port
	}
	if old.HTTPPort != 0 && !flagSet("http-port") {
		d.HTTPPort = old.HTTPPort
	}
	if old.BaseDomain != "" && !flagSet("base-domain") {
		d.BaseDomain = old.BaseDomain
	}
	if !flagSet("app-hosting") {
		d.AppHosting = old.AppHosting
	}
	// Not a saved value: empty means Caddy was not found on this start.
	if d.CaddyAdminURL == "" {
		d.CaddyAdminURL = old.CaddyAdminURL
	}
	log.Printf("Saved daemon config was not loaded; keeping the existing values in %s", path)
	return nil
}
