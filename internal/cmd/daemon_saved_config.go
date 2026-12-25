//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"log"
	"strconv"
)

// savedConfigState says what this start knows about the daemon config that
// earlier runs saved in PostgreSQL.
type savedConfigState int

const (
	// savedConfigUnread: not read (no database, or the read failed). Saved
	// values may exist, so this start must not write over them (#4617).
	savedConfigUnread savedConfigState = iota
	// savedConfigEmpty: read, and nothing is saved yet (first start).
	savedConfigEmpty
	// savedConfigLoaded: read and applied.
	savedConfigLoaded
)

// savedConfigReader is the slice of *app.DaemonConfigStore that loading needs.
type savedConfigReader interface {
	GetAll(ctx context.Context) (map[string]string, error)
}

// loadSavedDaemonConfig reads the saved daemon config and applies it to the
// daemon's settings, except where flagSet reports an explicit flag.
// baseDomainSrc is updated when the base domain comes from the database.
func loadSavedDaemonConfig(ctx context.Context, store savedConfigReader, flagSet func(name string) bool, baseDomainSrc *baseDomainSource) savedConfigState {
	saved, err := store.GetAll(ctx)
	if err != nil {
		log.Printf("Warning: Failed to load daemon config from DB: %v", err)
		return savedConfigUnread
	}
	if len(saved) == 0 {
		return savedConfigEmpty
	}
	log.Printf("Loaded daemon config from PostgreSQL (%d keys)", len(saved))

	applyString := func(flag, key string, dst *string) bool {
		v, ok := saved[key]
		if !ok || flagSet(flag) {
			return false
		}
		*dst = v
		log.Printf("  %s = %s (from DB)", flag, v)
		return true
	}
	applyInt := func(flag, key string, dst *int) {
		if v, err := strconv.Atoi(saved[key]); err == nil && !flagSet(flag) {
			*dst = v
			log.Printf("  %s = %d (from DB)", flag, v)
		}
	}
	applyBool := func(flag, key string, dst *bool) {
		if v, err := strconv.ParseBool(saved[key]); err == nil && !flagSet(flag) {
			*dst = v
			log.Printf("  %s = %v (from DB)", flag, v)
		}
	}

	if applyString("base-domain", "base_domain", &baseDomain) {
		*baseDomainSrc = baseDomainFromDB
	}
	applyInt("http-port", "http_port", &daemonHTTPPort)
	applyInt("port", "grpc_port", &daemonPort)
	applyString("address", "listen_address", &daemonAddress)
	applyBool("mtls", "enable_mtls", &enableMTLS)
	applyBool("rest", "enable_rest", &enableREST)
	applyBool("app-hosting", "enable_app_hosting", &enableAppHosting)

	// The webhook values are credentials: applied, never logged.
	if v := saved["alert_webhook_url"]; v != "" && !flagSet("alert-webhook-url") {
		alertWebhookURL = v
		log.Printf("  alert-webhook-url = *** (from DB)")
	}
	if v := saved["alert_webhook_secret"]; v != "" {
		alertWebhookSecret = v
		log.Printf("  alert-webhook-secret = *** (from DB)")
	}
	return savedConfigLoaded
}
