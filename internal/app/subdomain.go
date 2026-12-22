package app

import (
	"context"
	"fmt"
	"regexp"

	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// appSubdomainRegex is a single DNS label: lowercase letters, digits and
// inner hyphens, at most 63 characters, no dots.
var appSubdomainRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// reservedAppSubdomains are labels a tenant app may not claim, because they
// are commonly used by the platform's own endpoints.
var reservedAppSubdomains = map[string]bool{
	"www": true, "api": true, "admin": true, "console": true, "auth": true,
	"app": true, "caddy": true, "sentinel": true, "grafana": true, "vm": true,
}

// ValidateAppSubdomain checks a tenant-supplied app subdomain. It accepts one
// DNS label only: no dots (so no other host or wildcard), no slashes or other
// characters that would change a Caddy admin API path.
func ValidateAppSubdomain(s string) error {
	if !appSubdomainRegex.MatchString(s) {
		return fmt.Errorf("subdomain %q must be one DNS label (lowercase letters, digits, hyphens; max 63)", s)
	}
	if reservedAppSubdomains[s] {
		return fmt.Errorf("subdomain %q is reserved", s)
	}
	return nil
}

// checkSubdomainFree returns an error if another app already holds subdomain.
// An app is the same app when both username and name match.
func checkSubdomainFree(ctx context.Context, store AppStore, subdomain, username, appName string) error {
	apps, err := store.List(ctx, "", v1.AppState_APP_STATE_UNSPECIFIED)
	if err != nil {
		return fmt.Errorf("check subdomain: %w", err)
	}
	for _, a := range apps {
		if a.Subdomain == subdomain && (a.Username != username || a.Name != appName) {
			return fmt.Errorf("subdomain %q is already in use", subdomain)
		}
	}
	return nil
}
