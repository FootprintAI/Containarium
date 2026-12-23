package app

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Errors DeployApp returns for a subdomain it refuses. The gRPC layer maps
// ErrInvalidSubdomain and ErrSubdomainChange to InvalidArgument and
// ErrSubdomainTaken to AlreadyExists.
var (
	// ErrInvalidSubdomain: a new app's label is not one DNS label, or is
	// reserved.
	ErrInvalidSubdomain = errors.New("invalid subdomain")
	// ErrSubdomainTaken: another app already holds the label.
	ErrSubdomainTaken = errors.New("subdomain is already in use")
	// ErrSubdomainChange: a redeploy asked for a label other than the one
	// the app already has.
	ErrSubdomainChange = errors.New("a redeploy cannot change an app's subdomain")
	// ErrAppBusy: another operation on the app (a deploy or a delete) is in
	// progress.
	ErrAppBusy = errors.New("another operation on this app (a deploy or a delete) is in progress; retry when it has finished")
)

// AppRef names an app by its owner and name.
type AppRef struct {
	Username string
	Name     string
}

// appSubdomainRegex is a single DNS label: lowercase letters, digits and
// inner hyphens, at most 63 characters, no dots.
var appSubdomainRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// reservedAppSubdomains are labels a tenant app may not claim, because they
// are commonly used by the platform's own endpoints.
var reservedAppSubdomains = map[string]bool{
	"www": true, "api": true, "admin": true, "console": true, "auth": true,
	"app": true, "caddy": true, "sentinel": true, "grafana": true, "vm": true,
}

// ValidateAppSubdomain checks the label of a new app. It accepts one DNS label
// only: no dots (so no other host or wildcard), no slashes or other characters
// that would change a Caddy admin API path. Labels already stored for an
// existing app are not re-validated (they are grandfathered).
func ValidateAppSubdomain(s string) error {
	if !appSubdomainRegex.MatchString(s) {
		return fmt.Errorf("%w: %q must be one DNS label (lowercase letters, digits and inner hyphens, at most 63 characters)", ErrInvalidSubdomain, s)
	}
	if reservedAppSubdomains[s] {
		return fmt.Errorf("%w: %q is reserved", ErrInvalidSubdomain, s)
	}
	return nil
}

// checkSubdomainFree returns ErrSubdomainTaken if an app other than
// username/appName already holds subdomain. Stored values are compared
// case-insensitively, and a legacy value stored with the base domain appended
// counts as the same host. The error does not name the holder.
//
// The store's UNIQUE constraint on the subdomain column stays the arbiter for
// two concurrent deploys; this check gives the early, clear answer.
func checkSubdomainFree(ctx context.Context, store AppStore, baseDomain, subdomain, username, appName string) error {
	holders, err := store.SubdomainHolders(ctx, appHostForms(subdomain, baseDomain))
	if err != nil {
		return fmt.Errorf("check subdomain: %w", err)
	}
	for _, h := range holders {
		if h.Username != username || h.Name != appName {
			return fmt.Errorf("%w: %q", ErrSubdomainTaken, subdomain)
		}
	}
	return nil
}

// sameAppHost reports whether a requested label and a stored subdomain name
// the same host: case is ignored, and a legacy stored value of
// "<label>.<base>" equals "<label>".
func sameAppHost(requested, stored, baseDomain string) bool {
	r, st := strings.ToLower(requested), strings.ToLower(stored)
	if baseDomain != "" {
		suffix := "." + strings.ToLower(baseDomain)
		r = strings.TrimSuffix(r, suffix)
		st = strings.TrimSuffix(st, suffix)
	}
	return r == st
}

// appHostForms returns the lowercase forms a stored subdomain may take for the
// host that subdomain names: the bare label and "<label>.<base>".
func appHostForms(subdomain, baseDomain string) []string {
	label := strings.ToLower(subdomain)
	if baseDomain == "" {
		return []string{label}
	}
	suffix := "." + strings.ToLower(baseDomain)
	label = strings.TrimSuffix(label, suffix)
	return []string{label, label + suffix}
}
