#!/usr/bin/env bash
# Sourced by deploy-binary.sh: can the primary fetch its peer certificate with
# the new binary (#4101)? Tested by scripts/test-backend-tls-preflight.sh.
#
# The patterns are grep -E, run on the host over the env file and unit files.
# They read lines, not effective configuration: a flag that overrides an env
# value elsewhere in those files is not seen.

# A line that is not a comment ("#" or ";" as its first non-blank character).
_tls_live_line='^[[:space:]]*([^#;[:space:]].*)?'
# The values strconv.ParseBool, and so the daemon, reads as true.
_tls_true='(1|t|T|TRUE|true|True)'
_tls_quote="[\"']?"
_tls_end="([[:space:]\"']|\$)"

# An https:// sentinel URL, or a loopback http:// one, which the daemon allows.
_tls_url="(CONTAINARIUM_SENTINEL_URL=|--sentinel-url(=|[[:space:]]+))${_tls_quote}(https://|http://(localhost|127\\.[0-9]+\\.[0-9]+\\.[0-9]+|\\[::1\\])(:[0-9]+)?(/|[[:space:]\"']|\$))"
# The plaintext opt-in, as an env value or as a flag.
_tls_optin_env="CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=${_tls_quote}${_tls_true}${_tls_end}"
_tls_optin_flag="--insecure-peer-pki-bootstrap(=${_tls_true})?${_tls_end}"

PRIMARY_PEER_CERT_PATTERN="${_tls_live_line}(${_tls_url}|${_tls_optin_env}|${_tls_optin_flag})"

# tls_check_cmd <pattern> <paths>: the command to run on a host. It prints
# TLS_OK or TLS_MISSING. <paths> is left unquoted so its globs expand there.
tls_check_cmd() {
    printf 'sudo grep -qsE -- %q %s && echo TLS_OK || echo TLS_MISSING\n' "$1" "$2"
}
