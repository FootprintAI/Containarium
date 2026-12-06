package server

import appconfig "github.com/footprintai/containarium/internal/config"

// logSentryObjectGap logs, at WARN, that the sentry is armed but no eBPF object
// is configured (#3940), and returns whether it did. It is silent when the
// sentry is off or an object is named; a named object that then fails to load
// is reported by the enforcer's own start-up error and `sentry status`.
func logSentryObjectGap(logf func(string, ...any), sentryArmed bool, bpfObject string) bool {
	gap := appconfig.SentryObjectGap(sentryArmed, bpfObject)
	if gap == "" {
		return false
	}
	logf("WARNING: %s", gap)
	return true
}
