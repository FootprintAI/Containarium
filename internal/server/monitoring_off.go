package server

// warnMonitoringOff says that an app-hosting daemon is starting without a
// metrics address. Startup detection gives none for an unfinished metrics
// container, so that EnsureVictoriaMetrics runs; a start that never gets there
// (no PostgreSQL address, PostgreSQL setup failed, no Incus client) would
// otherwise turn monitoring off without saying so (#4765).
func warnMonitoringOff(appHosting bool, victoriaMetricsURL string, logf func(string, ...any)) {
	if appHosting && victoriaMetricsURL == "" {
		logf("Warning: Monitoring is off: this start has no VictoriaMetrics address. " +
			"The log lines above give the cause.")
	}
}
