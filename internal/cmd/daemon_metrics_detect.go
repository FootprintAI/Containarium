//go:build !windows && !containarium_client

package cmd

import (
	"fmt"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// detectCoreVictoriaMetricsURL returns the address of this host's core
// VictoriaMetrics container, or "" when there is none to use yet. The server
// runs EnsureVictoriaMetrics only when it gets "", so a container whose
// first-time setup is unfinished is skipped: the server then marks it complete
// if its services answer, and runs setup again if not (#4746). That happens
// only with app hosting, so without it the address is kept. A container with no
// IP address yet gives none either way.
func detectCoreVictoriaMetricsURL(host corePostgresHost, appHosting bool, logf func(string, ...any)) string {
	info, err := host.FindContainerByRole(incus.RoleVictoriaMetrics)
	if err != nil {
		logf("VictoriaMetrics auto-detect: no core-victoriametrics container found")
		return ""
	}
	if appHosting {
		pending, err := server.CoreSetupPending(host, info.Name)
		if err != nil {
			logf("VictoriaMetrics auto-detect: %v; not using it until setup is confirmed", err)
			return ""
		}
		if pending {
			logf("VictoriaMetrics auto-detect: %s has not finished its first-time setup", info.Name)
			return ""
		}
	}
	if info.IPAddress == "" {
		logf("VictoriaMetrics auto-detect: %s has no IP address yet", info.Name)
		return ""
	}
	url := fmt.Sprintf("http://%s:%d", info.IPAddress, server.DefaultVMPort)
	logf("Detected VictoriaMetrics at: %s", url)
	return url
}
