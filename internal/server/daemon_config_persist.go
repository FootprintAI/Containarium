//go:build !containarium_client

package server

import (
	"context"
	"log"
	"strconv"
)

// daemonConfigSink is the slice of *app.DaemonConfigStore that saving the
// running config needs.
type daemonConfigSink interface {
	SetAll(ctx context.Context, config map[string]string) error
}

// persistDaemonConfig saves the running daemon config for the next start to
// load. A nil sink means there is no config store. When this start could not
// read the saved config, nothing is written: the values it runs on are flag
// defaults, not the operator's settings (#4617).
func persistDaemonConfig(ctx context.Context, sink daemonConfigSink, config *DualServerConfig) {
	if config.DaemonConfigUnread {
		log.Printf("Warning: the saved daemon config could not be read at startup; not saving this start's daemon config to PostgreSQL, so any saved values stay as they are")
		return
	}
	if sink == nil {
		return
	}
	configMap := map[string]string{
		"base_domain":        config.BaseDomain,
		"http_port":          strconv.Itoa(config.HTTPPort),
		"grpc_port":          strconv.Itoa(config.GRPCPort),
		"listen_address":     config.GRPCAddress,
		"enable_rest":        strconv.FormatBool(config.EnableREST),
		"enable_mtls":        strconv.FormatBool(config.EnableMTLS),
		"enable_app_hosting": strconv.FormatBool(config.EnableAppHosting),
	}
	if err := sink.SetAll(ctx, configMap); err != nil {
		log.Printf("Warning: Failed to save daemon config to PostgreSQL: %v", err)
		return
	}
	log.Printf("Daemon config persisted to PostgreSQL")
}
