//go:build windows || containarium_client

package cmd

import "github.com/spf13/cobra"

// `waf serve` is a host process: it is not in the client CLI, which therefore
// does not link the rule engine.
func addWafServeCmd(*cobra.Command) {}
