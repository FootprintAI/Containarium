package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
)

var (
	routeListFormat string
)

var routeListCmd = &cobra.Command{
	Use:   "list",
	Short: "List proxy routes",
	Long: `List all proxy routes configured in the reverse proxy.

Examples:
  # List all routes
  containarium route list --server <host:port>

  # List in JSON format
  containarium route list --format json`,
	Aliases: []string{"ls"},
	RunE:    runRouteList,
}

func init() {
	routeCmd.AddCommand(routeListCmd)

	routeListCmd.Flags().StringVarP(&routeListFormat, "format", "f", "table", "Output format: table, json")
}

func runRouteList(cmd *cobra.Command, args []string) error {
	if serverAddr == "" {
		return fmt.Errorf("--server is required")
	}

	apiClient, err := newRouteClient()
	if err != nil {
		return fmt.Errorf("failed to connect to server: %w", err)
	}
	defer func() { _ = apiClient.Close() }()

	routes, totalCount, err := apiClient.ListRoutes("", false)
	if err != nil {
		return fmt.Errorf("failed to list routes: %w", err)
	}

	// Output based on format
	switch routeListFormat {
	case "table":
		printRouteTableFormat(routes, totalCount)
	case "json":
		return printRouteJSONFormat(routes)
	default:
		return fmt.Errorf("unknown format: %s (use: table, json)", routeListFormat)
	}

	return nil
}

func printRouteTableFormat(routes []*pb.ProxyRoute, totalCount int32) {
	fmt.Printf("%-35s %-25s %-8s %-12s %s\n", "DOMAIN", "TARGET", "PORT", "STATUS", "WAF")
	fmt.Printf("%-35s %-25s %-8s %-12s %s\n",
		strings.Repeat("-", 35),
		strings.Repeat("-", 25),
		strings.Repeat("-", 8),
		strings.Repeat("-", 12),
		strings.Repeat("-", 18))

	if len(routes) == 0 {
		fmt.Println("No routes configured.")
		return
	}

	for _, route := range routes {
		status := "active"
		if !route.Active {
			status = "inactive"
		}

		domain := route.FullDomain
		if domain == "" {
			domain = route.Subdomain
		}

		fmt.Printf("%-35s %-25s %-8d %-12s %s\n",
			truncateRoute(escapeControl(domain), 35),
			truncateRoute(route.ContainerIp, 25),
			route.Port,
			status,
			routeWAFColumn(route.IngressWaf))
	}

	fmt.Println()
	fmt.Printf("Total: %d routes\n", totalCount)
}

// routeWAFColumn labels whether the ingress WAF inspects a route. "NONE" means
// it does not.
func routeWAFColumn(s pb.IngressWafStatus) string {
	switch s {
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED:
		return "attached"
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED:
		return "off"
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC:
		return "NONE (gRPC)"
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_TLS_PASSTHROUGH:
		return "NONE (passthrough)"
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_NOT_ATTACHED:
		return "NONE (no handler)"
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_EXEMPT:
		return "NONE (exempt)"
	case pb.IngressWafStatus_INGRESS_WAF_STATUS_REFUSED:
		return "REFUSED (503)"
	default:
		return "unknown"
	}
}

func printRouteJSONFormat(routes []*pb.ProxyRoute) error {
	output := map[string]interface{}{
		"routes":      routes,
		"total_count": len(routes),
	}

	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}

	fmt.Println(string(data))
	return nil
}

func truncateRoute(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
