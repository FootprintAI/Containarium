package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/ostype"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var (
	outputFormat string
	filterState  string
	filterUser   string
	filterLabels []string
	showLabels   bool
	groupByLabel string
)

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List all containers",
	Long: `List all LXC containers with their current state, resources, and network information.

Examples:
  # List all containers
  containarium list

  # List only running containers
  containarium list --state running

  # List in JSON format
  containarium list --format json

  # List containers for a specific user
  containarium list --user alice

  # Filter by labels
  containarium list --label team=dev --label project=web

  # Show labels in table output
  containarium list --show-labels

  # Group containers by a label
  containarium list --group-by team

  # Group by label and show all labels
  containarium list --group-by env --show-labels`,
	Aliases: []string{"ls"},
	RunE:    runList,
}

func init() {
	rootCmd.AddCommand(listCmd)

	listCmd.Flags().StringVarP(&outputFormat, "format", "f", "table", "Output format: table, json, yaml")
	listCmd.Flags().StringVar(&filterState, "state", "all", "Filter by state: all, running, stopped")
	listCmd.Flags().StringVar(&filterUser, "user", "", "Filter by username")
	listCmd.Flags().StringSliceVarP(&filterLabels, "label", "l", []string{}, "Filter by label (key=value format, can be specified multiple times)")
	listCmd.Flags().BoolVar(&showLabels, "show-labels", false, "Show labels in table output")
	listCmd.Flags().StringVarP(&groupByLabel, "group-by", "g", "", "Group containers by a label key (e.g., --group-by team)")
}

func runList(cmd *cobra.Command, args []string) error {
	var containers []incus.ContainerInfo
	var err error

	// Check if using remote server
	if httpMode && serverAddr != "" {
		// Use HTTP client for remote server
		containers, err = listRemoteHTTP()
		if err != nil {
			return fmt.Errorf("failed to list containers from HTTP API: %w", err)
		}
	} else if serverAddr != "" {
		// Use gRPC client for remote server
		containers, err = listRemote()
		if err != nil {
			return fmt.Errorf("failed to list containers from remote server: %w", err)
		}
	} else {
		// Use local Incus connection
		containers, err = listLocal()
		if err != nil {
			return fmt.Errorf("failed to list containers: %w", err)
		}
	}

	// Parse label filters
	labelFilter := parseLabelFilter(filterLabels)

	// Apply filters
	var filtered []incus.ContainerInfo
	runningCount := 0
	stoppedCount := 0

	for _, c := range containers {
		// Filter by user
		if filterUser != "" {
			// Extract username from container name (format: username-container)
			username := strings.TrimSuffix(c.Name, "-container")
			if username != filterUser {
				continue
			}
		}

		// Filter by state
		if filterState != "all" {
			if filterState == "running" && !isContainerRunning(c.State) {
				continue
			}
			if filterState == "stopped" && !isContainerStopped(c.State) {
				continue
			}
		}

		// Filter by labels
		if len(labelFilter) > 0 {
			if !incus.MatchLabels(c.Labels, labelFilter) {
				continue
			}
		}

		// Count states
		if isContainerRunning(c.State) {
			runningCount++
		} else {
			stoppedCount++
		}

		filtered = append(filtered, c)
	}

	// Output based on format
	switch outputFormat {
	case "table":
		if groupByLabel != "" {
			printGroupedTableFormat(filtered, groupByLabel, showLabels)
		} else {
			printTableFormat(filtered, runningCount, stoppedCount, showLabels)
		}
	case "json":
		if groupByLabel != "" {
			return printGroupedJSONFormat(filtered, groupByLabel)
		}
		return printJSONFormat(filtered)
	case "yaml":
		if groupByLabel != "" {
			printGroupedYAMLFormat(filtered, groupByLabel)
		} else {
			printYAMLFormat(filtered)
		}
	default:
		return fmt.Errorf("unknown format: %s (use: table, json, yaml)", outputFormat)
	}

	return nil
}

func printTableFormat(containers []incus.ContainerInfo, running, stopped int, withLabels bool) {
	// MON column: ✓ when the container has app-emitted OTel
	// stamped in (environment.OTEL_EXPORTER_OTLP_ENDPOINT
	// non-empty). 3-char column keeps the table compact.
	// ISO column: lxc / vm / "-" when the backend did not report it (#2196).
	if withLabels {
		fmt.Printf("%-25s %-12s %-3s %-3s %-20s %-15s %s\n", "CONTAINER NAME", "STATUS", "ISO", "MON", "IP ADDRESS", "CPU/MEMORY", "LABELS")
		fmt.Printf("%-25s %-12s %-3s %-3s %-20s %-15s %s\n", strings.Repeat("-", 25), strings.Repeat("-", 12), "---", "---", strings.Repeat("-", 20), strings.Repeat("-", 15), strings.Repeat("-", 30))
	} else {
		fmt.Printf("%-25s %-12s %-3s %-3s %-20s %-15s\n", "CONTAINER NAME", "STATUS", "ISO", "MON", "IP ADDRESS", "CPU/MEMORY")
		fmt.Printf("%-25s %-12s %-3s %-3s %-20s %-15s\n", strings.Repeat("-", 25), strings.Repeat("-", 12), "---", "---", strings.Repeat("-", 20), strings.Repeat("-", 15))
	}

	if len(containers) == 0 {
		fmt.Println("No containers found.")
		return
	}

	monCount := 0
	for _, c := range containers {
		ip := c.IPAddress
		if ip == "" {
			ip = "-"
		}

		resources := fmt.Sprintf("%sc/%s", c.CPU, c.Memory)
		if c.CPU == "" && c.Memory == "" {
			resources = "-"
		}

		mon := "-"
		if c.MonitoringEnabled {
			mon = "✓"
			monCount++
		}
		iso := ostype.IsolationShort(ostype.IsolationFromInstanceType(c.InstanceType))

		if withLabels {
			labelStr := formatLabels(c.Labels)
			fmt.Printf("%-25s %-12s %-3s %-3s %-20s %-15s %s\n", escapeControl(c.Name), c.State, iso, mon, ip, resources, labelStr)
		} else {
			fmt.Printf("%-25s %-12s %-3s %-3s %-20s %-15s\n", escapeControl(c.Name), c.State, iso, mon, ip, resources)
		}
	}

	fmt.Println()
	fmt.Printf("Total: %d containers (%d running, %d stopped, %d monitored)\n", len(containers), running, stopped, monCount)
}

// formatLabels formats labels as a comma-separated string
func formatLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return "-"
	}
	var parts []string
	for k, v := range labels {
		parts = append(parts, escapeControl(k)+"="+escapeControl(v))
	}
	return strings.Join(parts, ",")
}

// parseLabelFilter parses label filter from key=value format
func parseLabelFilter(labelSlice []string) map[string]string {
	result := make(map[string]string)
	for _, label := range labelSlice {
		parts := strings.SplitN(label, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			if key != "" {
				result[key] = value
			}
		}
	}
	return result
}

// listJSON is the shape `containarium list --json` emits. A named struct
// rather than a map so the field names are checked at compile time — a typo
// in a map key produces valid JSON with the wrong shape, and the first thing
// to notice is whatever is parsing it.
type listJSON struct {
	Containers []incus.ContainerInfo `json:"containers"`
	TotalCount int                   `json:"total_count"`
}

func printJSONFormat(containers []incus.ContainerInfo) error {
	output := listJSON{Containers: containers, TotalCount: len(containers)}

	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}

	fmt.Println(string(data))
	return nil
}

func printYAMLFormat(containers []incus.ContainerInfo) {
	writeYAMLFormat(os.Stdout, containers)
}

func writeYAMLFormat(w io.Writer, containers []incus.ContainerInfo) {
	fmt.Fprintln(w, "containers:")
	for _, c := range containers {
		fmt.Fprintf(w, "  - name: %s\n", yamlScalar(c.Name))
		fmt.Fprintf(w, "    state: %s\n", yamlScalar(c.State))
		fmt.Fprintf(w, "    ip_address: %s\n", yamlScalar(c.IPAddress))
		fmt.Fprintf(w, "    monitoring_enabled: %t\n", c.MonitoringEnabled)
		if c.CPU != "" {
			fmt.Fprintf(w, "    cpu: %s\n", yamlScalar(c.CPU))
		}
		if c.Memory != "" {
			fmt.Fprintf(w, "    memory: %s\n", yamlScalar(c.Memory))
		}
		if len(c.Labels) > 0 {
			fmt.Fprintf(w, "    labels:\n")
			for k, v := range c.Labels {
				fmt.Fprintf(w, "      %s: %s\n", yamlScalar(k), yamlScalar(v))
			}
		}
		if len(c.ProvisioningWarnings) > 0 {
			fmt.Fprintf(w, "    provisioning_warnings:\n")
			for _, pw := range c.ProvisioningWarnings {
				fmt.Fprintf(w, "      - %s\n", yamlQuoted(pw))
			}
		}
	}
	fmt.Fprintf(w, "total_count: %d\n", len(containers))
}

// groupContainersByLabel groups containers by a specific label key
func groupContainersByLabel(containers []incus.ContainerInfo, labelKey string) map[string][]incus.ContainerInfo {
	groups := make(map[string][]incus.ContainerInfo)
	for _, c := range containers {
		labelValue := "(no label)"
		if c.Labels != nil {
			if val, ok := c.Labels[labelKey]; ok {
				labelValue = val
			}
		}
		groups[labelValue] = append(groups[labelValue], c)
	}
	return groups
}

// getSortedGroupKeys returns sorted group keys with "(no label)" at the end
func getSortedGroupKeys(groups map[string][]incus.ContainerInfo) []string {
	keys := make([]string, 0, len(groups))
	hasNoLabel := false
	for k := range groups {
		if k == "(no label)" {
			hasNoLabel = true
		} else {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if hasNoLabel {
		keys = append(keys, "(no label)")
	}
	return keys
}

func printGroupedTableFormat(containers []incus.ContainerInfo, labelKey string, withLabels bool) {
	groups := groupContainersByLabel(containers, labelKey)
	sortedKeys := getSortedGroupKeys(groups)

	totalCount := 0
	totalRunning := 0
	totalStopped := 0

	for _, groupValue := range sortedKeys {
		groupContainers := groups[groupValue]

		// Print group header
		fmt.Printf("\n=== %s: %s (%d containers) ===\n", escapeControl(labelKey), escapeControl(groupValue), len(groupContainers))

		// Print table header
		if withLabels {
			fmt.Printf("%-25s %-12s %-3s %-20s %-15s %s\n", "CONTAINER NAME", "STATUS", "ISO", "IP ADDRESS", "CPU/MEMORY", "LABELS")
			fmt.Printf("%-25s %-12s %-3s %-20s %-15s %s\n", strings.Repeat("-", 25), strings.Repeat("-", 12), "---", strings.Repeat("-", 20), strings.Repeat("-", 15), strings.Repeat("-", 30))
		} else {
			fmt.Printf("%-25s %-12s %-3s %-20s %-15s\n", "CONTAINER NAME", "STATUS", "ISO", "IP ADDRESS", "CPU/MEMORY")
			fmt.Printf("%-25s %-12s %-3s %-20s %-15s\n", strings.Repeat("-", 25), strings.Repeat("-", 12), "---", strings.Repeat("-", 20), strings.Repeat("-", 15))
		}

		for _, c := range groupContainers {
			ip := c.IPAddress
			if ip == "" {
				ip = "-"
			}

			resources := fmt.Sprintf("%sc/%s", c.CPU, c.Memory)
			if c.CPU == "" && c.Memory == "" {
				resources = "-"
			}
			iso := ostype.IsolationShort(ostype.IsolationFromInstanceType(c.InstanceType))

			if withLabels {
				labelStr := formatLabels(c.Labels)
				fmt.Printf("%-25s %-12s %-3s %-20s %-15s %s\n", escapeControl(c.Name), c.State, iso, ip, resources, labelStr)
			} else {
				fmt.Printf("%-25s %-12s %-3s %-20s %-15s\n", escapeControl(c.Name), c.State, iso, ip, resources)
			}

			totalCount++
			if isContainerRunning(c.State) {
				totalRunning++
			} else {
				totalStopped++
			}
		}
	}

	fmt.Println()
	fmt.Printf("Total: %d containers in %d groups (%d running, %d stopped)\n", totalCount, len(groups), totalRunning, totalStopped)
}

// groupedListJSON is the shape `containarium list --group-by --json` emits.
type groupedListJSON struct {
	GroupBy    string                           `json:"group_by"`
	Groups     map[string][]incus.ContainerInfo `json:"groups"`
	GroupCount int                              `json:"group_count"`
	TotalCount int                              `json:"total_count"`
}

func printGroupedJSONFormat(containers []incus.ContainerInfo, labelKey string) error {
	groups := groupContainersByLabel(containers, labelKey)

	output := groupedListJSON{
		GroupBy:    labelKey,
		Groups:     groups,
		GroupCount: len(groups),
		TotalCount: len(containers),
	}

	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}

	fmt.Println(string(data))
	return nil
}

func printGroupedYAMLFormat(containers []incus.ContainerInfo, labelKey string) {
	writeGroupedYAMLFormat(os.Stdout, containers, labelKey)
}

func writeGroupedYAMLFormat(w io.Writer, containers []incus.ContainerInfo, labelKey string) {
	groups := groupContainersByLabel(containers, labelKey)
	sortedKeys := getSortedGroupKeys(groups)

	fmt.Fprintf(w, "group_by: %s\n", yamlScalar(labelKey))
	fmt.Fprintln(w, "groups:")

	for _, groupValue := range sortedKeys {
		groupContainers := groups[groupValue]
		fmt.Fprintf(w, "  %s:\n", yamlScalar(groupValue))
		for _, c := range groupContainers {
			fmt.Fprintf(w, "    - name: %s\n", yamlScalar(c.Name))
			fmt.Fprintf(w, "      state: %s\n", yamlScalar(c.State))
			fmt.Fprintf(w, "      ip_address: %s\n", yamlScalar(c.IPAddress))
			if c.CPU != "" {
				fmt.Fprintf(w, "      cpu: %s\n", yamlScalar(c.CPU))
			}
			if c.Memory != "" {
				fmt.Fprintf(w, "      memory: %s\n", yamlScalar(c.Memory))
			}
			if len(c.Labels) > 0 {
				fmt.Fprintf(w, "      labels:\n")
				for k, v := range c.Labels {
					fmt.Fprintf(w, "        %s: %s\n", yamlScalar(k), yamlScalar(v))
				}
			}
		}
	}
	fmt.Fprintf(w, "group_count: %d\n", len(groups))
	fmt.Fprintf(w, "total_count: %d\n", len(containers))
}

// listRemote lists containers from remote gRPC server
func listRemote() ([]incus.ContainerInfo, error) {
	grpcClient, err := client.NewGRPCClient(serverAddr, certsDir, insecure)
	if err != nil {
		return nil, err
	}
	defer func() { _ = grpcClient.Close() }()

	return grpcClient.ListContainers()
}

// listRemoteHTTP lists containers from remote HTTP API
func listRemoteHTTP() ([]incus.ContainerInfo, error) {
	httpClient, err := client.NewHTTPClient(serverAddr, authToken)
	if err != nil {
		return nil, err
	}
	defer func() { _ = httpClient.Close() }()

	return httpClient.ListContainers()
}

// yamlScalar renders s for a hand-written YAML line. Ordinary values are
// returned unchanged so existing output does not move. A value holding a
// control character (ESC, CR, LF, ...) is emitted by the yaml encoder as a
// double-quoted scalar, where the bytes become \x1b / \r / \n escapes: no raw
// control byte reaches the terminal and parsing the output returns the
// original value (#3454).
func yamlScalar(s string) string {
	if !strings.ContainsFunc(s, isYAMLControl) {
		return s
	}
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
	out, err := yaml.Marshal(n)
	if err != nil {
		return strconv.QuoteToASCII(s)
	}
	return strings.TrimRight(string(out), "\n")
}

// yamlQuoted renders s as a double-quoted YAML string, always. For free text
// such as a provisioning warning (#4200), which holds ": ", "#", quotes and
// words like "true" that a plain scalar would turn into a mapping, a comment
// or a bool.
func yamlQuoted(s string) string {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
	out, err := yaml.Marshal(n)
	if err != nil {
		return strconv.QuoteToASCII(s)
	}
	return strings.TrimRight(string(out), "\n")
}

func isYAMLControl(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}
