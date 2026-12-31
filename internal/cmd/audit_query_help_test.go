//go:build !windows && !containarium_client

package cmd

import (
	"regexp"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// An --action value the help names has to be one the audit log can hold,
// or the documented command returns nothing (#4814).
func TestAuditQueryHelpNamesRecordedActions(t *testing.T) {
	recorded := map[string]bool{
		// internal/audit/middleware.go: "api_" + the HTTP method.
		"api_get": true, "api_post": true, "api_put": true, "api_delete": true,
		// internal/audit/ssh_collector.go
		"ssh_login": true,
	}
	// internal/audit/event_subscriber.go records the event type's name.
	for _, name := range pb.EventType_name {
		recorded[name] = true
	}

	var named []string
	examples := regexp.MustCompile(`--action[ =]([A-Za-z0-9_.]+)`)
	for _, m := range examples.FindAllStringSubmatch(auditQueryCmd.Long+"\n"+auditQueryCmd.Example, -1) {
		named = append(named, m[1])
	}
	usage := auditQueryCmd.Flags().Lookup("action").Usage
	_, list, ok := strings.Cut(usage, "e.g. ")
	if !ok {
		t.Fatalf("--action usage gives no example values: %q", usage)
	}
	for _, v := range strings.Split(strings.TrimSuffix(list, ")"), ",") {
		named = append(named, strings.TrimSpace(v))
	}

	for _, action := range named {
		if !recorded[action] {
			t.Errorf("help names --action %q, which nothing writes to the audit log", action)
		}
	}
}
