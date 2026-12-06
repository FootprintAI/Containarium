// Package boxlifecycle is the one place that turns a box's stored lifecycle
// state (#3977) into the typed StopReason and the text `containarium get`
// and the MCP tools print. The daemon (writing and reading
// user.containarium.stop_reason), the CLI and the MCP server all use it, so
// they cannot drift.
package boxlifecycle

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ConfigValue maps a reason to the value stored in
// user.containarium.stop_reason: the generated enum name. ok is false for
// UNSPECIFIED, which is never stored (it means "not stopped").
func ConfigValue(r pb.StopReason) (string, bool) {
	if r == pb.StopReason_STOP_REASON_UNSPECIFIED {
		return "", false
	}
	if _, known := pb.StopReason_name[int32(r)]; !known {
		return "", false
	}
	return r.String(), true
}

// Reported is the reason a box reports. A box that is not stopped has no
// stop to explain (UNSPECIFIED). A stopped box reports its stored reason, or
// UNKNOWN when none is stored or the stored value is not one this build
// knows: the daemon never guesses.
func Reported(stopped bool, stored string) pb.StopReason {
	if !stopped {
		return pb.StopReason_STOP_REASON_UNSPECIFIED
	}
	v, ok := pb.StopReason_value[stored]
	if !ok || pb.StopReason(v) == pb.StopReason_STOP_REASON_UNSPECIFIED {
		return pb.StopReason_STOP_REASON_UNKNOWN
	}
	return pb.StopReason(v)
}

// TTLRemaining is the time left before the TTL sweeper deletes the box. Zero
// when no TTL is set (zero expiresAt) or it has already elapsed.
func TTLRemaining(expiresAt, now time.Time) time.Duration {
	if expiresAt.IsZero() || !expiresAt.After(now) {
		return 0
	}
	return expiresAt.Sub(now)
}

// TTLLine states the box's TTL: "none", or "auto-delete at <time> (in
// <duration>)".
func TTLLine(expiresAt, now time.Time) string {
	if expiresAt.IsZero() {
		return "none"
	}
	at := expiresAt.UTC().Format(time.RFC3339)
	left := TTLRemaining(expiresAt, now)
	if left == 0 {
		return fmt.Sprintf("auto-delete at %s (overdue)", at)
	}
	return fmt.Sprintf("auto-delete at %s (in %s)", at, shortDuration(left))
}

// AutoSleepLine states the auto-sleep setting: "off", or "on, <n>m idle".
func AutoSleepLine(enabled bool, idleMinutes int32) string {
	if !enabled {
		return "off"
	}
	return fmt.Sprintf("on, %dm idle", idleMinutes)
}

// LastStopLine states why and when the box last stopped: "none (not
// stopped)", or "<REASON> at <time>" (the time is left out when unknown).
func LastStopLine(r pb.StopReason, stoppedAt time.Time) string {
	if r == pb.StopReason_STOP_REASON_UNSPECIFIED {
		return "none (not stopped)"
	}
	name := strings.TrimPrefix(r.String(), "STOP_REASON_")
	if stoppedAt.IsZero() {
		return name
	}
	return fmt.Sprintf("%s at %s", name, stoppedAt.UTC().Format(time.RFC3339))
}

// Summary is the box's lifecycle state as `containarium get` prints it and
// the MCP tools return it: every line present, "none"/"off" stated rather
// than omitted.
type Summary struct {
	TTL       string `json:"ttl"`
	AutoSleep string `json:"autoSleep"`
	LastStop  string `json:"lastStop"`
}

// Summarize builds the Summary. reason is the reported reason (see Reported).
func Summarize(ttlExpiresAt time.Time, autoSleep bool, idleMinutes int32, reason pb.StopReason, stoppedAt, now time.Time) Summary {
	return Summary{
		TTL:       TTLLine(ttlExpiresAt, now),
		AutoSleep: AutoSleepLine(autoSleep, idleMinutes),
		LastStop:  LastStopLine(reason, stoppedAt),
	}
}

// shortDuration renders a duration as hours and minutes ("2h5m", "45m"),
// or "<1m".
func shortDuration(d time.Duration) string {
	m := int64(d / time.Minute)
	if m < 1 {
		return "<1m"
	}
	if h := m / 60; h > 0 {
		return fmt.Sprintf("%dh%dm", h, m%60)
	}
	return fmt.Sprintf("%dm", m)
}

// JSONStopReason is pb.StopReason with the encoding grpc-gateway uses
// (protojson enum names, UseEnumNumbers false), for the plain encoding/json
// structs the REST clients decode into.
type JSONStopReason pb.StopReason

// MarshalJSON writes the enum name.
func (r JSONStopReason) MarshalJSON() ([]byte, error) {
	return json.Marshal(pb.StopReason(r).String())
}

// UnmarshalJSON accepts the enum name or number, as protojson does. A name
// this build does not know is UNKNOWN: the box stopped for a reason a newer
// daemon can name and this client cannot.
func (r *JSONStopReason) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*r = JSONStopReason(pb.StopReason_STOP_REASON_UNSPECIFIED)
		return nil
	}
	var n int32
	if err := json.Unmarshal(b, &n); err == nil {
		*r = JSONStopReason(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("stop reason: %w", err)
	}
	if v, ok := pb.StopReason_value[s]; ok {
		*r = JSONStopReason(v)
		return nil
	}
	*r = JSONStopReason(pb.StopReason_STOP_REASON_UNKNOWN)
	return nil
}
