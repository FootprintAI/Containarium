package boxlifecycle

import (
	"encoding/json"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestConfigValueRoundTrip(t *testing.T) {
	for _, r := range []pb.StopReason{
		pb.StopReason_STOP_REASON_UNKNOWN,
		pb.StopReason_STOP_REASON_API_REQUEST,
		pb.StopReason_STOP_REASON_AUTO_SLEEP,
		pb.StopReason_STOP_REASON_HOLD,
	} {
		v, ok := ConfigValue(r)
		if !ok || v == "" {
			t.Fatalf("ConfigValue(%v) = %q, %v; want a stored value", r, v, ok)
		}
		if got := Reported(true, v); got != r {
			t.Errorf("Reported(stopped, %q) = %v, want %v", v, got, r)
		}
	}
	if v, ok := ConfigValue(pb.StopReason_STOP_REASON_UNSPECIFIED); ok {
		t.Errorf("UNSPECIFIED must not be stored, got %q", v)
	}
}

func TestReported(t *testing.T) {
	auto, _ := ConfigValue(pb.StopReason_STOP_REASON_AUTO_SLEEP)
	cases := []struct {
		name    string
		stopped bool
		stored  string
		want    pb.StopReason
	}{
		{"running box has no stop to explain", false, auto, pb.StopReason_STOP_REASON_UNSPECIFIED},
		{"running, nothing stored", false, "", pb.StopReason_STOP_REASON_UNSPECIFIED},
		{"stopped with a stamp", true, auto, pb.StopReason_STOP_REASON_AUTO_SLEEP},
		{"stopped without a stamp is unknown", true, "", pb.StopReason_STOP_REASON_UNKNOWN},
		{"stopped with a garbage stamp is unknown", true, "ttl", pb.StopReason_STOP_REASON_UNKNOWN},
		{"stopped with UNSPECIFIED stored is unknown", true, pb.StopReason_STOP_REASON_UNSPECIFIED.String(), pb.StopReason_STOP_REASON_UNKNOWN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Reported(tc.stopped, tc.stored); got != tc.want {
				t.Errorf("Reported(%v, %q) = %v, want %v", tc.stopped, tc.stored, got, tc.want)
			}
		})
	}
}

func TestTTLRemaining(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		exp  time.Time
		want time.Duration
	}{
		{"no TTL", time.Time{}, 0},
		{"future", now.Add(90 * time.Minute), 90 * time.Minute},
		{"elapsed", now.Add(-time.Minute), 0},
	}
	for _, tc := range cases {
		if got := TTLRemaining(tc.exp, now); got != tc.want {
			t.Errorf("%s: TTLRemaining = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTTLLine(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		exp  time.Time
		want string
	}{
		{"none", time.Time{}, "none"},
		{"future", now.Add(2*time.Hour + 5*time.Minute), "auto-delete at 2026-12-06T14:05:00Z (in 2h5m)"},
		{"under a minute", now.Add(20 * time.Second), "auto-delete at 2026-12-06T12:00:20Z (in <1m)"},
		{"overdue", now.Add(-time.Minute), "auto-delete at 2026-12-06T11:59:00Z (overdue)"},
	}
	for _, tc := range cases {
		if got := TTLLine(tc.exp, now); got != tc.want {
			t.Errorf("%s: TTLLine = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAutoSleepLine(t *testing.T) {
	if got := AutoSleepLine(false, 15); got != "off" {
		t.Errorf("off: got %q", got)
	}
	if got := AutoSleepLine(true, 30); got != "on, 30m idle" {
		t.Errorf("on: got %q", got)
	}
}

func TestLastStopLine(t *testing.T) {
	at := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		r    pb.StopReason
		at   time.Time
		want string
	}{
		{"not stopped", pb.StopReason_STOP_REASON_UNSPECIFIED, time.Time{}, "none (not stopped)"},
		{"auto-sleep", pb.StopReason_STOP_REASON_AUTO_SLEEP, at, "AUTO_SLEEP at 2026-12-06T11:00:00Z"},
		{"unknown without a time", pb.StopReason_STOP_REASON_UNKNOWN, time.Time{}, "UNKNOWN"},
	}
	for _, tc := range cases {
		if got := LastStopLine(tc.r, tc.at); got != tc.want {
			t.Errorf("%s: LastStopLine = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSummarizeStatesEverything(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	got := Summarize(time.Time{}, false, 15, pb.StopReason_STOP_REASON_UNSPECIFIED, time.Time{}, now)
	want := Summary{TTL: "none", AutoSleep: "off", LastStop: "none (not stopped)"}
	if got != want {
		t.Errorf("Summarize = %+v, want %+v", got, want)
	}
	b, _ := json.Marshal(got)
	if string(b) != `{"ttl":"none","autoSleep":"off","lastStop":"none (not stopped)"}` {
		t.Errorf("json = %s", b)
	}
}

func TestJSONStopReason(t *testing.T) {
	type wrap struct {
		R JSONStopReason `json:"r"`
	}
	b, err := json.Marshal(wrap{R: JSONStopReason(pb.StopReason_STOP_REASON_HOLD)})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"r":"STOP_REASON_HOLD"}` {
		t.Errorf("marshal = %s", b)
	}
	cases := []struct {
		in   string
		want pb.StopReason
	}{
		{`{"r":"STOP_REASON_AUTO_SLEEP"}`, pb.StopReason_STOP_REASON_AUTO_SLEEP},
		{`{"r":3}`, pb.StopReason_STOP_REASON_AUTO_SLEEP},
		{`{"r":null}`, pb.StopReason_STOP_REASON_UNSPECIFIED},
		{`{}`, pb.StopReason_STOP_REASON_UNSPECIFIED},
		// A reason a newer daemon added: the box stopped for a reason this
		// build cannot name.
		{`{"r":"STOP_REASON_FROM_THE_FUTURE"}`, pb.StopReason_STOP_REASON_UNKNOWN},
	}
	for _, tc := range cases {
		var w wrap
		if err := json.Unmarshal([]byte(tc.in), &w); err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if pb.StopReason(w.R) != tc.want {
			t.Errorf("%s: got %v, want %v", tc.in, pb.StopReason(w.R), tc.want)
		}
	}
}
