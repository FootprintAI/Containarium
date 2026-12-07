package waf

import "sync"

// Stats counts what the proxy did since it started. Connections: Accepted,
// Refused, Probes, the *Passthrough and *Closed ones. The rest are requests.
type Stats struct {
	Accepted uint64 `json:"accepted"`
	// Refused: destination not in the steer set, or a source outside its tenant.
	Refused uint64 `json:"refused"`
	// Probes are the process's own health checks.
	Probes                 uint64 `json:"probes"`
	HTTP2Passthrough       uint64 `json:"http2_passthrough"`
	NonHTTPPassthrough     uint64 `json:"non_http_passthrough"`
	NonHTTPClosed          uint64 `json:"non_http_closed"`
	ServerFirstPassthrough uint64 `json:"server_first_passthrough"`
	// Undecided connections never sent a whole request line, and were closed.
	Undecided uint64 `json:"undecided"`

	Requests  uint64 `json:"requests"`
	Inspected uint64 `json:"inspected"`
	Blocked   uint64 `json:"blocked"`
	Detected  uint64 `json:"detected"`
	// PolicyOff requests were forwarded because the policy no longer asks.
	PolicyOff       uint64 `json:"policy_off"`
	GRPCBodySkipped uint64 `json:"grpc_body_skipped"`
	BodyTruncated   uint64 `json:"body_truncated"`
	BodyRejected    uint64 `json:"body_rejected"`
	Upgraded        uint64 `json:"upgraded"`
	EngineErrors    uint64 `json:"engine_errors"`
	UpstreamErrors  uint64 `json:"upstream_errors"`
}

type counters struct {
	mu sync.Mutex
	s  Stats
}

func (c *counters) add(f func(*Stats)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(&c.s)
}

func (c *counters) snapshot() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s
}
