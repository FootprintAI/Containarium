package server

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// Vars so tests can shorten them.
var (
	// watchdogStartWait bounds how long a daemon may say that it is still
	// starting. Its own waits, for the core containers and for Postgres, take
	// up to 2 minutes each.
	watchdogStartWait = 10 * time.Minute
	// watchdogSettle is how long a daemon must run on after its startup before
	// the upgrade counts as successful.
	watchdogSettle = 15 * time.Second
)

// watchdogHealth is one answer from /health.
type watchdogHealth struct {
	ok bool // 200: the daemon is up, "degraded" included
	// starting: up, but its startup is not finished and can still fail. A
	// daemon from before #4796 does not say so; its 200 counts as started.
	starting bool
	reason   string // why it is degraded, "" if healthy or not known
	version  string // "" if the answer gives none
}

func getWatchdogHealth(client *http.Client, url string) watchdogHealth {
	resp, err := client.Get(url) //nolint:noctx
	if err != nil {
		return watchdogHealth{}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return watchdogHealth{}
	}
	var body struct {
		Starting bool   `json:"starting"`
		Reason   string `json:"reason"`
		Version  string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return watchdogHealth{ok: true}
	}
	return watchdogHealth{ok: true, starting: body.Starting, reason: body.Reason, version: body.Version}
}
