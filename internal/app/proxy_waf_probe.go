package app

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/limitio"
)

// wafModuleState is what this manager knows about the edge Caddy's
// http.handlers.waf module.
type wafModuleState int

const (
	wafModuleUnknown wafModuleState = iota // no probe has answered yet
	wafModulePresent
	wafModuleAbsent
)

// wafProbeCaddyfile uses the directive the coraza module registers. Adapting it
// only translates it to JSON; nothing is loaded.
const wafProbeCaddyfile = ":80 {\n\troute {\n\t\tcoraza_waf\n\t}\n}\n"

// wafProbeRetryAfter is how long a failed probe stands in for the next one, so
// that programming many routes does not wait on it once each.
const wafProbeRetryAfter = 5 * time.Second

// probeWAFModule asks Caddy whether it was built with coraza-caddy. The admin
// API has no module list, but its Caddyfile adapter rejects a directive no
// module registered, and that is the only side-effect-free way to ask a Caddy
// this daemon reaches over the admin API alone.
func (p *ProxyManager) probeWAFModule() (wafModuleState, error) {
	resp, err := p.httpClient.Post(p.caddyAdminURL+"/adapt", "text/caddyfile", strings.NewReader(wafProbeCaddyfile))
	if err != nil {
		return wafModuleUnknown, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return wafModulePresent, nil
	}
	body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if resp.StatusCode == http.StatusBadRequest && strings.Contains(string(body), "unrecognized directive") {
		return wafModuleAbsent, nil
	}
	return wafModuleUnknown, fmt.Errorf("caddy returned %d adapting the probe: %q", resp.StatusCode, body)
}

// refreshWAFModule re-probes the edge Caddy; a no-op unless this host offers
// the WAF. A probe that fails keeps the last answer: an unreachable admin API
// is not evidence that the module went away.
func (p *ProxyManager) refreshWAFModule() {
	if !p.wafOffered {
		return
	}
	// One probe at a time, so an answer asked for earlier cannot arrive late
	// and overwrite a newer one.
	p.wafProbeMu.Lock()
	defer p.wafProbeMu.Unlock()
	state, err := p.probeWAFModule()

	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	if err != nil {
		p.wafProbeFailedAt = time.Now()
		log.Printf("[ProxyManager] ingress WAF module probe failed: %v", err)
		return
	}
	p.wafProbeFailedAt = time.Time{}
	if state == p.wafModuleSeen {
		return
	}
	p.wafModuleSeen = state
	if state == wafModuleAbsent {
		log.Printf("[ProxyManager] WARNING: this host offers the ingress WAF but its Caddy has no http.handlers.waf module; " +
			"routes of tenants that opted in are served WITHOUT it, or refused (failure mode CLOSED). " +
			"Install a Caddy built with coraza-caddy (the caddy release asset has it)")
		return
	}
	log.Printf("[ProxyManager] ingress WAF module present")
}

// cachedWAFModule returns the last probe answer without asking again.
func (p *ProxyManager) cachedWAFModule() wafModuleState {
	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	return p.wafModuleSeen
}

// wafModule returns the last probe answer, probing first if there is none and
// no probe has just failed.
func (p *ProxyManager) wafModule() wafModuleState {
	p.wafMu.Lock()
	state, failedAt := p.wafModuleSeen, p.wafProbeFailedAt
	p.wafMu.Unlock()
	if state != wafModuleUnknown || (!failedAt.IsZero() && time.Since(failedAt) < wafProbeRetryAfter) {
		return state
	}
	p.refreshWAFModule()
	return p.cachedWAFModule()
}

// noteLiveWAF takes a WAF handler in the running config as the answer when no
// probe has given one: Caddy only runs a handler it could load.
func (p *ProxyManager) noteLiveWAF(routes []Route) {
	if !p.wafOffered || !slices.ContainsFunc(routes, func(r Route) bool { return r.WAFFingerprint != "" || r.PatchFingerprint != "" }) {
		return
	}
	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	if p.wafModuleSeen == wafModuleUnknown {
		p.wafModuleSeen = wafModulePresent
	}
}
