package app

import (
	"fmt"
	"log"
	"net/http"
	"strings"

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

// refreshWAFModule re-probes the edge Caddy; a no-op unless the WAF is
// requested. A probe that fails keeps the last answer: an unreachable admin API
// is not evidence that the module went away.
func (p *ProxyManager) refreshWAFModule() {
	if !p.wafEnabled {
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
		log.Printf("[ProxyManager] ingress WAF module probe failed: %v", err)
		return
	}
	if state == p.wafModuleSeen {
		return
	}
	p.wafModuleSeen = state
	if state == wafModuleAbsent {
		log.Printf("[ProxyManager] WARNING: ingress WAF is requested but this Caddy has no http.handlers.waf module; " +
			"routes are served WITHOUT it. Install a Caddy built with coraza-caddy (the caddy release asset has it)")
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

// wafModule returns the last probe answer, probing first if there is none.
func (p *ProxyManager) wafModule() wafModuleState {
	if state := p.cachedWAFModule(); state != wafModuleUnknown {
		return state
	}
	p.refreshWAFModule()
	return p.cachedWAFModule()
}
