package app

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// WakeTracker is the subset of *wake.WakeStateTracker that RouteSyncJob
// reads when deciding what upstream to push to Caddy. Declared as an
// interface so the wake/app import direction stays one-way (wake →
// app) — app/route_sync.go would import internal/wake otherwise and
// create a cycle. Satisfied by *wake.WakeStateTracker.
type WakeTracker interface {
	IsInWakeMode(containerName string) (host string, port int, ok bool)
}

// RouteSyncJob synchronizes routes from PostgreSQL (source of truth) to Caddy (runtime cache)
type RouteSyncJob struct {
	routeStore     *RouteStore
	routes         RouteLister // what a sync reads; routeStore unless replaced
	proxyManager   *ProxyManager
	l4ProxyManager *L4ProxyManager // optional, for tls_passthrough routes
	wakeTracker    WakeTracker     // optional; when set, sleeping containers route to daemon's wake handler
	interval       time.Duration

	mu      sync.Mutex
	running bool
	stopCh  chan struct{}
	doneCh  chan struct{}

	// l4Activated latches once the layer4 app has been brought up, and is
	// what lets the sync tell "never needed L4" apart from "had L4 and lost
	// it" (#1067).
	//
	// Caddy is configured entirely over the admin API, so a crash, restart
	// or binary swap reverts it to the stub Caddyfile and the layer4 app
	// disappears. The HTTP side self-heals via EnsureBaseConfig; L4 did not,
	// because its activation is guarded by "are there passthrough routes?"
	// — so a wipe that happened while the route set was empty left :443 as
	// plain HTTP indefinitely, with no PROXY/SNI passthrough and nothing to
	// notice.
	//
	// Guarded by mu: SyncNow can run concurrently with the ticker.
	l4Activated bool
}

// l4WasActivated reports whether this daemon has ever had layer4 up.
func (j *RouteSyncJob) l4WasActivated() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.l4Activated
}

// markL4Activated records that layer4 is up.
func (j *RouteSyncJob) markL4Activated() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.l4Activated = true
}

// NewRouteSyncJob creates a new route sync job
func NewRouteSyncJob(routeStore *RouteStore, proxyManager *ProxyManager, interval time.Duration) *RouteSyncJob {
	if interval <= 0 {
		interval = 5 * time.Second // default 5 seconds
	}

	return &RouteSyncJob{
		routeStore:   routeStore,
		routes:       routeStore,
		proxyManager: proxyManager,
		interval:     interval,
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
}

// SetRouteLister replaces where a sync reads the routes from. For tests that
// run a whole sync without Postgres.
func (j *RouteSyncJob) SetRouteLister(l RouteLister) { j.routes = l }

// SetL4ProxyManager sets the L4 proxy manager for TLS passthrough route sync.
func (j *RouteSyncJob) SetL4ProxyManager(l4 *L4ProxyManager) {
	j.l4ProxyManager = l4
}

// SetWakeTracker wires the wake-state tracker so the sync loop knows
// which containers are currently routed through the daemon's wake
// handler. Nil is allowed and disables the wake-coordination branch
// (the loop behaves exactly as it did before Phase 3).
func (j *RouteSyncJob) SetWakeTracker(t WakeTracker) {
	j.wakeTracker = t
}

// ProxyManager returns the underlying *ProxyManager so the wake
// wiring in DualServer can build a Router without having to pass
// proxyManager around as a separate construction parameter (it's
// already captured here).
func (j *RouteSyncJob) ProxyManager() *ProxyManager { return j.proxyManager }

// RouteStore returns the underlying *RouteStore for the same wiring
// reason as ProxyManager — DualServer composes a wake.WakeProxy from
// the same primitives the sync job already holds.
func (j *RouteSyncJob) RouteStore() *RouteStore { return j.routeStore }

// Start begins the background sync job
// It runs an immediate sync, then syncs at the configured interval
func (j *RouteSyncJob) Start(ctx context.Context) {
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return
	}
	j.running = true
	j.stopCh = make(chan struct{})
	j.doneCh = make(chan struct{})
	j.mu.Unlock()

	go j.run(ctx)
}

// Stop stops the background sync job
func (j *RouteSyncJob) Stop() {
	j.mu.Lock()
	if !j.running {
		j.mu.Unlock()
		return
	}
	j.mu.Unlock()

	close(j.stopCh)
	<-j.doneCh

	j.mu.Lock()
	j.running = false
	j.mu.Unlock()
}

// SyncNow triggers an immediate sync
func (j *RouteSyncJob) SyncNow(ctx context.Context) error {
	return j.sync(ctx)
}

// run is the main loop for the background sync job
func (j *RouteSyncJob) run(ctx context.Context) {
	defer close(j.doneCh)

	// Run initial sync immediately
	if err := j.sync(ctx); err != nil {
		log.Printf("[RouteSyncJob] Initial sync failed: %v", err)
	}

	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()

	for {
		select {
		case <-j.stopCh:
			log.Println("[RouteSyncJob] Stopping route sync job")
			return
		case <-ctx.Done():
			log.Println("[RouteSyncJob] Context cancelled, stopping route sync job")
			return
		case <-ticker.C:
			if err := j.sync(ctx); err != nil {
				log.Printf("[RouteSyncJob] Sync failed: %v", err)
			}
		}
	}
}

// sync performs the actual synchronization from PostgreSQL to Caddy
func (j *RouteSyncJob) sync(ctx context.Context) error {
	// Self-heal the base Caddy config first. The bundled Caddy boots from a stub
	// Caddyfile and is configured entirely over the admin API; any caddy
	// reload/restart/crash reverts the running config to that stub, wiping the
	// http app. Without this, the route diff below would loop on
	// "400 invalid traversal path" and :443 would stay dark (issue #400).
	// Rebuilding the base lets the diff repopulate HTTP routes (+ TLS subjects)
	// and re-activate layer4 on this same tick. Cheap (one GET) when intact.
	if rebuilt, err := j.proxyManager.EnsureBaseConfig(); err != nil {
		log.Printf("[RouteSyncJob] Base Caddy config reconcile failed: %v", err)
	} else if rebuilt {
		log.Printf("[RouteSyncJob] Caddy reverted to stub config — rebuilt base edge config; routes/TLS/L4 will be repopulated this sync (#400)")
		// Per-route TLS subjects come back via the diff below, but the
		// `*.<base-domain>` wildcard isn't tied to a route — re-provision it
		// here so a Caddy reload doesn't silently drop wildcard coverage (#389).
		if j.proxyManager.HasDNSChallenge() {
			if err := j.proxyManager.ProvisionWildcardTLS(); err != nil {
				log.Printf("[RouteSyncJob] re-provision wildcard TLS after rebuild failed: %v", err)
			}
		}
	}

	// Get routes from PostgreSQL (source of truth)
	dbRoutes, err := j.routes.List(ctx, true) // activeOnly = true
	if err != nil {
		return err
	}

	// Split routes by protocol type
	var httpGRPCRoutes []*RouteRecord
	var tlsPassthroughRoutes []*RouteRecord
	for _, r := range dbRoutes {
		if r.Protocol == string(RouteProtocolTLSPassthrough) {
			tlsPassthroughRoutes = append(tlsPassthroughRoutes, r)
		} else {
			httpGRPCRoutes = append(httpGRPCRoutes, r)
		}
	}

	// Sync HTTP/gRPC routes to ProxyManager (existing behavior)
	if err := j.syncHTTPRoutes(httpGRPCRoutes, tlsPassthroughRoutes...); err != nil {
		log.Printf("[RouteSyncJob] HTTP route sync error: %v", err)
	}

	// Sync TLS passthrough routes to L4ProxyManager
	if j.l4ProxyManager != nil {
		if err := j.syncL4Routes(tlsPassthroughRoutes); err != nil {
			log.Printf("[RouteSyncJob] L4 route sync error: %v", err)
		}
	}

	// Reconcile TLS automation subjects for every route that should have a
	// certificate. Deliberately AFTER syncHTTPRoutes, so routes added on this
	// tick are included, and deliberately not gated on that call succeeding —
	// the subjects of already-synced routes still need checking when one route
	// fails.
	//
	// syncHTTPRoutes only provisions TLS for routes it ADDS to Caddy; a route
	// already present takes the needsUpdate path, which never looks at TLS
	// subjects. Without this call a route whose subject went missing is never
	// repaired (#1584).
	if err := j.syncTLSSubjects(dbRoutes); err != nil {
		log.Printf("[RouteSyncJob] TLS subject reconcile error: %v", err)
	}

	return nil
}

// syncTLSSubjects ensures every active route that Caddy terminates TLS for has
// a subject in Caddy's TLS automation policies (#1584).
//
// Excludes TLS-passthrough routes: those terminate TLS at the backend, so
// Caddy must not chase a certificate for them. Excludes inactive routes for
// the same reason RemoveTLSSubject exists — no point spending ACME budget on a
// hostname nothing serves.
//
// The domain list is the union of dbRoutes and whatever Caddy's http app is
// CURRENTLY, actually serving (ListRoutes()) — not dbRoutes alone. A
// hostname can reach Caddy's http app through a route that predates or lives
// entirely outside Containarium's own route management — e.g. a
// tunnel-declared --public-aliases hostname (#1872), which is never added
// via AddRoute and so has no row here at all. Such a hostname relied
// entirely on Caddy's own built-in automatic-HTTPS subject discovery, which
// stops covering it once ActivateL4 moves the http app's server off :443 —
// silently breaking its certificate renewal with no dbRoutes-only reconciler
// able to notice or repair it (#1880). ListRoutes() reads only the http
// app's own routes, so it can never include a TLS-passthrough hostname
// (those live in the layer4 app) — no extra protocol filtering needed for
// this source. A failure reading it is logged and otherwise ignored, so a
// transient admin-API error never blocks reconciling the domains already
// known from dbRoutes.
func (j *RouteSyncJob) syncTLSSubjects(dbRoutes []*RouteRecord) error {
	if j.proxyManager == nil {
		return nil
	}

	seen := make(map[string]bool, len(dbRoutes))
	domains := make([]string, 0, len(dbRoutes))
	add := func(domain string) {
		if domain == "" || seen[domain] {
			return
		}
		seen[domain] = true
		domains = append(domains, domain)
	}

	for _, r := range dbRoutes {
		if r == nil || !r.Active || r.FullDomain == "" {
			continue
		}
		if r.Protocol == string(RouteProtocolTLSPassthrough) {
			continue
		}
		add(r.FullDomain)
	}

	if liveRoutes, err := j.proxyManager.ListRoutes(); err != nil {
		log.Printf("[RouteSyncJob] TLS subject reconcile: list live Caddy routes: %v "+
			"(continuing with dbRoutes-known domains only)", err)
	} else {
		for _, r := range liveRoutes {
			add(r.FullDomain)
		}
	}

	return j.proxyManager.EnsureTLSSubjects(domains)
}

// syncHTTPRoutes synchronizes HTTP/gRPC routes to the Caddy HTTP server.
// passthrough is not programmed here; it is only counted in the WAF report.
func (j *RouteSyncJob) syncHTTPRoutes(dbRoutes []*RouteRecord, passthrough ...*RouteRecord) error {
	// The edge binary can change under a running daemon; ask once per sync
	// whether it has the WAF module. No-op unless the WAF is requested.
	j.proxyManager.refreshWAFModule()

	// Get current routes from Caddy
	caddyRoutes, err := j.proxyManager.ListRoutes()
	if err != nil {
		return err
	}
	j.proxyManager.noteLiveWAF(caddyRoutes)

	// One read of the tenant WAF policies for the whole pass.
	snap, snapErr := j.proxyManager.wafSnapshot()
	var outcomes []WAFRouteOutcome
	var patches []PatchOutcome
	record := func(o *WAFRouteOutcome, route *RouteRecord) {
		// The daemon's own routes have no tenant to resolve.
		if o != nil && (o.Tenant != "" || route.CreatedBy != string(RouteCreatorSystem)) {
			outcomes = append(outcomes, *o)
		}
	}
	recordPatches := func(o *PatchOutcome) {
		if o != nil {
			patches = append(patches, *o)
		}
	}
	var held int

	// Build maps for efficient diffing
	dbRouteMap := make(map[string]*RouteRecord)
	for _, r := range dbRoutes {
		dbRouteMap[r.FullDomain] = r
	}

	caddyRouteMap := make(map[string]Route)
	for _, r := range caddyRoutes {
		caddyRouteMap[r.FullDomain] = r
	}

	var added, removed, updated int

	// Find routes to add or update (in DB but not in Caddy, or different)
	for domain, dbRoute := range dbRouteMap {
		var live *Route
		if caddyRoute, exists := caddyRouteMap[domain]; exists {
			live = &caddyRoute
		}
		ip, port := j.effectiveUpstream(dbRoute)
		protocol := recordProtocol(dbRoute)

		plan, err := j.proxyManager.planRoute(snap, snapErr, dbRoute.FullDomain, ip, port, protocol, live)
		if err != nil {
			held++
			continue
		}
		if live != nil && !plan.differs(*live) {
			record(plan.outcome, dbRoute)
			recordPatches(plan.patches)
			continue
		}
		written, err := j.proxyManager.applyRoute(snap, snapErr, dbRoute.FullDomain, ip, port, protocol, live, live != nil)
		if err != nil {
			log.Printf("[RouteSyncJob] Failed to program route %q: %v", domain, err)
			continue
		}
		record(written.outcome, dbRoute)
		recordPatches(written.patches)
		if live == nil {
			added++
		} else {
			updated++
		}
	}
	if held > 0 {
		log.Printf("[RouteSyncJob] %d route(s) left unprogrammed: %v: %v", held, errWAFPoliciesUnavailable, snapErr)
	}
	if snap != nil && snapErr == nil {
		for _, r := range passthrough {
			rw := snap.RouteWAF(r.FullDomain, r.TargetIP)
			if rw.Policy != nil || (rw.Tenant == "" && snap.Selects()) {
				record(&WAFRouteOutcome{
					Host: r.FullDomain, Tenant: rw.Tenant,
					State:  pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED,
					Reason: pb.WafRouteReason_WAF_ROUTE_REASON_TLS_PASSTHROUGH,
				}, r)
			}
			recordPatches(j.proxyManager.passthroughPatches(snap, r.FullDomain, rw.Tenant))
		}
		slices.SortFunc(outcomes, func(a, b WAFRouteOutcome) int { return strings.Compare(a.Host, b.Host) })
		slices.SortFunc(patches, func(a, b PatchOutcome) int { return strings.Compare(a.Host, b.Host) })
		j.proxyManager.publishWAFReport(snap, outcomes, patches)
	}

	// Find routes to remove (in Caddy but not in DB)
	for domain := range caddyRouteMap {
		if _, exists := dbRouteMap[domain]; !exists {
			if err := j.proxyManager.RemoveRoute(domain); err != nil {
				log.Printf("[RouteSyncJob] Failed to remove route %q: %v", domain, err)
				continue
			}
			removed++

			// The route is gone; its TLS automation subject must go too
			// (#1618). RemoveRoute only deletes the route, and
			// EnsureTLSSubjects is add-only by design, so without this the
			// subject survives forever: Caddy keeps trying to obtain a
			// certificate for a hostname that routes nowhere, and repeated
			// failed validations accumulate against the ACME account — Let's
			// Encrypt pauses accounts that rack them up. RemoveTLSSubject's
			// own doc names that cost; previously only the container-delete
			// cascade called it, so a route removed any other way leaked one.
			//
			// Deliberately AFTER a successful RemoveRoute: dropping the
			// subject while the route still serves would strand a live
			// hostname with no certificate, which is #1584's symptom.
			//
			// Wildcards are skipped. `*.<base-domain>` is per-cluster
			// (ProvisionWildcardTLS), not route-derived, and covers every
			// sibling host — removing it because one route disappeared would
			// take TLS away from all of them.
			if strings.HasPrefix(domain, "*.") {
				continue
			}
			if err := j.proxyManager.RemoveTLSSubject(domain); err != nil {
				// Non-fatal: the route is already gone, which is the
				// user-visible half. A leftover subject costs ACME retries,
				// not availability, and the next reap attempt will retry.
				log.Printf("[RouteSyncJob] Removed route %q but failed to drop its TLS subject: %v "+
					"— it will keep retrying ACME until cleaned up (#1618)", domain, err)
			}
		}
	}

	if added > 0 || removed > 0 || updated > 0 {
		log.Printf("[RouteSyncJob] HTTP routes synced: +%d added, -%d removed, ~%d updated", added, removed, updated)
	}

	return nil
}

// syncL4Routes synchronizes TLS passthrough routes to the Caddy L4 layer.
// L4 is lazily activated when passthrough routes exist and deactivated when empty.
func (j *RouteSyncJob) syncL4Routes(dbRoutes []*RouteRecord) error {
	// L4 ownership of :443 is a one-way latch. Activating L4 moves the HTTP
	// server off :443 onto the fallback port and hands :443 to the layer4
	// app; deactivating reverses it. BOTH rewrite the :443 listen address,
	// which restarts the :443 listener and drops every in-flight TLS
	// connection on it — including the response of a concurrent container
	// create (issue #416: edge create returns "tls: internal error" while
	// the box itself is provisioned). The 5s reconcile previously toggled
	// activate/deactivate on every 0<->1 transition in the passthrough-route
	// set, so any container's route churn bounced :443 for everyone.
	//
	// Fix: once L4 is active, keep it active. When the route set empties we
	// drain the SNI routes down to the catch-all (handled by the diff below)
	// instead of deactivating. A layer4 server holding only the catch-all is
	// behaviourally identical to the HTTP-on-:443 baseline — non-matching SNI
	// already falls through to the HTTP fallback — but it never rewrites the
	// listen address, so the listener is never restarted under live traffic.
	//
	// The same latch also covers Caddy losing its config entirely (#1067).
	// Once L4 has been up, a later tick finding the layer4 app gone means
	// Caddy reverted to its stub — not that we should stay lazy — so it is
	// rebuilt regardless of how many passthrough routes currently exist.
	// The route set being empty at that moment is exactly the case that
	// used to leave :443 as plain HTTP forever.
	if !j.l4ProxyManager.IsL4Active() {
		healing := j.l4WasActivated()
		if len(dbRoutes) == 0 && !healing {
			return nil // never activated and nothing to route — stay lazy
		}
		if err := j.l4ProxyManager.ActivateL4(); err != nil {
			return fmt.Errorf("failed to activate L4: %w", err)
		}
		if healing {
			log.Printf("[RouteSyncJob] layer4 app was missing though L4 had been active — Caddy "+
				"reverted to its stub config; rebuilt L4 and reclaimed :443 for %d passthrough route(s) (#1067)",
				len(dbRoutes))
		} else {
			log.Printf("[RouteSyncJob] L4 activated for %d passthrough route(s)", len(dbRoutes))
		}
	}
	// L4 is up now, however it got there.
	j.markL4Activated()

	// Get current L4 routes from Caddy
	caddyL4Routes, err := j.l4ProxyManager.ListL4Routes()
	if err != nil {
		return err
	}

	// Build maps for efficient diffing
	dbRouteMap := make(map[string]*RouteRecord)
	for _, r := range dbRoutes {
		dbRouteMap[r.FullDomain] = r
	}

	caddyL4Map := make(map[string]L4Route)
	for _, r := range caddyL4Routes {
		caddyL4Map[r.SNI] = r
	}

	var added, removed, updated int

	// Find routes to add or update
	for domain, dbRoute := range dbRouteMap {
		existing, exists := caddyL4Map[domain]

		if !exists {
			if err := j.l4ProxyManager.AddL4Route(dbRoute.FullDomain, dbRoute.TargetIP, dbRoute.TargetPort); err != nil {
				log.Printf("[RouteSyncJob] Failed to add L4 route %q: %v", domain, err)
				continue
			}
			added++
		} else if existing.UpstreamIP != dbRoute.TargetIP || existing.UpstreamPort != dbRoute.TargetPort {
			if err := j.l4ProxyManager.AddL4Route(dbRoute.FullDomain, dbRoute.TargetIP, dbRoute.TargetPort); err != nil {
				log.Printf("[RouteSyncJob] Failed to update L4 route %q: %v", domain, err)
				continue
			}
			updated++
		}
	}

	// Find routes to remove (in Caddy but not in DB)
	for sni := range caddyL4Map {
		if _, exists := dbRouteMap[sni]; !exists {
			if err := j.l4ProxyManager.RemoveL4Route(sni); err != nil {
				log.Printf("[RouteSyncJob] Failed to remove L4 route %q: %v", sni, err)
				continue
			}
			removed++
		}
	}

	if added > 0 || removed > 0 || updated > 0 {
		log.Printf("[RouteSyncJob] L4 routes synced: +%d added, -%d removed, ~%d updated", added, removed, updated)
	}

	return nil
}

// effectiveUpstream returns the (host, port) the sync job should push
// to Caddy for the given route. If the container is currently in wake
// mode, that's the daemon's wake handler address; otherwise it's the
// route's direct target. Centralised here so addRouteToCaddy,
// updateRouteInCaddy, and needsUpdate all agree.
func (j *RouteSyncJob) effectiveUpstream(route *RouteRecord) (string, int) {
	if j.wakeTracker != nil && route.ContainerName != "" {
		if host, port, ok := j.wakeTracker.IsInWakeMode(route.ContainerName); ok {
			return host, port
		}
	}
	return route.TargetIP, route.TargetPort
}

// recordProtocol is the protocol an HTTP-app route is programmed with.
func recordProtocol(r *RouteRecord) RouteProtocol {
	if r.Protocol == string(RouteProtocolGRPC) {
		return RouteProtocolGRPC
	}
	return RouteProtocolHTTP
}

// needsUpdate checks if a route needs to be updated in Caddy: its upstream,
// protocol or WAF handling differs from what the database and the tenant's WAF
// policy ask for.
func (j *RouteSyncJob) needsUpdate(dbRoute *RouteRecord, caddyRoute Route) bool {
	ip, port := j.effectiveUpstream(dbRoute)
	p := j.proxyManager
	if p == nil {
		p = &ProxyManager{} // no edge settings: compare the upstream alone
	}
	snap, snapErr := p.wafSnapshot()
	plan, err := p.planRoute(snap, snapErr, dbRoute.FullDomain, ip, port, recordProtocol(dbRoute), &caddyRoute)
	return err == nil && plan.differs(caddyRoute)
}
