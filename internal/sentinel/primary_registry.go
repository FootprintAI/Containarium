package sentinel

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// PrimaryTTL is the maximum age of a Primary registration before it's considered
// stale and may be evicted. Primaries are expected to heartbeat every PrimaryTTL/3.
const PrimaryTTL = 90 * time.Second

// Primary represents a registered primary daemon serving one pool.
type Primary struct {
	Pool     Pool     `json:"pool"`
	Hostname string   `json:"hostname"`          // primary's own subdomain (e.g. prod.example.com)
	Aliases  []string `json:"aliases,omitempty"` // additional hostnames the primary's Caddy routes (e.g. api.example.com, voice.example.com)
	// BaseDomains anchor suffix routing: any inbound SNI of the form
	// "<anything>.<one-of-BaseDomains>" routes to this primary, so
	// containers that get an ad-hoc subdomain via expose_port don't
	// need to be re-registered as aliases. A primary can advertise
	// multiple base domains so one backend can host workloads that
	// publish under different parent domains (e.g. a lab backend
	// serving both *.lab.example.com and *.demo.example.org).
	// Empty (the default) disables suffix matching for this primary
	// — exact Hostname/Aliases still work. See docs/PER-POOL-BASE-DOMAIN.md.
	BaseDomains   []string  `json:"base_domains,omitempty"`
	IP            string    `json:"ip"`   // primary's reachable IP (typically internal VPC IP)
	Port          int       `json:"port"` // HTTPS port on the primary (typically 443)
	BackendID     string    `json:"backend_id,omitempty"`
	RegisteredAt  time.Time `json:"registered_at"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	// AliasHealth is the result of the most recent end-to-end reachability
	// probe (see checkTunnelPrimaries) of Hostname and each entry in
	// Aliases. Only populated for tunnel-backed primaries (BackendID set) —
	// registration alone proves the sentinel can route SNI here, not that
	// the primary's own Caddy actually serves each declared hostname
	// (#1872: a primary can be fully registered here and still 502 for an
	// alias its Caddy was never configured with).
	AliasHealth []AliasHealth `json:"alias_health,omitempty"`
	// rev is bumped on every Register() call for this pool (see
	// PrimaryRegistry.nextRev) and threaded through to SetAliasHealth by
	// checkTunnelPrimaries. It exists so a reachability sweep that started
	// against an old declaration (before a Register() replaced
	// Hostname/Aliases/BackendID mid-sweep) can't have its stale results
	// attributed to the new declaration — SetAliasHealth discards a rev
	// that no longer matches. Not exposed via JSON; internal bookkeeping.
	rev uint64
	// owner is who registered this primary through RegisterOwned ("" for a
	// plain Register). Not exposed via JSON.
	owner string
}

// AliasHealth records one hostname's most recent reachability probe
// result for a tunnel-promoted primary. See Manager.checkTunnelPrimaries.
type AliasHealth struct {
	Hostname  string    `json:"hostname"`
	Reachable bool      `json:"reachable"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// PrimaryRegistry tracks pool → primary mappings populated by daemon
// self-registration. Entries that don't heartbeat within PrimaryTTL are
// evicted on read.
type PrimaryRegistry struct {
	mu        sync.RWMutex
	primaries map[Pool]*Primary
	now       func() time.Time
	// nextRev hands out Primary.rev values. Monotonic across all pools;
	// only comparisons within one pool's successive registrations are
	// meaningful. Same idiom as TunnelSpot.Generation.
	nextRev uint64
}

// NewPrimaryRegistry creates an empty registry.
func NewPrimaryRegistry() *PrimaryRegistry {
	return &PrimaryRegistry{
		primaries: make(map[Pool]*Primary),
		now:       time.Now,
	}
}

// Register inserts or updates a primary. Pool must be non-empty (one primary
// per pool). The RegisteredAt timestamp is preserved on update.
func (r *PrimaryRegistry) Register(p Primary) *Primary {
	r.mu.Lock()
	defer r.mu.Unlock()
	stored := r.registerLocked(p)
	stored.owner = ""
	return stored
}

// registerLocked is Register's body; the caller holds mu and sets the owner.
func (r *PrimaryRegistry) registerLocked(p Primary) *Primary {
	now := r.now()
	r.nextRev++
	rev := r.nextRev
	if existing, ok := r.primaries[p.Pool]; ok {
		// Update fields that can change, keep original RegisteredAt
		existing.Hostname = p.Hostname
		existing.Aliases = p.Aliases
		existing.BaseDomains = p.BaseDomains
		existing.IP = p.IP
		existing.Port = p.Port
		existing.BackendID = p.BackendID
		existing.LastHeartbeat = now
		// The declaration just changed identity (new hostname/aliases/
		// backend) — any AliasHealth on file was probed against the OLD
		// declaration and would otherwise linger under the new one,
		// misattributed. Clearing it here plus bumping rev means an
		// in-flight sweep from before this Register() call gets its
		// SetAliasHealth rejected below rather than clobbering (or being
		// clobbered by) the fresh declaration.
		existing.AliasHealth = nil
		existing.rev = rev
		return existing
	}

	stored := p
	stored.RegisteredAt = now
	stored.LastHeartbeat = now
	stored.rev = rev
	r.primaries[p.Pool] = &stored
	return &stored
}

// ErrPrimaryHeldByAnotherOwner is returned when a pool already has a live
// primary registered by a different owner.
var ErrPrimaryHeldByAnotherOwner = errors.New("this pool's primary is held by another owner")

// RegisterOwned is Register for an authenticated owner (a tunnel token's
// owner, or poolOwner for an HTTP registration). A pool has one primary, so a
// different owner may not replace a pool's live primary: that would take the
// pool's routing away from whoever holds it. The check and the write are one
// step under the registry lock. A stale primary does not hold its pool.
func (r *PrimaryRegistry) RegisterOwned(p Primary, owner string) (*Primary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.primaries[p.Pool]; ok && !r.isStale(existing, r.now()) &&
		existing.owner != "" && existing.owner != owner {
		return nil, ErrPrimaryHeldByAnotherOwner
	}
	stored := r.registerLocked(p)
	stored.owner = owner
	return stored, nil
}

// OwnerConflict reports whether owner would be refused by RegisterOwned for
// pool right now. It is a preview for an early, clean refusal; RegisterOwned
// is what decides.
func (r *PrimaryRegistry) OwnerConflict(pool Pool, owner string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	existing, ok := r.primaries[pool]
	return ok && !r.isStale(existing, r.now()) && existing.owner != "" && existing.owner != owner
}

// SetAliasHealth records the latest reachability probe results for pool's
// Hostname/Aliases (see Manager.checkTunnelPrimaries), scoped to the
// declaration revision (rev) the probe actually ran against — the Primary
// snapshot's rev field, from PrimaryRegistry.All() at the time the sweep
// started. No-op if pool isn't currently registered (a probe result racing
// an Unregister/disconnect can't resurrect a stale entry) or if rev no
// longer matches the current declaration (Register() replaced it —
// possibly with different Hostname/Aliases — while the sweep was still
// running against the old one).
func (r *PrimaryRegistry) SetAliasHealth(pool Pool, rev uint64, health []AliasHealth) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.primaries[pool]
	if !ok || p.rev != rev {
		return
	}
	p.AliasHealth = health
}

// Heartbeat refreshes the LastHeartbeat timestamp for a pool. Returns the
// updated primary, or nil if the pool isn't registered.
func (r *PrimaryRegistry) Heartbeat(pool Pool) *Primary {
	r.mu.Lock()
	defer r.mu.Unlock()

	p, ok := r.primaries[pool]
	if !ok {
		return nil
	}
	p.LastHeartbeat = r.now()
	return p
}

// HeartbeatOwned is Heartbeat for an authenticated owner: it refreshes the
// pool's primary only when owner registered it (or it was registered without
// an owner). A caller that never held the pool must not be told its
// registration is alive. Returns nil, nil when the pool isn't registered.
func (r *PrimaryRegistry) HeartbeatOwned(pool Pool, owner string) (*Primary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.primaries[pool]
	if !ok {
		return nil, nil
	}
	if p.owner != "" && p.owner != owner {
		return nil, ErrPrimaryHeldByAnotherOwner
	}
	p.LastHeartbeat = r.now()
	return p, nil
}

// UnregisterOwned is Unregister for an authenticated owner: it removes the
// pool's primary only when owner registered it (or it was registered without
// an owner). A different owner's primary stays, live or stale: removing it
// would let the caller take the pool with its next registration. Reports
// whether an entry was removed.
func (r *PrimaryRegistry) UnregisterOwned(pool Pool, owner string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.primaries[pool]
	if !ok {
		return false, nil
	}
	if p.owner != "" && p.owner != owner {
		return false, ErrPrimaryHeldByAnotherOwner
	}
	delete(r.primaries, pool)
	return true, nil
}

// Unregister removes a primary by pool name. Returns true if it existed.
func (r *PrimaryRegistry) Unregister(pool Pool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.primaries[pool]
	delete(r.primaries, pool)
	return ok
}

// UnregisterByBackendID removes any primary entry whose BackendID matches.
// Used when a tunnel-registered primary disconnects. Returns the number of
// entries removed.
func (r *PrimaryRegistry) UnregisterByBackendID(backendID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for pool, p := range r.primaries {
		if p.BackendID == backendID {
			delete(r.primaries, pool)
			removed++
		}
	}
	return removed
}

// isStale returns true if a primary's heartbeat is too old.
//
// Tunnel-backed primaries (BackendID != "") have explicit lifecycle hooks
// — OnTunnelConnect adds them, OnTunnelDisconnect calls
// UnregisterByBackendID. TTL is for HTTP-registered primaries that may
// have died without DELETE'ing themselves. Skipping TTL for tunnel-backed
// entries prevents the registry from forgetting them while their yamux
// session is still alive (which would otherwise happen 90s after handshake
// since nothing refreshes their heartbeat).
func (r *PrimaryRegistry) isStale(p *Primary, now time.Time) bool {
	if p.BackendID != "" {
		return false
	}
	return now.Sub(p.LastHeartbeat) > PrimaryTTL
}

// LookupByPool returns the primary serving the given pool, or nil. Stale
// entries are treated as absent.
func (r *PrimaryRegistry) LookupByPool(pool Pool) *Primary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.primaries[pool]
	if !ok {
		return nil
	}
	if r.isStale(p, r.now()) {
		return nil
	}
	return p
}

// LookupByHostname returns the primary registered for the given public
// hostname, matching either the Hostname or any of the Aliases. Stale
// entries are skipped. Used by the SNI router.
func (r *PrimaryRegistry) LookupByHostname(hostname string) *Primary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	for _, p := range r.primaries {
		if r.isStale(p, now) {
			continue
		}
		if p.Hostname == hostname {
			return p
		}
		for _, a := range p.Aliases {
			if a == hostname {
				return p
			}
		}
	}
	return nil
}

// LookupByBaseDomainSuffix returns the primary whose BaseDomains
// contain the longest proper DNS suffix of hostname (i.e. hostname is
// of the form "<sub>.<one-of-BaseDomains>"). A primary may advertise
// multiple base domains; each is considered independently. The base
// domain itself is NOT a match — only strict sub-hostnames — so a
// primary's BaseDomains can include another primary's Hostname
// without colliding here. Returns nil when no primary qualifies or
// when two primaries tie on suffix length (ambiguity is a
// misconfiguration; fail closed rather than pick one arbitrarily).
// Stale entries are skipped.
//
// Used by the SNI router after LookupByHostname misses, to route
// ad-hoc container subdomains (e.g. blog.example.org) without
// each one being pre-registered as an alias.
func (r *PrimaryRegistry) LookupByBaseDomainSuffix(hostname string) *Primary {
	if hostname == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()

	var best *Primary
	bestLen := 0
	tie := false
	for _, p := range r.primaries {
		if r.isStale(p, now) {
			continue
		}
		for _, bd := range p.BaseDomains {
			if bd == "" {
				continue
			}
			if !strings.HasSuffix(hostname, "."+bd) {
				continue
			}
			switch {
			case len(bd) > bestLen:
				best = p
				bestLen = len(bd)
				tie = false
			case len(bd) == bestLen && best != nil && p != best:
				tie = true
			}
		}
	}
	if tie {
		return nil
	}
	return best
}

// All returns a snapshot of registered primaries. Stale entries are excluded
// and evicted from the underlying map.
func (r *PrimaryRegistry) All() []*Primary {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	out := make([]*Primary, 0, len(r.primaries))
	for pool, p := range r.primaries {
		if r.isStale(p, now) {
			delete(r.primaries, pool)
			continue
		}
		copy := *p
		out = append(out, &copy)
	}
	return out
}

// ScopeForBackend returns the domains the primary registered by backendID
// covers (hostname, aliases, base domains), or an empty scope when that
// backend holds no live primary registration.
func (r *PrimaryRegistry) ScopeForBackend(backendID string) CertScope {
	if backendID == "" {
		return CertScope{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	var scope CertScope
	for _, p := range r.primaries {
		if p.BackendID != backendID || r.isStale(p, now) {
			continue
		}
		if scope.Hostname == "" {
			scope.Hostname = strings.ToLower(p.Hostname)
		} else {
			scope.Aliases = append(scope.Aliases, strings.ToLower(p.Hostname))
		}
		for _, a := range p.Aliases {
			scope.Aliases = append(scope.Aliases, strings.ToLower(a))
		}
		for _, bd := range p.BaseDomains {
			scope.BaseDomains = append(scope.BaseDomains, strings.ToLower(bd))
		}
	}
	return scope
}
