package sentinel

import (
	"context"
	"sync"
)

// BackendType identifies the kind of backend.
type BackendType string

const (
	BackendGCP    BackendType = "gcp"
	BackendTunnel BackendType = "tunnel"
)

// Backend represents a single backend instance that the sentinel can forward to.
type Backend struct {
	ID           string
	Type         BackendType
	IP           string
	ExternalPort int           // externally reachable API port (for tunnel backends, e.g., 18001)
	Provider     CloudProvider // for diagnose/recover (GCP can restart VMs; tunnel cannot)
	Priority     int           // lower = higher priority for HTTP primary selection (GCP=0, tunnel=10)
	Pool         Pool          // optional pool tag (tunnel backends only); empty = unpooled
	// tunnelGen is the TunnelSpot.Generation this backend was registered for
	// (tunnel backends only).
	tunnelGen uint64

	// Cordoned means "reachable and healthy, but do not schedule here" (#3508):
	// the host stays up and drivable (a wipe needs it) while unpinned
	// placement skips it. It is deliberately NOT folded into Healthy, so
	// "down" and "deliberately out of rotation" stay distinguishable. Set only
	// through BackendPool.Cordon / Uncordon, which hold the pool lock.
	Cordoned     bool
	CordonReason string

	// Per-backend health tracking
	Healthy        bool
	healthyCount   int
	unhealthyCount int

	// Sync loop cancellation
	syncCancel context.CancelFunc
}

// BackendPool manages multiple backends with thread-safe access.
type BackendPool struct {
	mu       sync.RWMutex
	backends map[string]*Backend
	// cordons is the set of cordoned backend ids and their reasons. It is kept
	// apart from the backends so it survives a backend dropping off and
	// reconnecting, and so a persisted cordon can be loaded before the tunnel
	// of the host it names is back after a sentinel restart (#3508).
	cordons map[string]string
}

// NewBackendPool creates an empty backend pool.
func NewBackendPool() *BackendPool {
	return &BackendPool{
		backends: make(map[string]*Backend),
		cordons:  make(map[string]string),
	}
}

// Add registers a backend. If a backend with the same ID exists, it is replaced.
func (bp *BackendPool) Add(b *Backend) {
	bp.mu.Lock()
	defer bp.mu.Unlock()

	// Cancel old sync loops if replacing
	if old, ok := bp.backends[b.ID]; ok && old.syncCancel != nil {
		old.syncCancel()
	}
	// A cordon outlives the connection: a host handed back and reconnecting
	// (or a sentinel that restarted) comes back cordoned (#3508).
	if reason, ok := bp.cordons[b.ID]; ok {
		b.Cordoned, b.CordonReason = true, reason
	}
	bp.backends[b.ID] = b
}

// Cordon marks a registered backend out of placement rotation (#3508) and
// reports whether the backend exists. An unknown id is refused rather than
// remembered: a typo must not look like a successful cordon.
func (bp *BackendPool) Cordon(id, reason string) bool {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	b, ok := bp.backends[id]
	if !ok {
		return false
	}
	bp.cordons[id] = reason
	b.Cordoned, b.CordonReason = true, reason
	return true
}

// Uncordon puts a backend back into rotation. It clears the remembered cordon
// even when the backend is not currently registered (stale persisted entry),
// and reports whether there was a cordon to clear.
func (bp *BackendPool) Uncordon(id string) bool {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	_, had := bp.cordons[id]
	delete(bp.cordons, id)
	if b, ok := bp.backends[id]; ok {
		b.Cordoned, b.CordonReason = false, ""
	}
	return had
}

// CordonState reports whether a backend is cordoned and why.
func (bp *BackendPool) CordonState(id string) (bool, string) {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	reason, ok := bp.cordons[id]
	return ok, reason
}

// Cordons returns a copy of the cordon set, for persisting.
func (bp *BackendPool) Cordons() map[string]string {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	out := make(map[string]string, len(bp.cordons))
	for id, reason := range bp.cordons {
		out[id] = reason
	}
	return out
}

// SetCordons replaces the cordon set (startup load) and applies it to the
// backends already registered.
func (bp *BackendPool) SetCordons(cordons map[string]string) {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	bp.cordons = make(map[string]string, len(cordons))
	for id, reason := range cordons {
		bp.cordons[id] = reason
	}
	for id, b := range bp.backends {
		reason, ok := bp.cordons[id]
		b.Cordoned, b.CordonReason = ok, reason
	}
}

// Remove unregisters a backend and cancels its sync loops.
func (bp *BackendPool) Remove(id string) *Backend {
	bp.mu.Lock()
	defer bp.mu.Unlock()

	b, ok := bp.backends[id]
	if !ok {
		return nil
	}
	if b.syncCancel != nil {
		b.syncCancel()
	}
	delete(bp.backends, id)
	return b
}

// Get returns a backend by ID, or nil.
func (bp *BackendPool) Get(id string) *Backend {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	return bp.backends[id]
}

// All returns a snapshot of all backends.
func (bp *BackendPool) All() []*Backend {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	result := make([]*Backend, 0, len(bp.backends))
	for _, b := range bp.backends {
		result = append(result, b)
	}
	return result
}

// Healthy returns all backends currently marked healthy.
func (bp *BackendPool) Healthy() []*Backend {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	var result []*Backend
	for _, b := range bp.backends {
		if b.Healthy {
			result = append(result, b)
		}
	}
	return result
}

// AnyHealthy returns true if at least one backend is healthy.
func (bp *BackendPool) AnyHealthy() bool {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	for _, b := range bp.backends {
		if b.Healthy {
			return true
		}
	}
	return false
}

// SelectPrimary returns the best healthy backend for HTTP forwarding.
// Prefers lower Priority value (GCP=0 > Tunnel=10).
func (bp *BackendPool) SelectPrimary() *Backend {
	bp.mu.RLock()
	defer bp.mu.RUnlock()

	var best *Backend
	for _, b := range bp.backends {
		if !b.Healthy {
			continue
		}
		if best == nil || b.Priority < best.Priority {
			best = b
		}
	}
	return best
}

// Count returns the number of backends.
func (bp *BackendPool) Count() int {
	bp.mu.RLock()
	defer bp.mu.RUnlock()
	return len(bp.backends)
}
