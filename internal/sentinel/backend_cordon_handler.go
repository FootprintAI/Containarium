package sentinel

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

// maxCordonReasonLen bounds the free-text reason: it travels in every signed
// peers response, so it stays short.
const maxCordonReasonLen = 200

// BackendCordonRequest is the JSON body of POST and DELETE
// /sentinel/backends/cordon.
type BackendCordonRequest struct {
	BackendID string `json:"backend_id"`
	// Reason is optional free text (POST only), at most 200 bytes.
	Reason string `json:"reason,omitempty"`
}

// SetCordonStorePath overrides where the cordon set is persisted. Tests point
// it at a temp dir; production leaves it unset (DefaultCordonStorePath).
func (m *Manager) SetCordonStorePath(path string) { m.cordonStorePath = path }

func (m *Manager) cordonPath() string {
	if m.cordonStorePath != "" {
		return m.cordonStorePath
	}
	return DefaultCordonStorePath
}

// LoadCordons loads the persisted cordon set into the backend pool. Called at
// startup; a missing store is an empty set and a read error is logged, never
// fatal (the sentinel must still serve).
func (m *Manager) LoadCordons() {
	cordons, err := LoadCordonStore(m.cordonPath())
	if err != nil {
		log.Printf("[sentinel] WARNING: failed to load persisted backend cordons: %v", err)
		return
	}
	if len(cordons) > 0 {
		log.Printf("[sentinel] loaded %d persisted backend cordon(s)", len(cordons))
	}
	m.backends.SetCordons(cordons)
}

func (m *Manager) persistCordons() error {
	m.cordonStoreMu.Lock()
	defer m.cordonStoreMu.Unlock()
	return SaveCordonStore(m.cordonPath(), m.backends.Cordons())
}

// BackendCordonHandler takes a backend out of placement rotation (POST) or
// puts it back (DELETE) (#3508). The backend stays reachable and healthy, so
// the wipe flow that needs it still works; unpinned placement skips it.
//
// Gated by the ADMIN secret, like /sentinel/tunnel-tokens and for the same
// reason: a compromised daemon holding the cluster-wide HMAC must not be able
// to cordon its neighbours. A pinned create (backend_id set) is not affected;
// that is the daemon's call, see the proto comment.
func (m *Manager) BackendCordonHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req BackendCordonRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		req.BackendID = strings.TrimSpace(req.BackendID)
		if req.BackendID == "" {
			http.Error(w, `{"error":"backend_id is required"}`, http.StatusBadRequest)
			return
		}
		if len(req.Reason) > maxCordonReasonLen {
			http.Error(w, `{"error":"reason is too long"}`, http.StatusBadRequest)
			return
		}

		cordoned := r.Method == http.MethodPost
		if cordoned {
			// /sentinel/peers lists tunnel backends only, so a cordon on any
			// other type could never reach a daemon: refuse it rather than
			// report a cordon that changes nothing.
			if b := m.backends.Get(req.BackendID); b != nil && b.Type != BackendTunnel {
				http.Error(w, `{"error":"only tunnel backends can be cordoned"}`, http.StatusBadRequest)
				return
			}
			if !m.backends.Cordon(req.BackendID, strings.TrimSpace(req.Reason)) {
				http.Error(w, `{"error":"backend not found"}`, http.StatusNotFound)
				return
			}
		} else {
			m.backends.Uncordon(req.BackendID)
		}

		// The in-memory cordon already protects placement; persisting keeps it
		// across a restart. Report the outcome instead of hiding it.
		persisted := true
		if err := m.persistCordons(); err != nil {
			persisted = false
			log.Printf("[sentinel] WARNING: backend %q cordon=%v not persisted (will not survive a restart): %v", req.BackendID, cordoned, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"backend_id": req.BackendID,
			"cordoned":   cordoned,
			"persisted":  persisted,
		})
	}
}
