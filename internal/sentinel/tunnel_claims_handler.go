package sentinel

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
)

// TunnelClaimBindRequest is the body of POST /sentinel/tunnel-claims: assign
// the listed spot ids, names and base domains to Owner.
type TunnelClaimBindRequest struct {
	// Owner is "host:<host-id>" for a host's tunnel tokens, "token:<id>" for
	// a token without a host id, or "pool:<pool>" for a primary that
	// registers over HTTP. GET /sentinel/tunnel-claims shows the owners in
	// use.
	Owner       string   `json:"owner"`
	SpotIDs     []string `json:"spot_ids,omitempty"`
	Names       []string `json:"names,omitempty"`
	BaseDomains []string `json:"base_domains,omitempty"`
}

// TunnelClaimReleaseRequest is the body of DELETE /sentinel/tunnel-claims.
// At least one field must be set; each removes what it names.
type TunnelClaimReleaseRequest struct {
	Owner  string `json:"owner,omitempty"`   // every binding this owner holds
	SpotID string `json:"spot_id,omitempty"` // this spot id's binding
	Name   string `json:"name,omitempty"`    // this name, as hostname, alias and base domain
}

// TunnelClaimReleaseResponse reports how many bindings were removed.
type TunnelClaimReleaseResponse struct {
	Released int `json:"released"`
}

// TunnelClaimsHandler lets an operator read and change which owner holds
// each spot id and public name:
//
//	GET    list the bindings and whether the store is read-only
//	POST   bind spot ids / names / base domains to an owner (TunnelClaimBindRequest)
//	DELETE release bindings (TunnelClaimReleaseRequest)
//
// Gated by the admin secret, like tunnel-token registration: moving a name
// from one owner to another decides who receives its traffic.
func (m *Manager) TunnelClaimsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		store := m.tunnelClaimStore()
		fail := func(err error) {
			if errors.Is(err, ErrTunnelClaimStoreReadOnly) {
				log.Printf("[sentinel] tunnel claim change refused: %v", err)
				http.Error(w, `{"error":"the claim store is read-only; repair or remove its file and restart the sentinel"}`, http.StatusServiceUnavailable)
				return
			}
			http.Error(w, `{"error":"invalid request"}`, http.StatusBadRequest)
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(store.Snapshot())
		case http.MethodPost:
			var req TunnelClaimBindRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}
			if req.Owner == "" || len(req.SpotIDs)+len(req.Names)+len(req.BaseDomains) == 0 {
				http.Error(w, `{"error":"owner and at least one of spot_ids, names, base_domains are required"}`, http.StatusBadRequest)
				return
			}
			if err := store.Bind(req.Owner, req.SpotIDs, req.Names, req.BaseDomains); err != nil {
				fail(err)
				return
			}
			log.Printf("[sentinel] operator bound to %q: spot_ids=%q names=%q base_domains=%q", req.Owner, req.SpotIDs, req.Names, req.BaseDomains)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			var req TunnelClaimReleaseRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}
			if req.Owner == "" && req.SpotID == "" && req.Name == "" {
				http.Error(w, `{"error":"one of owner, spot_id, name is required"}`, http.StatusBadRequest)
				return
			}
			n, err := store.Release(req.Owner, req.SpotID, req.Name)
			if err != nil {
				fail(err)
				return
			}
			log.Printf("[sentinel] operator released %d binding(s): owner=%q spot_id=%q name=%q", n, req.Owner, req.SpotID, req.Name)
			_ = json.NewEncoder(w).Encode(TunnelClaimReleaseResponse{Released: n})
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
	}
}
