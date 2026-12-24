package sentinel

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

// LoginClaimReleaseRequest is the JSON body of DELETE /sentinel/login-claims.
// At least one field is required.
type LoginClaimReleaseRequest struct {
	// BackendID releases every login this backend holds.
	BackendID string `json:"backend_id,omitempty"`
	// Login releases one login (only if BackendID holds it, when both are set).
	Login string `json:"login,omitempty"`
}

// LoginClaimReleaseResponse reports how many claims were removed.
type LoginClaimReleaseResponse struct {
	Released int `json:"released"`
	// RoutesError is set when the claims were released but the sshpiper
	// routes could not be rewritten; the next key sync retries that.
	RoutesError string `json:"routes_error,omitempty"`
}

// LoginClaimsHandler lists which backend holds each SSH login (GET, optional
// ?backend_id=) and releases claims (DELETE) (#4584).
//
// A claim outlives its holder's connection on purpose, so a holder that will
// never return keeps its logins unserved. Releasing is how an operator hands
// them to the next backend that lists them. Gated by the ADMIN secret, like
// /sentinel/tunnel-tokens: a daemon holding the cluster-wide HMAC must not be
// able to free another backend's logins for itself.
func (m *Manager) LoginClaimsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if m.keyStore == nil {
			http.Error(w, `{"error":"key sync is not running on this sentinel"}`, http.StatusNotImplemented)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.keyStore.LoginClaims(strings.TrimSpace(r.URL.Query().Get("backend_id"))))
		case http.MethodDelete:
			var req LoginClaimReleaseRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}
			req.BackendID, req.Login = strings.TrimSpace(req.BackendID), strings.TrimSpace(req.Login)
			if req.BackendID == "" && req.Login == "" {
				http.Error(w, `{"error":"backend_id or login is required"}`, http.StatusBadRequest)
				return
			}
			n, routesErr, err := m.keyStore.ReleaseLoginClaims(req.BackendID, req.Login)
			if err != nil {
				http.Error(w, `{"error":"release failed"}`, http.StatusBadRequest)
				return
			}
			resp := LoginClaimReleaseResponse{Released: n}
			if routesErr != nil {
				resp.RoutesError = routesErr.Error()
			}
			log.Printf("[sentinel] login claims: operator released %d claim(s) (backend %q, login %q, routes error %q)", n, req.BackendID, req.Login, resp.RoutesError)
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
	}
}
