package gateway

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// AlertRelayToken derives the bearer token Alertmanager presents to the alert
// relay from a daemon-held key. It is stable across restarts, so no extra
// secret has to be stored, and it is never derived from the webhook signing
// secret, which the receiver also holds. An empty key yields no token.
func AlertRelayToken(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("containarium/alert-relay/v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

// SetAlertRelayToken sets the token the alert relay requires. Without one the
// relay rejects every request. Call before Start.
func (gs *GatewayServer) SetAlertRelayToken(token string) {
	gs.alertRelayToken = token
}
