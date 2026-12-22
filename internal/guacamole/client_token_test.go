package guacamole

import (
	"strings"
	"testing"
)

// The session token travels in the URL, so a transport error must not carry it.
func TestTransportErrorsOmitSessionToken(t *testing.T) {
	c := New("http://127.0.0.1:1")
	_, getErr := c.ConnectionName("sekret-token", "1")
	_, createErr := c.CreateConnection("sekret-token", ConnectionConfig{})
	for name, err := range map[string]error{"get": getErr, "create": createErr, "delete": c.DeleteConnection("sekret-token", "1")} {
		if err == nil || strings.Contains(err.Error(), "sekret-token") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
