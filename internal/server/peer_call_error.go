package server

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// peerCallError is the error of a call forwarded to the peer peerID to do
// action ("start alice"), nil when the peer did it. ForwardRequest's own error
// covers only a request that got no answer, so httpCode has to be looked at as
// well (#4909).
//
// A daemon's answer keeps its gRPC code and its reason. Any other body, such as
// a proxy's page, is not quoted, and the code comes from the HTTP status.
func peerCallError(peerID, action string, httpCode int, body []byte, err error) error {
	if err != nil {
		// The peer may have acted before the connection was lost. The caller
		// may be a tenant, and the error has the peer's address: log it only.
		log.Printf("[peers] no answer from %s, asked to %q: %v", peerID, action, err)
		why := "the connection failed"
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			why = "the request timed out"
		}
		return status.Errorf(codes.Unavailable, "no answer from backend %s, asked to %s: %s; it may still have done so", peerID, action, why)
	}
	if httpCode >= 200 && httpCode < 300 {
		return nil
	}
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &e) // not JSON: nothing to quote
	code := codeOfHTTPStatus(httpCode)
	if m := peerGatewayError.FindStringSubmatch(e.Error); m != nil {
		if c, known := peerGRPCCodes[m[1]]; known {
			code = c
		}
	}
	reason := e.Message
	if reason == "" {
		reason = e.Error
	}
	if reason == "" {
		return status.Errorf(code, "backend %s failed to %s: HTTP status %d", peerID, action, httpCode)
	}
	return status.Errorf(code, "backend %s failed to %s: %s", peerID, action, reason)
}

// codeOfHTTPStatus is the gRPC code for an HTTP status that came without one.
func codeOfHTTPStatus(httpCode int) codes.Code {
	switch httpCode {
	case http.StatusBadRequest:
		return codes.InvalidArgument
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusNotFound:
		return codes.NotFound
	case http.StatusTooManyRequests:
		return codes.ResourceExhausted
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return codes.Unavailable
	case http.StatusInternalServerError:
		return codes.Internal
	}
	return codes.Unknown
}
