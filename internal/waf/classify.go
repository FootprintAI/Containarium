package waf

import (
	"bytes"
	"slices"
	"strings"
)

type protocol int

const (
	protocolUndecided protocol = iota // more bytes are needed
	protocolHTTP1
	protocolHTTP2 // prior knowledge
	protocolOther
)

const (
	http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	// maxMethodLen and maxRequestLine bound how long a connection stays
	// undecided.
	maxMethodLen   = 32
	maxRequestLine = 8 << 10
)

// httpMethods decide on their own: whatever follows, the HTTP parser gets it,
// so a malformed request is rejected here instead of reaching a lenient server.
var httpMethods = []string{
	"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
	"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "PURGE",
}

// classify says what the first bytes a client sent are. It answers
// protocolOther only when they cannot be the start of an HTTP request.
func classify(b []byte) protocol {
	// Servers ignore empty lines before a request line.
	trimmed := bytes.TrimLeft(b, "\r\n")
	if len(trimmed) == 0 {
		if len(b) > maxMethodLen {
			return protocolOther
		}
		return protocolUndecided
	}
	if len(trimmed) >= len(http2Preface) {
		if string(trimmed[:len(http2Preface)]) == http2Preface {
			return protocolHTTP2
		}
	} else if strings.HasPrefix(http2Preface, string(trimmed)) {
		return protocolUndecided
	}

	n := 0
	for n < len(trimmed) && isTokenByte(trimmed[n]) {
		n++
	}
	switch {
	case n == 0 || n > maxMethodLen:
		return protocolOther
	case n == len(trimmed):
		return protocolUndecided
	case trimmed[n] != ' ':
		return protocolOther
	case slices.Contains(httpMethods, string(trimmed[:n])):
		return protocolHTTP1
	}
	// An unlisted method is HTTP if the request line says so.
	if line, _, ok := bytes.Cut(trimmed, []byte("\n")); ok {
		if bytes.Contains(line, []byte(" HTTP/")) {
			return protocolHTTP1
		}
		return protocolOther
	}
	if len(trimmed) > maxRequestLine {
		return protocolHTTP1
	}
	return protocolUndecided
}

// isTokenByte reports an RFC 9110 token character.
func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
