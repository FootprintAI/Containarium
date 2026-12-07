// Package waf is the in-host half of the Tier 3 WAF (#662): the process behind
// `containarium waf serve`. It accepts same-tenant box-to-box connections that
// were steered to it with TPROXY, parses HTTP, evaluates every request with
// Coraza and the OWASP CRS, and forwards to the original destination.
//
// What each kind of traffic gets:
//
//   - HTTP/1.x: every request on the connection is inspected, request bodies up
//     to BodyLimit. Responses are never inspected.
//   - HTTP/2 with prior knowledge (cleartext gRPC): passed through uninspected.
//     Reading a request body before forwarding it would stall a stream.
//   - HTTP/1.x with a gRPC content type (gRPC-Web): request line and headers
//     inspected, body neither read nor inspected, for the same reason. The
//     content type is not held against it.
//   - A protocol upgrade (WebSocket): the upgrade request is inspected, the
//     tunnelled bytes are not. An upgrade to HTTP/2 is not forwarded.
//   - Anything else, including server-speaks-first protocols: passed through,
//     or closed for a tenant that is blocking and failing closed.
//
// A connection whose original destination is not in the steer set, or whose
// source is not a box of the destination's tenant, is closed. The process
// connects onwards from the host, which tenant isolation admits.
//
// Installing the steering itself (the eBPF redirect, the nft rule and routes) and
// writing the steer set are the daemon's job (the network-policy enforcer) and
// are not part of this package.
// See docs/security/VIRTUAL-PATCHING-TIER3.md.
package waf
