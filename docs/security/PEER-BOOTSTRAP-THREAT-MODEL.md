# Peer PKI bootstrap: threat model

Scope: the one call a daemon makes to the sentinel before it has any trusted
CA, `POST /sentinel/peer-cert` (`FetchPeerPKI`, `internal/server/peer_pki.go`),
and its renewal repeat. Tracked in #3963.

## What exists on the daemon before the call

- The shared HMAC secret (`CONTAINARIUM_SENTINEL_AUTH_SECRET`).
- The sentinel URL.
- Since #3963, the sentinel's **CA certificate**, delivered out of band in
  `CONTAINARIUM_SENTINEL_CA_FILE`.

It has no leaf certificate and no other trusted CA.

## What the response carries

The daemon's **leaf private key**, its leaf certificate, and the **CA bundle it
will trust for every later peer-to-peer call**. Whoever controls this response
controls the daemon's identity and its future trust.

## What the HMAC does and does not give

The HMAC on the request proves the daemon holds the secret, so only cluster
members can ask for a certificate. It says nothing about who answered. Before
#3963 the call also skipped TLS certificate verification, so an on-path
attacker could answer: read the leaf key (secrecy of the daemon's identity),
or return a CA of their own that the daemon would then pin for all peer traffic
(trust takeover).

## The control

Over `https://`, the daemon:

1. Refuses to bootstrap without a CA certificate (`ErrPeerBootstrapUnpinned`).
   No request is sent.
2. Verifies the sentinel's certificate chains to that CA with ordinary
   verification, as the server named `containarium-sentinel` (a SAN every
   sentinel server certificate carries) rather than the URL host, which is
   usually a bare IP.
3. Accepts only the sentinel's **server-only** certificate. The sentinel issues
   peer leaves for any peer ID and those carry `clientAuth`, so a leaf issued
   for the ID `containarium-sentinel` has the right name and CA but is refused.
4. Refuses a response whose CA bundle holds a key that is not the CA delivered
   out of band.

The out-of-band CA is public: only its integrity matters. Get it from the
machine that holds the CA key, and copy it over a channel you trust:

    containarium pki ca-cert --key /etc/containarium/ca.key > sentinel-ca.crt

It stays valid across sentinel restarts (the sentinel re-issues its server
certificate, and a fresh CA certificate, from the same key on each start) and
changes only when the CA key is rotated. The daemon re-reads the file on every
bootstrap and renewal, so after a CA rotation, replace the file before the
leaf certificates expire.

## What this does not cover

- **Plain `http://` sentinel URLs.** Nothing authenticates the transport and
  the leaf key travels in clear. The rollout mode is unchanged; use `https://`.
- **A holder of the HMAC secret.** Any daemon can ask for a peer leaf with any
  peer ID. Step 3 stops such a leaf passing as the sentinel to the bootstrap
  client, but the sentinel still issues it. Reserving the sentinel's own name
  server-side is a follow-up.
- **Compromise of the CA key.** Out of scope; rotate the CA.
