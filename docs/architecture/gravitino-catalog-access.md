# Gravitino catalog access — design note

> Status: **Proposal.** Nothing in this note is implemented. It proposes two
> scenarios from [Apache Gravitino](https://gravitino.apache.org/) integration:
> (1) agents in a box query governed data through a catalog, and (3) agents
> discover catalog metadata. Scenario 1 is the first to be designed in full;
> scenario 3 is the read-only step that comes first in delivery.

## Why

Gravitino is a federated metadata lake. It exposes catalogs (Hive, Iceberg,
PostgreSQL, MySQL and others) under a hierarchy of metalake → catalog →
schema → table, and it enforces privileges on that hierarchy. Two things
follow for an agent platform:

- An agent that needs data should find it by asking the catalog, not by
  guessing names or holding database credentials.
- The catalog, not the agent, should decide what the agent may see.

Containarium already has the shape for this. The model gateway
([`AGENT-MODEL-GATEWAY-DESIGN.md`](../AGENT-MODEL-GATEWAY-DESIGN.md)) keeps the
provider key in one daemon-side place and never in a box. Tenant secrets can
be delivered as tmpfs files instead of environment variables
([`SECRETS-ENV-VAR-RISK.md`](../security/SECRETS-ENV-VAR-RISK.md)). This note
applies both patterns to Gravitino.

## Non-goals

- Running a Gravitino server. We assume an operator-provided endpoint first;
  hosting it is a separate decision (see open questions).
- Gravitino's own web UI or governance features.
- Replacing the box's existing database access paths.

## Scenario 3 first: read-only metadata lookup

Delivered in this order because it has no credential in a box and no new
egress path.

**Design choice: the daemon proxies, the box does not call Gravitino.** The
daemon holds the Gravitino credential and makes the REST calls. Calls are
shaped like the rest of the platform:

1. A proto RPC, e.g. `CatalogService.ListCatalogs / ListSchemas / ListTables`,
   with REST annotations, per the proto-first rule in the repository
   `CLAUDE.md`.
2. A `containarium catalog` cobra subcommand (CLI-first) that calls the
   generated client.
3. An MCP tool in the platform MCP server as a thin wrapper over the same
   Go function. Not in `agent-box`, because it operates across the catalog
   rather than one box's filesystem.

Calls are made as the tenant. The daemon maps the caller's tenant to one
metalake and rejects any path outside it before the request leaves the host.

Gravitino's REST path shape, from its docs (verify against the server's
OpenAPI before coding): `/api/metalakes/{metalake}/catalogs/{catalog}/schemas/{schema}/tables`,
with `Accept: application/vnd.gravitino.v1+json`, and list pagination.

## Scenario 1: box queries governed data

A box runs a query client (Trino, Spark or similar) that needs a direct
network path to the query engine. A proxy for metadata is not enough here.

**Credential.** The daemon mints a short-lived, metalake-scoped credential and
delivers it to the box through **file delivery** (tmpfs), not `env`. The box
never holds a long-lived Gravitino or database credential. Whether Gravitino
can issue a token with a TTL and a privilege scope needs to be confirmed for
the chosen version and auth mode (its docs list OAuth2/JWT, HTTP Basic and
Kerberos for the 0.8 spec; the current access-control docs should be checked).

**Egress.** The box is allowed out only to the Gravitino endpoint and the query
engine endpoint for its own metalake. The egress allow-list is per box, as
with the agent egress defaults.

**Enforcement.** Gravitino's privileges are the authority on what a token can
read. We do not re-implement table-level checks in Containarium. Our tests
check that the daemon issues only tenant-scoped tokens.

## Tenancy

One tenant maps to one metalake. A tenant's box must never see another
tenant's metalake, catalogs or credentials. This is the threat model for both
scenarios, so the work includes cross-tenant tests that must fail closed
before scenario 1 ships. They go in the isolation test lane.

## Phases

| Phase | Scope | Gate |
|---|---|---|
| P0 | This design, reviewed | Owner decisions on the open questions |
| P1 | Scenario 3: proto RPC, `containarium catalog` verb, daemon client against a test Gravitino | Unit tests with a fake server; a manual run against a real Gravitino |
| P2 | Scenario 3: MCP wrapper over the same function | Tool-level test; CLI and MCP return the same result |
| P3 | Scenario 1: token minting, file delivery, per-box egress rule | Cross-tenant tests fail closed |
| P4 | Scenario 1: query-engine egress and a box recipe | End-to-end query from a box as one tenant, and denial for another |

## Open questions

1. **Who runs Gravitino?** An operator-provided endpoint, a platform workload
   on the K8s backend, or a dedicated box. This decides the egress and HA
   story.
2. **Which Gravitino version and auth mode?** Token TTL and scope support
   depend on it.
3. **Which query engine?** Trino is the first candidate because Gravitino ships
   a Trino connector. Spark would need a different client recipe.
4. **Is the metadata lookup audited?** If yes, lookups should land in the
   hash-chained audit log like other platform actions.
5. **Token minting:** does the daemon mint Gravitino tokens itself, or does it
   exchange the tenant's identity with an external IdP? This changes the
   trust boundary.

## Verification

No Gravitino server is available in the current development environment, so
nothing here has been run. Every endpoint path and auth claim above comes from
Gravitino's public documentation, which spans versions 0.6 to 1.3 and is not
consistent. P1 starts with a check against the live OpenAPI spec of the version
we target.
