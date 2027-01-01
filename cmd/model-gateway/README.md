# model-gateway

The agent model gateway described in `docs/AGENT-MODEL-GATEWAY-DESIGN.md`. It
can run standalone — no LXC daemon required — which is what
`ghcr.io/footprintai/containarium-model-gateway` (published per release,
`images/model-gateway/Dockerfile`) packages for exactly that: running as a
plain pod in front of an agent sandbox.

The gateway is the **single egress point** that holds the real provider API
keys. Agent boxes present short-lived, scoped **gateway tokens** (HS256 JWTs
signed with the same shared secret as the platform JWT). The gateway verifies
the token, injects the real key, proxies to the provider, and meters per-tenant
token usage. The real key never leaves the gateway process and never touches a
box. An operator can revoke an issued token before its TTL runs out (`revoke
--jti`, below) — the kill-switch a year-long recipe-box token's safety
depends on.

## Quick start

```bash
# Build
make build-model-gateway-linux

# Run (reads provider keys from env; --admin-token-file is optional — omit it
# and POST /__gateway/revoke simply doesn't exist)
GEMINI_API_KEY=<key> \
  model-gateway serve \
    --addr :8866 \
    --secret-file /etc/containarium/jwt.secret \
    --admin-token-file /etc/containarium/gateway-admin.token

# Mint a test token (stands in for provisionSkillBox in production)
model-gateway mint \
  --secret-file /etc/containarium/jwt.secret \
  --tenant acme \
  --provider gemini \
  --skill hello-agent \
  --allowed-models gemini-2.5-flash \
  --ttl 1h \
  --print-jti   # prints "jti: <id>" to stderr; the token itself stays on stdout

# Revoke it before its TTL — the same call the daemon makes when a run ends
model-gateway revoke \
  --admin-url http://localhost:8866 \
  --admin-token-file /etc/containarium/gateway-admin.token \
  --jti <id from --print-jti>
```

## Gateway routes

| Path | Purpose |
|---|---|
| `/v1/model/<provider>/...` | Proxy to the upstream provider (listed calls only for a built-in provider, see below) |
| `GET /__gateway/usage` | In-memory usage rollup (JSON) |
| `GET /__gateway/policy` | Per-tenant enforcement state (JSON) |
| `GET /__gateway/status` | Request-lifecycle gauge (JSON) |
| `GET /__gateway/healthz` | Health probe |
| `POST /__gateway/revoke` | Revoke a gateway token by jti. Only registered when `--admin-token-file` is set — the route otherwise doesn't exist (404, not 401) |

The `<provider>` segment must match a registered provider name. The
`/v1/model/<provider>` prefix is stripped and the rest of the path is what the
upstream sees.

For the built-in providers the gateway forwards only model calls that keep no
stored state. Any other method or path gets `403` ("this call is not available
through the model gateway") from the gateway itself, before the provider key is
looked up, and never reaches the upstream:

| Provider | Forwarded |
|---|---|
| `anthropic` | `POST /v1/messages`, `POST /v1/messages/count_tokens`, `POST /v1/chat/completions`, `GET /v1/models`, `GET /v1/models/<id>` |
| `openai` | `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/responses`, `/v1/responses/compact`, `/v1/responses/input_tokens`, `/v1/moderations`, `/v1/images/generations`, `/v1/audio/speech`, `/v1/audio/transcriptions`, and `GET /v1/models`, `GET /v1/models/<id>` |
| `gemini-openai` | under `/v1beta/openai`: `POST /chat/completions`, `/completions`, `/embeddings`, `/responses`, `/images/generations`, and `GET /models`, `GET /models/<id>` |
| `gemini` | `POST models/<model>:generateContent`, `:streamGenerateContent`, `:countTokens`, `:embedContent`, `:batchEmbedContents`, `:predict`, and `GET models`, `GET models/<id>`, under `/v1` and `/v1beta` (not `/v1alpha`) |

The reason is the shared key: the gateway adds the real key to what it
forwards, so a call that lists or reads stored objects (files, batches, stored
responses, caches, fine-tuning jobs) would reach objects other tenants created
with it.

- The match is on the method and the decoded path. The query string is not
  part of it. The method must match exactly (`post` is not `POST`).
- A path that is not in clean form (`.`, `..` or empty segments, a trailing
  slash) is refused, and so is a path that still contains `%` or `\` once
  decoded (a double-encoded or backslash form).
- A `<model>` or `<id>` segment is a model id: letters, digits, `.`, `_` and
  `-`. `:` is also accepted in it for `anthropic`, `openai` and
  `gemini-openai` (OpenAI fine-tuned ids look like `ft:<base>:<org>::<id>`),
  not for native `gemini`, where `:` starts the verb.
- `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` are dropped
  before a request is forwarded. The query string and every other request
  header pass through unfiltered (the gateway token is replaced by the real
  key); what a provider does with them is the provider's.
- A refused call is logged (`REFUSED`, with tenant, skill, provider, method and
  path, each quoted, the path cut at 256 bytes) and counted twice: per tenant
  as `path_refusals_in_window` in `GET /__gateway/policy`, and in total as
  `path_refusals` in `GET /__gateway/status`. The daemon that embeds the
  gateway routes only `/__gateway/status` and `/__gateway/healthz`, so there
  the total on `/__gateway/status` and the log line are what an operator can
  read; the per-tenant readout is the standalone binary's. A refusal is not an
  authentication denial: it does not add to `auth_denials_in_window` and does
  not feed the anomaly score. Nothing alerts on refusals.
- To forward another call, add it to the provider's list in
  `internal/modelgateway/allow.go`.
- A provider registered at runtime through `<NAME>_UPSTREAM_URL` has no list by
  default: everything under its prefix is forwarded.
  `CONTAINARIUM_GATEWAY_RESTRICT_REGISTERED=1` limits every such provider to
  `GET /v1/models` and `/v1/models/<id>`, and `POST /v1/chat/completions`,
  `/v1/completions`, `/v1/embeddings` and `/v1/responses`. The model list and
  `/chat/completions` also work without `/v1`. Set it for a model server you run
  yourself, whose other paths manage the server. The default holds even when its
  upstream
  is a built-in provider's host, so registering `https://api.openai.com` under
  another name forwards every call on that key.
- The list applies to every token for a built-in provider, including a token
  whose `key_owner` claim spends its owner's own key rather than the shared
  one: that owner's boxes still share the key with one another. An owner who
  used files, batches or stored-response calls through the gateway with their
  own key loses them.

What the list does not close, on a shared key:

- A forwarded call can name, in its body, an object stored on the same key by
  id (OpenAI's `previous_response_id`, a file id in a message). The gateway
  does not read those fields.
- OpenAI stores a `POST /v1/responses` result by default, so a later call that
  carries that response id, from any token on the key, can continue from it.
- `GET models` is forwarded because clients need it. On OpenAI it lists the
  organisation's fine-tuned models, and their ids are valid as the `model` of a
  forwarded call, so one tenant can learn and use a model another tenant tuned
  on the same key.
- Some forwarded calls are not counted against a token budget: the gateway
  reads no token usage from their response. They count against the
  request-rate ladder only. A budgeted token's call with no readable usage is
  allowed. On this list:
  - `openai` `POST /v1/audio/speech` that answers with audio bytes: no usage.
    With `stream_format: sse` the closing event's usage is counted.
  - `openai` `POST /v1/audio/transcriptions` where the model bills by duration
    or the `response_format` is not JSON: no token usage in the response.
  - `openai` `POST /v1/images/generations` or `/v1/images/edits`, streamed,
    where the closing event is over 4 MiB: the gateway's stream reader stops at
    that line length, so the usage in it is not read (and the event does not
    reach the client).
  - `openai` `POST /v1/responses/input_tokens` and `/v1/moderations`: no usage
    (a token count and a classification).
  - `openai` `POST /v1/responses` with `background: true`: the response
    returns before the model has run, and the call that reads the result later
    is refused.
  - `gemini-openai` `POST /v1beta/openai/images/generations` and `gemini`
    `POST models/<m>:predict`: no token usage in the response.

Known gap: `GET /v1/responses`, the Responses API WebSocket upgrade, is
refused. A socket carries the same `response.create` payloads as
`POST /v1/responses` (stored responses and `previous_response_id` included) in
frames the gateway's metering and inbound scan do not read, so it is not
forwarded. A Codex CLI that prefers the socket must fall back to HTTP.

### When revocation cannot be checked

By default a call is allowed, with a warning in the log, when the revocation
store does not answer. `CONTAINARIUM_GATEWAY_REVOCATION_FAIL_CLOSED=1` refuses
it instead, with a `503` and `Retry-After`. It also refuses when there is no
store at all, so on a daemon without Postgres it stops every model call.

### Revoking a token

```
POST /__gateway/revoke
Authorization: Bearer <admin token>
Content-Type: application/json

{"jti": "<id>", "expires_at": "2026-01-01T00:00:00Z", "reason": "leaked"}
```

`expires_at` is optional: omit it (the CLI's default) and the revocation
never expires. Passing it only makes sense when the caller actually knows
the token's real expiry — it just lets the in-memory store reclaim the entry
once that passes; it does not shorten how long the revocation itself is
honored, and guessing a shorter value than the token's real TTL would
silently let the token start working again once your guess elapses.

`204` on success, `401` for a wrong or missing bearer (compared in constant
time), `400` for a malformed body or a non-empty `expires_at` that fails to
parse. Standalone runs keep revocations in memory (`MemRevocations`, swept
once each entry's non-empty `expires_at` passes); the daemon wires the same
Postgres-backed store it already uses for platform JWTs, so this is the
identical revocation list a platform-JWT `revoke` hits — no second store, no
drift between the two.

## Auth

The box presents the gateway token in the same header the provider SDK uses:

| Provider | Header |
|---|---|
| Anthropic / OpenAI | `Authorization: Bearer <token>` |
| Gemini | `x-goog-api-key: <token>` |

The gateway strips the inbound credential before proxying and injects the real
provider key instead.

## Agent-runtime integration

### Gemini engine

Set two env vars on the agent box (via secrets or the daemon's seed):

```
CONTAINARIUM_MODEL_GATEWAY_URL=http://model-gateway:8866
CONTAINARIUM_GATEWAY_TOKEN=<gateway-token>
```

When both are set the Gemini engine routes through the gateway instead of
hitting `generativelanguage.googleapis.com` directly. The real `GEMINI_API_KEY`
stays in the gateway only.

### Claude (Anthropic) engine

The Anthropic SDK already honours `ANTHROPIC_BASE_URL` and
`ANTHROPIC_AUTH_TOKEN`. Point them at the gateway:

```
ANTHROPIC_BASE_URL=http://model-gateway:8866/v1/model/anthropic
ANTHROPIC_AUTH_TOKEN=<gateway-token>
```

### OpenAI / Codex engine

The OpenAI SDK honours `OPENAI_BASE_URL` and `OPENAI_API_KEY`. An OpenAI
client appends `/responses` or `/chat/completions` to its base URL, so the
base carries the provider's own `/v1`:

```
OPENAI_BASE_URL=http://model-gateway:8866/v1/model/openai/v1
OPENAI_API_KEY=<gateway-token>
```

Without the trailing `/v1` the gateway sees `/responses`, which is not a
forwarded call, and answers `403`.

## Token claims

```json
{
  "tenant": "acme",
  "skill_id": "hello-agent",
  "run_id": "run-abc123",
  "provider": "gemini",
  "allowed_models": ["gemini-2.5-flash"],
  "iss": "containarium-model-gateway",
  "exp": 1750000000
}
```

`allowed_models` is optional (empty = any). For Gemini the model is in the
request path, so the gateway enforces it before proxying. For Anthropic /
OpenAI the model is in the request body — body enforcement is a planned
fast-follow.

## Production wiring

In production `provisionSkillBox` mints the gateway token alongside the
platform JWT, using the same shared HMAC secret (`jwt.secret`). The `mint`
subcommand is a development shortcut; `revoke` is the same operation a
production daemon performs against its own admin-token-guarded gateway when a
run ends (`runlease.End`) or an operator kills a leaked credential.
