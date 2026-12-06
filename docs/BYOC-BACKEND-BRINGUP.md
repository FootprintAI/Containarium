# Bringing up a BYOC backend

How to deploy a Containarium daemon on a **BYOC backend** — a host that joins a
control plane (CP) over an outbound tunnel — without it claiming names that
belong to the CP. Read this before the first `containarium daemon` start on such
a host: some of its settings persist and are easy to get wrong silently.

Related: [BYOC-PUBLIC-INGRESS-DESIGN.md](BYOC-PUBLIC-INGRESS-DESIGN.md) (data
path), [PER-POOL-BASE-DOMAIN.md](PER-POOL-BASE-DOMAIN.md) (pool domains),
[TLS-PROVISIONING.md](TLS-PROVISIONING.md) (certificates).

## What runs on a BYOC backend

A BYOC backend runs its **own** daemon and, with `--app-hosting`, its own set of
`containarium-core-*` containers (Postgres, Caddy, and optionally the security,
OTel and VictoriaMetrics containers). These are local services for that host.
They are **not** the control plane's services, which run elsewhere.

| Local container | Role | Needed on a BYOC backend? |
| --- | --- | --- |
| `containarium-core-postgres` | The daemon's own state (`daemon_config`, routes) | Yes, when `--app-hosting` is on |
| `containarium-core-caddy` | Local ingress for apps exposed on this host | Yes, when this host serves apps |
| `containarium-core-security`, `-otelcollector`, `-victoriametrics` | Scanning and local metrics | Optional |

## The invariants

A correctly brought-up BYOC backend has all of these:

1. **It never sets a base domain.** A BYOC backend has nothing to configure
   there: leave `base_domain` empty. The CP's base domain belongs to the CP, and
   the names that reach this host's boxes arrive as per-hostname routes pushed by
   the cloud, which need no base domain on the backend.

   **Mark the host so the daemon enforces this** (#2262): join with
   `containarium pool join --byoc`, which starts the daemon with
   `--byoc-backend`. A marked daemon serves no base domain, passed or stored —
   no management apex route, no certificate order for it, nothing advertised to
   the sentinel — so invariants 1 and 3 hold even if a value was stored on an
   earlier start, and it logs a `WARNING: --byoc-backend` line naming that value.
   The stored value is kept only to name existing ingress routes (see
   [Recovering a host](#recovering-a-host-that-claimed-the-wrong-domain)).
   Invariant 2 is not handled by the mark: current daemons write no bridge
   wildcard at all (item 2).
2. **No bridge DNS wildcard for a domain it does not own.** Daemons before the
   kernel hairpin rule (#2732) wrote a `raw.dnsmasq` record on the bridge that
   made every box resolve `*.<base-domain>` to the local Caddy, hiding the real
   public records for that whole domain from every box. Current daemons write
   no record, and on start they remove one an older daemon wrote when a base
   domain is set (#2734). A host with no base domain is not touched, so a record
   left on it must be removed by hand (step 2 below).
3. **No management apex route or certificate order for a domain it does not
   own.** The daemon serves its management API on the apex of each base domain
   and asks for a certificate for it. If the name is not served by this host,
   the order fails forever (see [Symptoms](#symptoms)).
4. **Public HTTPS is terminated at the edge, not on the backend.** The primary
   model in the ingress design (#733; the design doc is still marked draft) is
   for the sentinel to terminate TLS with the wildcard it already holds and
   forward plaintext over the tunnel to a loopback listener on the backend.
   Enable it with `CONTAINARIUM_BYOC_INGRESS_ADDR=127.0.0.1:<port>`. The
   backend then has no reason to hold a DNS-provider token or to obtain public
   certificates itself. See
   [BYOC-PUBLIC-INGRESS-DESIGN.md](BYOC-PUBLIC-INGRESS-DESIGN.md), which also
   covers the alternative where the backend's Caddy terminates TLS (that one
   does need a certificate on the backend).
5. **Bring-your-own domains are per-hostname bindings, not base domains.** A
   customer domain is bound in the cloud (hostname to container and port),
   verified by a DNS TXT ownership check, and only then pushed to the backend
   as a single route. It needs no wildcard on any backend.

## The persistence trap: `base_domain` outlives the flag

The daemon stores its effective configuration in the `daemon_config` table of
its local Postgres. On every start, **if `--base-domain` is not passed, the
stored value is used** and logged:

```
base-domain = <value> (from DB)
```

So a one-time `--base-domain` — a copy-pasted example, a test run, an earlier
install — sticks. Removing the flag from the systemd unit does **not** clear it,
and re-running `containarium pool join` without `--base-domain` strips the flag
from the unit but leaves the stored value in place.

Check what a host actually uses:

```bash
sudo journalctl -u containarium -b --no-pager -o cat -g 'base-domain'
```

## Bring-up

1. Join the pool with `--byoc`. It marks the daemon `--byoc-backend` and
   refuses `--base-domain`. Re-running `pool join` without `--byoc` removes
   the mark, as it does for `--base-domain`.
   ```bash
   sudo containarium pool join --byoc --pool <pool> ...
   ```
2. Start the daemon with app hosting. Do not pass `--base-domain`; if you start
   it by hand rather than through the unit `pool join` wrote, pass
   `--byoc-backend`.
   ```bash
   containarium daemon --byoc-backend --app-hosting --rest --jwt-secret-file /etc/containarium/jwt.secret ...
   ```
3. Set the edge ingress for the sentinel-terminated path in the daemon's
   environment: `CONTAINARIUM_BYOC_INGRESS_ADDR=127.0.0.1:<port>`.
4. Set `CONTAINARIUM_POSTGRES_PASSWORD` or `CONTAINARIUM_POSTGRES_PASSWORD_FILE`.
   Without it the daemon logs a warning and uses the compiled-in development
   password for the core Postgres.
5. Run the checks below.

## Verify

Run these on the backend after bring-up and after every upgrade. Replace
`<core-caddy>` with the core Caddy container name and `<box>` with any running
box.

```bash
# 1. Which base domain is the daemon using, and where did it come from?
#    On a host marked --byoc-backend, a stored or passed value also prints a
#    "WARNING: --byoc-backend" line: it is held, not served.
sudo journalctl -u containarium -b --no-pager -o cat -g 'base-domain'

# 2. Is a wildcard DNS record installed on the bridge? (Expect empty.)
sudo incus network get incusbr0 raw.dnsmasq

# 3. Does Caddy hold a route or certificate subject you did not expect?
sudo incus exec <core-caddy> -- curl -s localhost:2019/config/apps/http/servers/srv0/routes
sudo incus exec <core-caddy> -- curl -s localhost:2019/config/apps/tls/automation/policies

# 4. Are certificate orders failing? (Expect no output.)
sudo incus exec <core-caddy> -- journalctl -u caddy --since -10min --no-pager -o cat \
  | grep -v admin.api | grep -E 'challenge failed|will retry'

# 5. What does a box see for the CP's names? It should be the real public
#    address, not the local Caddy's private address.
sudo incus exec <box> -- getent ahostsv4 <cp-hostname>

# 6. If CONTAINARIUM_THREAT_SENTRY=1 is set, is anything actually loaded?
#    CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT must be set too ("embedded" for the
#    bundled object, or a path to a netpolicy.bpf.o), or the flag loads nothing.
#    Expect state OK, the openwatch, execwatch and netpolicy_* programs, and no
#    warning since the daemon last started. The status call needs an admin token,
#    passed via CONTAINARIUM_TOKEN.
sudo journalctl -u containarium --no-pager -o cat -g 'WARNING: CONTAINARIUM_THREAT_SENTRY' \
  --since "$(systemctl show containarium -p ActiveEnterTimestamp --value)"
sudo bpftool prog show | grep -E 'openwatch|execwatch|netpolicy'
containarium security sentry status --http --server http://localhost:8080
```

## Symptoms

| What you see | Likely cause |
| --- | --- |
| TLS handshake fails (`internal error`) for every name, including the wrong SNI and no SNI | The local Caddy holds no certificate for any name; boxes are being sent to it by a bridge wildcard |
| A name that should reach the public site or the CP resolves to a private address inside boxes | A bridge wildcard for a domain this host does not own (`raw.dnsmasq`) |
| Caddy logs `challenge failed` and `will retry` for the base-domain apex | The name is not served by this host (proxied or pointed elsewhere), so HTTP-01 and TLS-ALPN-01 can never succeed |
| A removed apex route reappears within seconds | The daemon's route sync re-adds it from its own store; delete it with `containarium route delete`, not through Caddy's admin API |

## Recovering a host that claimed the wrong domain

Do these in order. Each step is reversible: keep the old values.

**On a host marked `--byoc-backend`** (#2262; see [The invariants](#the-invariants)),
the daemon does steps 1 and 3 for you at start: it serves no apex route and
orders no certificate for the stored value, and deletes the apex route it saved
before the host was marked (the route sync then removes it from Caddy with its
certificate subject). It keeps using the stored value to name ingress routes,
so a host with live routes is safe to leave as it is. Marking the host is
`containarium pool join --byoc` and a daemon restart. Step 2 is yours only on
a host with no base domain set: current daemons remove a leftover bridge
record themselves on start when one is set (#2734).

On an unmarked host:

1. **Clear the stored base domain.** In the host's core Postgres, update the
   `base_domain` row of `daemon_config` to an empty string, then restart the
   daemon. Confirm the startup log shows the new value.

   **Check for live ingress routes first.** With a base domain set, the daemon
   names a route by its label (the hostname with the base domain stripped); with
   none, it names the route by the full hostname. A host that already carries
   routes pushed by the cloud under the old base domain would then hold the same
   hostname twice, once under each ID, and a later removal by the old ID would
   miss the new one. Run `containarium route list` (or read Caddy's
   `/config/apps/http/servers/srv0/routes`) before clearing. If there are live
   routes, do step 2 alone for now, which fixes the DNS symptom, and leave the
   stored value until the daemon names routes independently of it (#2262).
2. **Remove the bridge record.**
   ```bash
   sudo incus network unset incusbr0 raw.dnsmasq
   ```
   This removes every line of the key, including any you added yourself; if
   the value holds lines of your own, set it to just those with
   `sudo incus network set incusbr0 raw.dnsmasq "<your lines>"` instead. The
   daemon no longer writes or restores a bridge record (#2734), so the removal
   holds.
3. **Delete the leftover apex route at its source,** then confirm it stays gone
   for a few minutes. This needs an admin token (`containarium token generate`
   with a short `--expiry`, passed via `CONTAINARIUM_TOKEN` so it never lands in
   shell history or logs):
   ```bash
   containarium route delete <old-base-domain> --http --server http://localhost:8080
   ```
4. **Re-run the checks above,** including the box-side DNS probe.

Never fix the apex route by editing Caddy by hand while the daemon still holds
the old base domain: the route sync rewrites it.
