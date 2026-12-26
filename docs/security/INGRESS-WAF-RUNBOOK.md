# Runbook: ingress WAF

Operating the per-tenant ingress WAF (#662). What it is and how it behaves:
[`VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md`](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md).
What it costs: [`INGRESS-WAF-OVERHEAD.md`](./INGRESS-WAF-OVERHEAD.md).

## Before enabling

1. The edge Caddy has the module. In the ingress container:
   ```sh
   caddy list-modules | grep http.handlers.waf
   ```
   Nothing printed means replacing `/usr/bin/caddy` with the release's
   `caddy-linux-amd64` asset (verify its checksum) and restarting Caddy.
2. Size the ingress for it. An inspected request costs CPU in proportion to its
   body, and every route on that Caddy shares the CPU, including routes of
   tenants that did not opt in. Read the overhead numbers first, in particular
   for tenants that upload large JSON or form bodies.
3. Check what the tenant sends against
   [what blocking rejects](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md#before-blocking).

## Enable

1. Set `CONTAINARIUM_WAF_INGRESS=1` on the daemon and restart it. This protects
   nothing yet.
2. Start every tenant in `detect`:
   ```sh
   containarium waf set <tenant> --mode detect --ingress
   containarium waf status <tenant>
   ```
   Wait for the ingress state to read `applied`.
3. Soak, and review what would have been blocked
   ([where matches show up](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md#seeing-what-is-covered)).
4. To block, set the policy to `--mode block` **and** arm the host with
   `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`.

   **That switch is not specific to the WAF.** It also arms the packet drops of
   network policies on the host. Check what is configured there before setting
   it. Without it a `block` policy only detects.

`waf set` replaces the whole policy. Give every setting each time, and read the
current one first with `containarium waf get <tenant>`.

## Check it is working

```sh
containarium waf list
containarium waf status <tenant>   # ingress state, each route, uncovered paths
containarium route list            # WAF column
```

| Route reason | What to do |
|---|---|
| `EXEMPT` | Intended. Remove `--exempt-host` to inspect it. |
| `GRPC` | The WAF cannot inspect gRPC. Exempt the host, or declare the route HTTP if it is not really gRPC. A `block` tenant gets 503 until then. |
| `TLS_PASSTHROUGH` | Caddy does not terminate TLS, so it cannot be inspected. |
| `HOST_NOT_ENABLED` | Set `CONTAINARIUM_WAF_INGRESS=1`. |
| `MODULE_ABSENT` | Install the release asset (above). |
| `MODULE_UNKNOWN` | Caddy's admin API did not answer when asked. Check Caddy is up. |
| `CONFIG_REJECTED` | Caddy refused the config. Its log says why; check excluded rule ids and the Caddy version. |

A route that loses inspection is also logged by the daemon and, with an audit
store, recorded as `network_policy.waf_degraded`.

## A legitimate request is blocked

1. Find the rule id. For the tenant and time, see
   [where matches show up](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md#seeing-what-is-covered).
   Caddy's own log in the ingress container has the full match
   (`journalctl -u caddy`), including request data, so handle it as sensitive.
   Ids 949110 and 949111 only say the score reached the threshold: exclude the
   rules that scored, not those two.
2. To stop the blocking at once, drop that tenant to detection:
   ```sh
   containarium waf set <tenant> --mode detect --ingress
   ```
3. Then exclude the rule and go back to blocking:
   ```sh
   containarium waf set <tenant> --mode block --ingress --exclude-rule <id>
   ```
   Each distinct combination of settings is another rule engine in Caddy, with
   its own memory.

## Ingress is slow or short of CPU

1. Confirm it is the WAF: Caddy's CPU is high and the slow requests, or their
   neighbors, are on tenants with `--ingress`.
2. `detect` does **not** reduce the cost; the rules still run. Remove the tenant
   from the ingress WAF instead:
   ```sh
   containarium waf set <tenant> --mode off
   ```
3. Request size limits in the application, or `--exempt-host` for an upload
   hostname, avoid paying for large bodies. An exempt host is not inspected at
   all.

## Block one CVE on one host for a while (virtual patch)

A scan reports a remotely exploitable CVE in a box, and the upgrade is not done
yet. Design: [`virtual-patch-from-finding.md`](../architecture/virtual-patch-from-finding.md).

1. Find the finding id (`GET /v1/pentest/findings`, or the web UI's security
   page) and the route hostname the exploit arrives on.
2. Create the patch:
   ```sh
   containarium waf patch add --finding <id> --host <host>            # 14 days
   containarium waf patch add --finding <id> --host <host> --expires 30d
   ```
   It is refused, with the reason, when the host does not run the ingress WAF,
   the route is TLS passthrough or gRPC, the host is in the tenant's
   `--exempt-host` list, the CVE has no catalog entry, or the host routes to
   another box than the finding names. Two creates for the same host and CVE
   at the same moment can answer `Aborted`; run `add` again.
3. Check that it is in effect:
   ```sh
   containarium waf patch get <patch-id>
   ```
   `BLOCKING` means the last route sync put the patch on the route and matching
   requests are refused. `DETECTING` means it is on the route but only records
   matches, because the host's enforce switch is off. `NOT_APPLIED` says why it
   is not on the route: the first sync has not run yet, the host has no route
   now, or for example a config Caddy rejected; the route keeps serving
   without the patch.
4. It blocks whatever the tenant's own WAF mode is, only on that hostname, and
   only for HTTP through the ingress proxy. It ends at its expiry; to extend it,
   run `add` again for the same host. `containarium waf patch rm <patch-id>`
   ends it early. Upgrade the package: the patch is a stopgap.
5. Know what it is. A virtual patch matches common forms of the exploit only:
   a determined attacker can get past it, and it is not a substitute for
   upgrading the package. The catalog covers:

   | CVE | Where the rule looks |
   | --- | --- |
   | CVE-2021-44228 (Log4Shell) | A JNDI lookup in any request field. It decodes URL encoding (twice), JSON escapes (`\u0024`), HTML/XML character references (`&#36;`) and UTF-16 or UTF-32 bodies, and reads multipart file names and contents. |
   | CVE-2014-6271 (Shellshock) | A value that starts with `() {`: a request header, cookie or parameter value, a cookie or parameter name, a query-string parameter (also after `;`, and past the engine's limit of 1000 parsed parameters), and in a body a value at the start of any line, right after `=`, `&` or `>`, or opening a quoted string. URL encoding is decoded twice in headers and the query string, and once in bodies (with NUL bytes of UTF-16/32, JSON escapes and character references). |
   | CVE-2022-22965 (Spring4Shell) | A parameter name (query, URL-encoded form, multipart field) whose path goes through `class.`, in any letter case, also with Spring's `_` or `!` field prefix. Names are read in the parsed parameters and in the raw query string and form body, so a parameter past the engine's limit of 1000 is still seen. Multipart names are read only in a multipart request: quoted or not, on a folded header line, as `name*=` (RFC 2231) and as a Q-encoded word. Parameter values and other bodies (JSON, text) are not inspected: Spring's data binder does not bind them. |

   Request bodies past 128 KiB are passed uninspected. Known gaps every patch
   shares, for example (not a complete list):
   - a compressed request body (`Content-Encoding`);
   - a multipart part sent as base64 or quoted-printable;
   - an XML entity the document declares itself, or CDATA, a comment or a
     processing instruction inside the token;
   - a value encoded or escaped more times than the rule decodes it: JSON
     inside a JSON string, an escape of an escape, a fourth URL encoding;
   - base64 the application decodes: `Authorization: Basic`, encoded header
     words (RFC 2047), base64 form or query values;
   - YAML-only escapes and folded scalars;
   - request trailers.

   Known gaps of one entry:
   - Shellshock: a value that reaches Bash's environment in an encoding the
     rule does not decode (base64, a body value URL-encoded twice, or a body
     format other than a form, multipart, JSON, XML or plain lines, such as a
     YAML scalar after a key); a value with blanks before the function; a
     function definition that does not start the value the rule sees.
   - Spring4Shell: a form body in a charset that is not ASCII-compatible
     (EBCDIC); a multipart field name in a base64 RFC 2047 encoded word
     (`=?UTF-8?B?...?=`); binding paths other than the `class` property,
     which the Spring advisory says may exist.

   `get` prints this, and what each rule refuses on purpose:
   - Log4Shell: any lookup nested in another, such as `${PATH:-${HOME}/bin}`.
   - Shellshock: any value that begins with `() {` where the rule looks, even
     an anonymous function with nothing after it: in a body that includes a
     later line of a form value, and source code with such a function at the
     very start of a line. Code like `f = () {`, an indented closure and a
     method with a quoted name (`"a.b"(){`) pass.
   - Spring4Shell: any parameter path through `class`, such as `class.name`
     or `user.class.x`. Spring only resolves it to `getClass()`. In a
     multipart request, also body text that reads like a part header naming
     such a parameter, inside an uploaded file too.
6. On a daemon without Postgres, patches live in memory: a restart drops them,
   with no record, and the next route sync takes the handler off the route.
   Run `waf patch list` after a restart and add them again.
7. Watch the expiry. A patch that expires while the CVE is still in the box
   opens the hole again. Once a minute the daemon records each patch's life in
   the audit log, resource type `virtual_patch`, resource id the patch id, one
   entry per event:

   | Action | When |
   | --- | --- |
   | `virtual_patch.created` | the patch was added (written as its creator) |
   | `virtual_patch.expiring` | 72 hours or less before it expires; at once for a patch added for less than that |
   | `virtual_patch.expired` | it expired; its state is `EXPIRED` |
   | `virtual_patch.removed` | `rm` ended it (written as the admin, `removed_by` in the detail), or a new `add` for the same host and CVE replaced it (`replaced_by` in the detail) |
   | `virtual_patch.not_applied` | this daemon's route syncs could not put it on the route for a minute or more; the detail has the reason |

   Each is written once per patch, also across daemon restarts and with
   several daemons on one database: the entry carries a dedupe key
   (`virtual_patch/<patch-id>/<event>`), and a repeated write is a no-op. An
   entry the audit store refuses is written on a later pass. The entry's
   timestamp is when it was written; the detail has `created_at` and, for an
   ended patch, `ended_at`. The expiry itself does not wait for this: the
   route sync stops applying a patch the moment it expires.

   The requests a patch matched are entries of their own, resource type
   `virtual_patch_match`, resource id the tenant that owns the host (empty when
   that could not be confirmed). The detail has the host, the rule ids and how
   many requests one 15-second pass read:

   | Action | When |
   | --- | --- |
   | `virtual_patch.blocked` | the patch refused the request |
   | `virtual_patch.detected` | the patch is `DETECTING`: it matched, and the request went on |

   ```sh
   containarium audit query --action virtual_patch.detected
   ```

   Read these before arming the host's enforce switch: a hit is either an
   attempt or legitimate traffic the patch would refuse. The limits under "Rule
   matches in the audit log" in
   [`VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md`](VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md)
   apply.

8. Deleting the route does not end the patch. A box move or recreate deletes
   and re-adds its routes, and the patch stays bound to the hostname. While
   the hostname has no route nothing is inspected and `get` shows
   `NOT_APPLIED` ("the host has no route now"); when the hostname is routed
   again the next sync applies the patch again. To end a patch for a host you
   are retiring, run `containarium waf patch rm <patch-id>`. Otherwise it ends
   at its expiry.

9. With the metrics exporter on, `containarium_virtual_patch_expiry_seconds`
   (labels `patch_id`, `tenant`, `host`, `cve`) gives the seconds left for
   each active patch. Every daemon that shares the database reports every
   patch, so aggregate before alerting, for example
   `max by (patch_id, host, cve) (containarium_virtual_patch_expiry_seconds) < 3 * 86400`.

10. Early release. Once the package is upgraded, the daemon ends a patch before
    its expiry as `RELEASED` (audit entry `virtual_patch.released`, the reason
    names the two scan runs) when **all** of these hold. Anything else keeps the
    patch until it expires:
    - it was added without `--keep-until-expiry`, and names a container;
    - its finding still exists and is a **trivy** finding of that container
      naming the CVE. Trivy reads the box's packages from its root filesystem;
      only a scanner that once saw the vulnerable package can say it is gone.
      A patch made from an OpenVAS, Nuclei or web finding is never released
      early, and a web scan through the ingress never counts (the patch blocks
      the scanner's probe too);
    - the container's two newest pentest scan jobs, in two different runs, both
      completed on their first attempt with trivy run, started after the patch
      was added and after trivy last reported the CVE on that container, and
      did not report it. A failed, queued, running, retried or skipped job
      (trivy not installed, not enabled, or it errored) among the two newest
      starts the count over;
    - the two scans ran one after the other: the older finished before the
      newer started, and no other scan job of that container ran during
      either (two scans of one box at once share a mount, #4133);
    - the scans ran on the daemon that hosts the box: the scan that reported
      the CVE and both clean scans were enqueued and run by the daemon doing
      the release, and no other daemon has enqueued or run a scan for that
      container name since the report. On several daemons sharing one
      database any daemon may pick up a scan job, and a job names the box by
      container name only, so a scan picked up elsewhere may have looked at a
      different box (#4133). Scan jobs from before this release recorded no
      daemon and never count;
    - the patch's route is active, still points at that container, at the
      address the scans looked at, which is also the address of the scan that
      reported the CVE. A hostname with no route now, a route repointed
      elsewhere, a box recreated at a new address, or a box whose address
      changed across a restart (common with an upgrade), keeps the patch;
    - the scan history is there: a finding, run or job removed by the 90-day
      cleanup keeps the patch.

    A finding's `resolved` status plays no part. Release takes the patch off
    the route at the next route sync, like `rm`. With several daemons on one
    database one of them releases the patch and the entry is written once
    (same dedupe key as above); only the daemon that ran the scans can release
    it. To make release faster after
    an upgrade, scan the box twice, letting the first scan finish before
    starting the second: `containarium security-scan <username> --kind pentest`.
    To keep a patch regardless, add it with `--keep-until-expiry`.

    What a clean trivy scan cannot see, and so what early release cannot rule
    out: a vulnerable copy outside the box's root filesystem (an attached
    storage volume), one trivy does not recognise, or a CVE whose severity in
    trivy's database drops below HIGH (the scan reports CRITICAL and HIGH only).
    With several daemons on one database, while #4133 is open, early release
    happens only when the box's own daemon picked up its reporting scan and
    both clean scans; often it will not, and the patch runs to expiry.
    If the component may live in such a place, add the patch with
    `--keep-until-expiry`.

## Turn it off

One tenant:

```sh
containarium waf delete <tenant>
```

Existing routes are rewritten without the WAF on the next route sync. Check with
`containarium route list`.

The whole host: **delete the policies first**, wait for a sync, then unset
`CONTAINARIUM_WAF_INGRESS` and restart. Unsetting the switch alone does not
remove protection from a `closed` tenant: its already-inspected routes keep the
WAF, and routes that need rewriting answer 503.
