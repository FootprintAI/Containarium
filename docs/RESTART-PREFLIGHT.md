# Guarded periodic daemon restart

The daemon host restarts `containarium.service` on a timer. Restarting into an
Incus that does not answer, or onto a storage pool with no headroom, turns a
degraded host into a down one, so the restart runs behind a pre-flight (#3045).

| File | Purpose |
|---|---|
| `scripts/containarium-restart-preflight.sh` | the pre-flight, then `systemctl restart containarium.service` |
| `scripts/containarium-restart.service` | oneshot service that runs it |
| `scripts/containarium-restart.timer` | fires it every 3 hours |

## Install

```bash
sudo install -m 0755 scripts/containarium-restart-preflight.sh /usr/local/bin/
sudo cp scripts/containarium-restart.service scripts/containarium-restart.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now containarium-restart.timer
```

## Behaviour

The restart is skipped, with an `SKIPPING restart` line in the journal
(`journalctl -u containarium-restart`) and the metric below, when:

- `incus info` does not answer within `INCUS_TIMEOUT` seconds (default 20), or
- any storage pool has less than `MIN_FREE_PCT` percent free (default 10), or
  its usage cannot be read.

A skip exits 0 so the unit is not marked failed; alert on the metric. Override
the knobs in `/etc/containarium/restart.env`.

The metric is written to `/var/lib/node_exporter/textfile_collector/containarium_restart.prom`
when that directory exists:

```
containarium_restart_skipped{reason="none|incus_unresponsive|pool_low|pool_unreadable"} 0|1
containarium_restart_last_run_timestamp_seconds <epoch>
```

## Tests

`scripts/test-containarium-restart-preflight.sh` drives the decision and the
skip/restart paths with fake `incus` and `systemctl`; CI runs it in
`.github/workflows/restart-preflight.yml`.
