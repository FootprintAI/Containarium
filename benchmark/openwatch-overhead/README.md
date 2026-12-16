# openwatch overhead: does the workspace watch cost a box that does not use it?

**Question:** the openwatch eBPF program runs on every file open on the host.
The workspace watch (#4377) added a per-box prefix check to it. Does a box
**without** a workspace watch pay anything more per open than before?

**Method:** the kernel's own accounting (`BPF_STATS_RUN_TIME`) over 20,000
opens of a file outside any watched prefix, from three cgroups in the same
run, on the same machine:

| Case | Test |
|------|------|
| Box with the sensitive-name watch only, no workspace watch anywhere | `TestOpenWatch_OverheadMeasurement` |
| Box with no workspace watch, while another box has one | `TestWorkspaceWatch_OverheadMeasurement` (plain) |
| Box with a workspace watch, opening outside its prefix | `TestWorkspaceWatch_OverheadMeasurement` (watched) |

The figure is the program's average run time per open. It includes the
host's other opens during the run, so compare rows from **one** run: two runs
on different machines differ by more than the effect being measured.

`TestWorkspaceWatch_TenThousandOpensPerSecond` adds the load half: one
watched box opens a file 10,000 times a second for 3 seconds while the
daemon's consumer drains the ring, and every open must be either delivered or
counted as lost.

## Running it

```bash
benchmark/openwatch-overhead/run.sh
```

The same tests run in CI in the `ebpf-load` workflow on every change to
`internal/netbpf`, so each run's log has the numbers.

## Results

From the `ebpf-load` run on `main` at `1590770` (a GitHub-hosted
`ubuntu-26.04` runner, 2026-12-16):

| Case | Average per open |
|------|------------------|
| Sensitive-name watch only | 100 ns |
| No workspace watch (another box has one) | 99 ns |
| Workspace watch, open outside the prefix | 138 ns |

A box without a workspace watch pays the same as before: one branch on a
flag the program already reads. A box with a workspace watch pays about 40 ns
more per open, for the prefix comparison. The load test's numbers will be
added after its first `ebpf-load` run on `main`.
