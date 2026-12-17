# Managed build tools

Each Incus host installs one toolchain release under
`/opt/containarium/toolchains`. Boxes bind-mount that **parent directory**
read-only at the same path. `/usr/local/bin` links resolve through
`current/bin`; changing the host's `current` link updates existing boxes.
Toolchains consume host storage once, rather than each box's root filesystem.

The release includes Go (with gofmt), Node, npm (with npx), pnpm, buf,
protoc (with its standard includes), staticcheck, the Temurin JDK (`java`,
`javac`), Maven and Gradle. Exact versions, source
URLs, archive SHA-256 digests and Go module checksums for Linux amd64/arm64 live in
[`tools.lock.json`](../scripts/toolchains/tools.lock.json). Bump that lock
deliberately from the vendors' stable releases; builds never resolve
`latest`. The managed `go` launcher sets `GOTOOLCHAIN=local`, including when
called from a bare non-interactive shell. npm is pinned independently and
replaces Node's bundled copy so its dependencies can be patched promptly.
The lock also inventories security updates to npm's bundled dependencies
(currently undici 6.29.1). These use verified registry archives and preserve
the dependency's compatible major version; the final installed tree is scanned.
staticcheck is rebuilt from its checksum-verified stable source using the
pinned Go security release, rather than retaining an older embedded stdlib
from an upstream prebuilt binary. Module downloads use the Go checksum
database and an explicit module checksum; no tool is built from `latest`.

`manifest.json` inventories the managed versions and lists python3, make,
git and gcc as **system tools supplied by the box image**. Their measured
versions come from the run wrapper's tool report. The release does not copy
those OS tools into the shared volume. npm has its own inventory entry.

A `BUILD_TOOLS` run may run the Python test runner as `pytest` or
`python3 -m pytest` (bare or with arguments, #3788). Only those two spellings
are allowed: `python3 -c`, `python3 script.py`, `python3 -m pip` and bare
`python3` stay refused. pytest and the repository's dependencies must already
be on the box; the platform does not install them. The rule names the command
so the audit trail reads clearly. It is not a new security boundary:
`BUILD_TOOLS` already lets a run execute repository code through `make`,
`npm run` or `go test -exec`. Note that `pytest --pastebin=all` uploads
results to a public paste service, and egress is open at `BUILD_TOOLS` by design.

A `BUILD_TOOLS` run may build and test a Java repository with `mvn test`,
`mvn verify`, `mvn -B test`, `mvn -B verify`, `gradle test` and
`gradle build`, each bare or with further arguments (#4035). Bare `java`,
`javac`, other goals and tasks, Maven's exec plugin (`exec:*`, also when it
follows an allowed goal) and the repository's own `./mvnw` and `./gradlew`
stay refused; a wrapper downloads and runs a build tool the repository chose
(#4037). As with the Python rules this keeps the audit trail readable and is
not a new security boundary: a build file can run any code during the test
phase. Dependencies are downloaded from the repository's registries into the
run user's `~/.m2` and `~/.gradle`. Run `mvn` from a directory the user can
enter: its upstream launcher script otherwise loops without exiting.

The `mvn` and `gradle` launchers use the managed JDK (Temurin 21) unless
`JAVA_HOME` is already set. The Java commands are linked into
`/usr/local/bin`, so they come before a distro JDK, Maven or Gradle on
`PATH`; set `JAVA_HOME` or call `/usr/bin/java` to use the box's own. Unlike
the other managed tools they are optional links: a release without them, or an
executable of the same name already in `/usr/local/bin`, is skipped and does
not refuse a `BUILD_TOOLS` run.

Each architecture's tree is catalogued into an SPDX SBOM and scanned by
Trivy during both PR checks and the host release build. The scan uses
`rootfs`, which checks deployed binaries and installed npm packages. Trivy's
`fs` mode scans SDK source manifests instead of Go binaries; those
manifests also describe code generators and do not reflect security fixes
backported into a released Go toolchain. A coverage check requires the
actual Go, buf and staticcheck binaries in every report. High/Critical
findings with fixes block publication; scan reports are signed release assets.

The only way past that gate is an entry in
`scripts/toolchains/trivy-exceptions.yaml`, read by every scan step through
`TRIVY_IGNOREFILE`. An entry names one tool path (never a bare CVE id), carries
a statement of what was checked and what the fix is, and expires
(`expired_at`): when it lapses the scan fails again, so an exception cannot
outlive its review. Remove the entry as soon as the pinned tool in
`tools.lock.json` carries the fix.

### Current exception: the `tar` bundled inside npm

The pinned npm 12.2.1 bundles node-tar 7.5.22. On 2026-12-08 the latest npm
(12.2.3) bundled the same copy, so there is no npm release to move to. 22
HIGH advisories are excepted until **2027-03-31** (#3887; two of them,
CVE-2026-140118 and CVE-2026-140119, were new that week and accepted by the
owner on 2026-12-08). Retiring them is
#4139: re-check npm by 2027-03-15, because the release job fails once the
entries expire.

What this means for a box that has the managed tools:

- `npm` and `npx` in `/usr/local/bin` are this copy, for every user in the
  box including root; an npm in `/usr/bin` does not change that. The host
  does not run it.
- npm's package unpacking drops symlink and hardlink entries. That covers the
  escape advisories only.
- It does not cover the link-target memory advisories: assume they are
  reachable through a package tarball, so a package a box installs can
  probably crash that install.
- Both points were read from the source, not tested with a hostile archive.
- If a write did escape the unpack directory, it would have the rights of
  whoever ran npm, inside that box. npm 12 does not run a dependency's install
  scripts unless approved, so this would give a malicious package more than
  it otherwise gets.
- The crash and memory advisories can stop npm and put memory pressure on the
  box.

The full review, including what was not checked, is in
`trivy-exceptions.yaml`.

### Current exception: Go libraries inside buf

buf 1.76.0, the newest release, is built with Go 1.27.4 and
`golang.org/x/net` 0.63.0. Five HIGH advisories fixed in Go 1.27.5 and x/net
0.64.0 are excepted for `bin/buf` until **2027-01-16** (accepted by the owner
on 2026-12-17). Remove the entries when a rebuilt buf is pinned. Which of the
affected functions buf calls was not checked.

## Install on each host

Install the tools alongside the matching daemon release. A binary-only
upgrade does not download or activate a toolchain automatically. Choose
`amd64` or `arm64` for the host CPU and an exact published release tag:

```bash
tag=vX.Y.Z
arch=amd64
mkdir -p toolchain-release
cd toolchain-release
gh release download "$tag" --repo FootprintAI/Containarium \
  --pattern "toolchains-linux-$arch.tar.gz" \
  --pattern "toolchains-linux-$arch.tar.gz.sigstore.json"
cosign verify-blob --bundle "toolchains-linux-$arch.tar.gz.sigstore.json" \
  --certificate-identity "https://github.com/FootprintAI/Containarium/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "toolchains-linux-$arch.tar.gz"
mkdir extracted
tar -xzf "toolchains-linux-$arch.tar.gz" -C extracted
sudo bash extracted/install.sh
```

The installer requires Bash, Python 3, coreutils and tar. It verifies the
archive's internal file checksums and CPU architecture, stages a root-owned,
world-readable release in `releases/<tag>`, then atomically switches
`current`. Existing releases are retained. Reinstalling the same version
verifies the existing copy before activation. A damaged installation or
download fails without switching `current`.

New Linux containers receive the mount at creation. Old boxes receive it
lazily when an unattended run starts. The daemon checks the kernel's mount
table for a read-only mount and checks every tool before exposing the links.
An existing executable in `/usr/local/bin` that conflicts with a managed
link is preserved; creation logs the conflict and keeps the box usable at
NONE/FULL_SUDO. A BUILD_TOOLS run refuses the conflict until the operator
reconciles it. This includes pnpm installed by the nodejs stack.

A `BUILD_TOOLS` run without a working mount is refused with
`FailedPrecondition` naming `/opt/containarium/toolchains`; when no release
is installed at all, the refusal carries the typed reason
`HOST_MANAGED_TOOLCHAIN_MISSING` and points at this page. Enforcement
started in v0.123.0. To see the state before a run is refused, look at the
daemon's startup log (a `WARNING: managed toolchain` line when no release is
active), the `Managed toolchain` section of `sudo containarium doctor`
(advisory, it does not change the exit code), or
`scripts/redeploy-workhorse.sh status`, which also warns after a `deploy`.
`NONE` and
`FULL_SUDO` still work without a toolchain installation. npm/pnpm caches and
project outputs belong in the run user's writable home/workspace, outside
the shared volume. Registries remain reachable; this is not an install or
network restriction.

Node also needs the OS runtime libraries `libatomic.so.1` and
`libstdc++.so.6`, listed in the manifest. At create/lazy setup, the platform
probes Node and installs the small distro library packages only if Node
cannot start (`libatomic1`/`libstdc++6` on Debian, `libatomic`/`libstdc++` on
RHEL). Provisioned boxes skip this step. The agent remains unprivileged;
the toolchains themselves remain exclusively on the shared read-only mount.

## Extra tools from a deployer lock

The OSS release ships the fixed tool set above. To add language toolchains of
your own (a COBOL compiler, a PHP CLI, a .NET SDK), build the release
yourself with an **extra lock** that has the same shape as `tools.lock.json`:

```bash
CONTAINARIUM_EXTRA_TOOLS_LOCK=/path/to/extra.lock.json \
  bash scripts/toolchains/package.sh "$tag" amd64
# or: python3 scripts/toolchains/build.py --extra-lock extra.lock.json ...
```

```json
{
  "tools": [
    {
      "name": "cobol",
      "version": "3.2.0",
      "bin": ["bin/cobc", "bin/cobcrun"],
      "artifacts": {
        "amd64": {"url": "https://example.com/gnucobol-3.2.0-linux-x64.tar.gz", "sha256": "<64 hex>", "format": "tar"},
        "arm64": {"url": "https://example.com/gnucobol-3.2.0-linux-arm64.tar.gz", "sha256": "<64 hex>", "format": "tar"}
      }
    }
  ]
}
```

Rules, all enforced before anything is downloaded or built:

- `name` is lowercase `[a-z0-9._-]`; it must not equal a built-in tool or
  another extra tool (a collision is an error, never an override).
- `version` must be pinned. `latest`, `stable`, `head` and empty are refused.
- Each architecture needs an HTTPS `url`, a 64-hex `sha256` and `format`
  `tar` or `zip`. Archive-based tools only; repackage distro packages into
  an archive and reference that by URL and digest.
- `bin` lists the executables (paths inside the archive, after a single
  top-level directory is stripped). Each is linked into `current/bin`, so it
  resolves for `ctn-run` through the same `/usr/local/bin` links as the
  built-in tools. Its file name must not collide with another tool.

Extra tools are unpacked under `extra/<name>/`. `manifest.json` marks them
`"source": "extra"` and records `extra_lock_sha256`, the digest of the lock
file bytes, so a release traces to its inputs. `containarium toolchain list`
prints each tool with version and source (`managed` or `extra`) from the
active release. Without an extra lock the build is unchanged and the
manifest carries neither field.

The SPDX SBOM covers the whole tree, extra tools included. The Trivy
`rootfs` scan covers them too, and the coverage check
(`validate_scan.py <report> <manifest>`) fails when an extra tool's `bin`
path is absent from the report. Trivy reports a binary only when it can
identify its packages (Go binaries, language package manifests); an extra
tool it reports nothing for fails the check rather than passing unscanned.
High/Critical findings with fixes block publication as for built-in tools.
The release stays signed by the same workflow.

## Update and rollback

Install the next release using the same steps. To roll back, rerun the
previous verified release's `install.sh`. Both operations switch only the
host's `current` link. Keep previous directories while processes may still
be using them. Coordinate activation with running builds: processes already
started can retain old executables while subsequent invocations see the
new release.

## Verification

The `Managed toolchains` PR checks build both real architectures, scan them,
and execute the native tools as an unprivileged user. The `Incus create path`
lane runs `TestIntegrationIncus_ManagedToolchainVolume`: create-time mount,
lazy hotplug, all tools visible through a bare `sh -c` as `ctn-run`, a kernel
read-only write rejection even as root, host-side version switch and
rollback on the same box without remount, and the actual run wrapper's
`PRESENT_AT_START` / `SYSTEM` report. The fixture executables isolate mount
semantics from tool download availability; the packaging lane checks the
real vendor binaries.

After a host rollout, an operator can confirm the actual released tools:

```bash
incus exec <box> -- su -s /bin/sh ctn-run -c \
  'env -i PATH=/usr/local/bin:/usr/bin:/bin sh -c "go version; node --version; npm --version; pnpm --version; buf --version; protoc --version; staticcheck -version; go env GOTOOLCHAIN"'
```

Expect the manifest's managed versions and `local` for `GOTOOLCHAIN`.
The wrapper report measures availability, not whether the agent used a tool.

## Python dependencies for a run (#3788)

A `BUILD_TOOLS` run does not get `pip install *` or `python3 -m pip *`. It
installs a repository's Python dependencies with the `agent-python` helper of
the agent-runtime box (a box deployed with `toolchains=python`; see
`agent-runtime/README.md`), in exactly these forms:

| Form | Allowed at `BUILD_TOOLS` / `FULL_SUDO` | Does |
| --- | --- | --- |
| `agent-python setup [DIR]` | yes | creates a venv outside the checkout, installs the `requirements*.txt` files and the package `DIR` itself declares |
| `agent-python test [DIR]` | yes | runs `python -m pytest` in that venv |
| `agent-python venv [DIR]` | yes | prints the venv path |
| `agent-python test [DIR] -- CMD...` | **denied by rule** at every level, however `--` is quoted | would run any `CMD` in the venv |
| anything else after `agent-python` | refused | |
| `ENV=... agent-python ...` | refused | a leading assignment is not part of any rule, so `PIP_INDEX_URL` and the like cannot be set |
| `pip ...`, `pip3 ...`, `python3 -m pip ...`, `python3 -m venv ...` | refused | |

`NONE` allows none of them. The `-- CMD` form stays denied: the helper takes
no index, URL or VCS option of its own, and the deny rule keeps a line that
runs an arbitrary command out of the grammar and the audit trail. The deny is
matched against the line as written and against the words the shell sees, so
`'--'`, `"--"`, `\--`, `-''-` and a tab around `--` are refused too. (At
`FULL_SUDO`, which is advisory, `sudo agent-python ... -- CMD` is denied by
rule as well.) This is not an execution boundary: pytest, which `agent-python
test` runs, already loads a `conftest.py` the run can write. `agent-python test` with
no `CMD` runs pytest in the venv the dependencies were installed into, which a
bare `pytest` (system Python) cannot see.

The venv and pip's cache live under the run user's home
(`~/.cache/agent-python/<name>-<checksum of the absolute DIR>`, `~/.cache/pip`)
and are reused by later runs on the same box. A package installed by one run
can therefore execute in a later run's `agent-python test` when its checkout
has the same path. That is not a new boundary: the run user's home is already
shared and writable across runs.

This is audit readability, not a new security boundary. `BUILD_TOOLS` already
lets a run execute repository code (`make`, `npm run`, `go test -exec`), and
`pip install` runs build backends, which is repository code too. No index, URL or VCS option is accepted on the command line, and that is all the
rule polices: pip's own config files (`~/.config/pip/pip.conf`, the venv's
`pip.conf`) and a requirements file's own index, URL or VCS lines are not
policed, so this is not an egress control. `DIR` may also be any directory the run
user can read; the helper does not police that either. The run user still has no sudo (below `FULL_SUDO`), and the permission
hook's hard denies and audit events still apply. The helper must already be on
the box: a box without it gets "command not found", not a policy change.
