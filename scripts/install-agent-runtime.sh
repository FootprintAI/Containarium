#!/usr/bin/env bash
# install-agent-runtime.sh — assemble the agent-runtime box (Phase 4a/4b/4c).
#
# Runs INSIDE an agent-runtime LXC. Installs the pieces the in-box loop needs
# so the daemon's `agent-runtime` exec (run mode) and serve mode work:
#   1. agent-box  (Go binary, the in-box MCP tool surface)
#   2. mcp-server (Go binary, the platform MCP — spawned by agent-runtime for a
#      run bound to a tracker connection; #1922 D4). Best-effort, see below.
#   3. agent-runtime (the Node loop component) + a PATH launcher, and the box
#      helpers the bundle ships under helpers/ (agent-python, agent-test; #3491)
# Node itself is installed by the recipe's post_start (Node 20).
#
# Artifacts are pulled from a GitHub release:
#   <base>/agent-box-linux-amd64
#   <base>/mcp-server-linux-amd64
#   <base>/agent-runtime-bundle.tar.gz
# where <base> = https://github.com/<REPO>/releases/download/<RELEASE>.
# Built by `make build-agent-box-all` + `make bundle-agent-runtime`.
#
# Flags:
#   --no-agent-runtime  install agent-box + mcp-server only; skip the Node
#                       bundle, npm ci, and the agent-runtime launcher (for
#                       boxes that run a coding agent directly, e.g. the
#                       `coding-agent` recipe, and need no Node loop).
#
# Env:
#   REPO     default FootprintAI/Containarium
#   RELEASE  required — the release tag to pull (e.g. v0.27.0)
#   ARTIFACT_BASE_URL  optional — overrides the computed release base URL
#   AGENT_BOX_SHA256   optional — the sha256 agent-box must have. Unset, it is
#                      read from <base>/SHA256SUMS.txt. With neither, or on a
#                      mismatch, the install fails and leaves any installed
#                      agent-box as it was (#4481).
set -euo pipefail

# fetch_bundle URL: download URL to a fresh private temp file (mktemp, 0600)
# and print its path. The bundle is extracted as root, so a fixed name in /tmp
# would let a symlink planted there redirect the download (#3657).
fetch_bundle() {
  local tmp
  tmp="$(mktemp)"
  curl -fsSL "$1" -o "${tmp}" </dev/null
  printf '%s\n' "${tmp}"
}

sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# install_agent_box: agent-box enforces a run's command policy and this script
# runs as root, so it goes to a temp file beside the target, is checked, and is
# renamed over it: a failed or refused download never touches the installed one,
# and a running agent-box keeps its inode. An installed file that already has
# the digest is left alone.
install_agent_box() {
  local asset=agent-box-linux-amd64 target="${PREFIX}/agent-box" want="${AGENT_BOX_SHA256:-}" sums tmp
  if [[ -z "$want" ]]; then
    sums="$(curl -fsSL "${ARTIFACT_BASE_URL}/SHA256SUMS.txt" </dev/null)" || sums=""
    want="$(printf '%s\n' "$sums" | awk -v n="$asset" '$2 == n || $2 == "*" n { print $1; exit }')"
  fi
  if [[ -z "$want" ]]; then
    echo "install-agent-runtime: no sha256 for ${asset}: ${ARTIFACT_BASE_URL}/SHA256SUMS.txt does not list it and AGENT_BOX_SHA256 is unset" >&2
    exit 1
  fi
  if ! [[ "$want" =~ ^[0-9a-f]{64}$ ]]; then
    echo "install-agent-runtime: the sha256 for ${asset} must be 64 lower-case hex characters" >&2
    exit 1
  fi
  if [[ -f "$target" && "$(sha256_of "$target")" == "$want" ]]; then
    chmod 0755 "$target"
    echo "==> agent-box already matches ${want}; not downloaded"
    return
  fi
  tmp="$(mktemp "${PREFIX}/.agent-box.XXXXXX")"
  if ! curl -fsSL "${ARTIFACT_BASE_URL}/${asset}" -o "$tmp" </dev/null; then
    rm -f "$tmp"
    echo "install-agent-runtime: could not download agent-box from ${ARTIFACT_BASE_URL}/${asset}" >&2
    exit 1
  fi
  if [[ "$(sha256_of "$tmp")" != "$want" ]]; then
    rm -f "$tmp"
    echo "install-agent-runtime: downloaded agent-box does not match sha256 ${want}; nothing was changed" >&2
    exit 1
  fi
  chmod 0755 "$tmp"
  mv -f "$tmp" "$target"
}

INSTALL_AGENT_RUNTIME=1
for arg in "$@"; do
  case "$arg" in
    --no-agent-runtime) INSTALL_AGENT_RUNTIME=0 ;;
    *)
      echo "install-agent-runtime: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [ "$INSTALL_AGENT_RUNTIME" -eq 1 ]; then
    command -v flock >/dev/null || { echo "install-agent-runtime: flock is required" >&2; exit 1; }
fi

REPO="${REPO:-FootprintAI/Containarium}"
RELEASE="${RELEASE:-}"
if [[ -z "${ARTIFACT_BASE_URL:-}" ]]; then
  if [[ -z "$RELEASE" ]]; then
    echo "install-agent-runtime: set RELEASE (the release tag) or ARTIFACT_BASE_URL" >&2
    exit 2
  fi
  ARTIFACT_BASE_URL="https://github.com/${REPO}/releases/download/${RELEASE}"
fi

PREFIX="${PREFIX:-/usr/local/bin}"
APP_DIR="${APP_DIR:-/opt/agent-runtime}"

echo "==> installing agent-box from ${ARTIFACT_BASE_URL}"
install_agent_box

# mcp-server is what agent-runtime spawns to give a tracker-bound run its
# tracker_* tools (the daemon seeds that mount whether or not this binary
# exists). Best-effort on purpose: a release without the asset must not take
# down every agent box, since boxes not bound to a tracker never needed it —
# but the gap is loud, because the alternative is an agent that silently has no
# tracker tools. Downloaded to a temp file and moved into place so a failed
# fetch never leaves a truncated binary on PATH.
echo "==> installing mcp-server from ${ARTIFACT_BASE_URL}"
MCP_TMP="$(mktemp)"
if curl -fsSL "${ARTIFACT_BASE_URL}/mcp-server-linux-amd64" -o "${MCP_TMP}" </dev/null; then
  chmod +x "${MCP_TMP}"
  mv "${MCP_TMP}" "${PREFIX}/mcp-server"
else
  rm -f "${MCP_TMP}"
  echo "WARNING: could not fetch mcp-server-linux-amd64 from ${ARTIFACT_BASE_URL}; tracker tools will NOT work in this box (runs bound to a tracker connection get no tracker_* tools)" >&2
fi

if [[ "$INSTALL_AGENT_RUNTIME" -eq 0 ]]; then
  echo "==> agent-box + mcp-server installed (--no-agent-runtime): $(command -v agent-box || echo "${PREFIX}/agent-box"), $(command -v mcp-server || echo 'mcp-server MISSING')"
  exit 0
fi

echo "==> installing agent-runtime component into ${APP_DIR}"
mkdir -p "${APP_DIR}"
BUNDLE_TMP="$(fetch_bundle "${ARTIFACT_BASE_URL}/agent-runtime-bundle.tar.gz")"
tar -xzf "${BUNDLE_TMP}" -C "${APP_DIR}"
rm -f "${BUNDLE_TMP}"
# The bundle ships dist/ + package manifests; install runtime deps (the agent
# harness SDKs) in-box. --omit=dev: we only need the runtime deps, not tsc.
( cd "${APP_DIR}" && npm ci --omit=dev )

# Box helpers the bundle ships under helpers/ (agent-python, the Python toolchain
# helper, and agent-test, the test-command runner; #3491) go onto PATH beside the launcher. A bundle from a
# release that predates them has no helpers/; that is not an error here — the
# recipe step that needs a helper checks for it and fails loudly.
if [[ -d "${APP_DIR}/helpers" ]]; then
  for helper in "${APP_DIR}"/helpers/*; do
    [[ -f "$helper" ]] || continue
    install -m 0755 "$helper" "${PREFIX}/$(basename "$helper")"
    echo "==> installed box helper $(basename "$helper")"
  done
fi

# PATH launcher so the daemon's `agent-runtime` exec resolves (run + serve mode).
cat > "${PREFIX}/agent-runtime" <<LAUNCH
#!/usr/bin/env bash
exec node "${APP_DIR}/dist/index.js" "\$@"
LAUNCH
chmod +x "${PREFIX}/agent-runtime"

cat > "${PREFIX}/agent-runtime-credential-state" <<LAUNCH
#!/usr/bin/env bash
exec node "${APP_DIR}/dist/credential-state-cli.js" "\$@"
LAUNCH
chmod +x "${PREFIX}/agent-runtime-credential-state"

echo "==> agent-runtime box assembled: $(command -v agent-box), $(command -v mcp-server || echo 'mcp-server MISSING'), $(command -v agent-runtime)"
