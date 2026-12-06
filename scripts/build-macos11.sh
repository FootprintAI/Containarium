#!/usr/bin/env bash
# Build the containarium CLIENT for macOS 11 (Big Sur).
#
# Stock Go >= 1.25 cannot target macOS 11, for two reasons, and this script
# works around both with a PRIVATE, patched copy of the Go toolchain (the
# system toolchain is never modified):
#
#   1. crypto/x509 calls SecTrustCopyCertificateChain, a macOS 12+ API, so
#      the binary dies at launch on macOS 11 with "symbol not found". We
#      put back Go 1.24's way of reading the chain, which uses
#      SecTrustGetCertificateAtIndex (macOS 10.x+), and remove the new call.
#      Only that changes: the rest of crypto/x509 stays the toolchain's own
#      (scripts/release/macos11_patch_x509.py).
#   2. The linker stamps LC_BUILD_VERSION with Go's own minimum macOS (12.0
#      up to Go 1.26, 13.0 from Go 1.27), and macOS refuses to start a binary
#      whose minimum is newer than the system. How 11.0 gets in there depends
#      on the toolchain (see linker_strategy below):
#        - Go 1.27+: the linker takes the version as a flag, `-macos`, so the
#          build passes -macos=11.0.0. The SDK version the linker writes next
#          to it is left at Go's default (`-macsdk`), as Go's own builds do.
#        - Go 1.25 and 1.26: the version is a constant in the linker's source.
#          We patch it to 11.0 and rebuild cmd/link.
#      Either way no vtool/codesign is needed (the linker ad-hoc signs arm64
#      itself) and this runs on a Linux runner.
#
# The result is checked, not assumed: each binary's load commands must say
# macOS, minimum 11.0.0 (scripts/release/macho_build_version.py), and the
# macOS-12-only certificate symbol must be gone.
#
# Dropping macOS 11 is a one-line change: delete the build-macos11 step.
# Re-check this script on every Go bump — it fails loudly (never silently)
# if the files it patches change shape. release-assets.yml builds with it
# whenever release.yml changes, which a Go bump does, so that failure shows
# on the bump's own pull request and not at the next release.
#
# Usage: scripts/build-macos11.sh <out-dir> [version]
#   Writes <out-dir>/containarium-darwin-{amd64,arm64}-macos11.
#
#        scripts/build-macos11.sh --linker-strategy <goroot>
#   Prints how that toolchain's linker is told the minimum macOS version
#   (`flag` or `patch`) and builds nothing. Exits 1 if it is neither.
set -euo pipefail

MINOS=11.0.0

# linker_strategy <goroot>: `flag` when the linker accepts -macos, `patch`
# when the minimum is the constant this script knows how to rewrite. Anything
# else is a linker this script has not been taught, and it says so.
OLD_MINOS_LINE='version = 12<<16 | 0<<8 | 0<<0 // 12.0.0'
linker_strategy() {
  local ld="$1/src/cmd/link/internal/ld"
  if [ ! -f "$ld/main.go" ] || [ ! -f "$ld/macho.go" ]; then
    echo "build-macos11: no linker sources under $ld" >&2
    return 1
  fi
  if grep -Eq 'flag\.Var\(&macOS, *"macos"' "$ld/main.go"; then
    echo flag
  elif grep -qF "$OLD_MINOS_LINE" "$ld/macho.go"; then
    echo patch
  else
    {
      echo "build-macos11: cannot set the minimum macOS version with this Go toolchain ($1)."
      echo "  Looked for the linker's -macos flag in $ld/main.go"
      echo "  and for the constant '$OLD_MINOS_LINE' in $ld/macho.go; found neither."
      echo "  The linker changed shape: read how it fills LC_BUILD_VERSION and update scripts/build-macos11.sh."
    } >&2
    return 1
  fi
}

if [ "${1:-}" = "--linker-strategy" ]; then
  linker_strategy "${2:?usage: $0 --linker-strategy <goroot>}"
  exit
fi

OUT="${1:?usage: $0 <out-dir> [version]}"
VERSION="${2:-dev}"
OLD_GO="${MACOS11_X509_GO:-go1.24.13}"   # source of the macOS-11-safe x509 code

repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

# The toolchain to patch is the one the repo itself builds with (go.mod may
# switch to a newer one than the system go). $OLD_GO is resolved from a
# scratch dir instead: inside the repo, go.mod's `go 1.27.x` would force a
# toolchain switch away from it.
new_root="$(cd "$repo" && go env GOROOT)"
old_root="$(cd "$work" && GOTOOLCHAIN="$OLD_GO" go env GOROOT)"
[ -d "$old_root/src/crypto/x509/internal/macos" ] || { echo "no $OLD_GO sources at $old_root" >&2; exit 1; }

patched="$work/goroot"
cp -R "$new_root" "$patched"
chmod -R u+w "$patched"

# 1. Go 1.24's way of reading the verified chain (see the helper for what
#    exactly changes; it refuses, loudly, sources it does not recognise).
python3 "$repo/scripts/release/macos11_patch_x509.py" "$patched" "$old_root"

# 2. Minimum macOS 11.0 in LC_BUILD_VERSION.
strategy="$(linker_strategy "$patched")"
echo "linker strategy for $(cd "$repo" && go env GOVERSION): $strategy"
minos_ldflag=""
export GOROOT="$patched" GOTOOLCHAIN=local PATH="$patched/bin:$PATH"
case "$strategy" in
  flag)
    minos_ldflag="-macos=$MINOS"
    ;;
  patch)
    macho="$patched/src/cmd/link/internal/ld/macho.go"
    sed -i.bak 's|version = 12<<16 \| 0<<8 \| 0<<0 // 12.0.0|version = 11<<16 \| 0<<8 \| 0<<0 // 11.0.0|' "$macho"
    rm -f "$macho.bak"
    grep -q '11<<16' "$macho" || { echo "linker patch did not apply" >&2; exit 1; }
    ( cd "$work" && go install cmd/link )   # rebuild the linker with the patch
    ;;
esac

commit="$(git -C "$repo" rev-parse --short HEAD)"
pkg=github.com/footprintai/containarium/pkg/version
cd "$repo"
for arch in amd64 arm64; do
  f="$OUT/containarium-darwin-$arch-macos11"
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -tags containarium_client \
    -ldflags "$minos_ldflag -X $pkg.Version=$VERSION -X $pkg.GitCommit=$commit -X $pkg.BuildTime=$(date -u +%FT%TZ)" \
    -o "$f" cmd/containarium/main.go
  # Gate: the binary must declare macOS, minimum 11.0.0. Whatever the
  # strategy above did or did not do, this is what macOS will read.
  python3 "$repo/scripts/release/macho_build_version.py" "$f" --require-minos "$MINOS" \
    || { echo "FAIL: $f does not target macOS $MINOS" >&2; exit 1; }
  # Gate: the macOS-12-only symbol must be gone from the binary.
  if grep -aq SecTrustCopyCertificateChain "$f"; then
    echo "FAIL: $f still references SecTrustCopyCertificateChain" >&2; exit 1
  fi
  echo "built $f"
done
