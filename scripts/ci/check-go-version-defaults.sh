#!/usr/bin/env bash
# Fail when a Go version repeated as a literal outside go.mod differs from the
# `go` directive in go.mod (#4266). A bump of the directive otherwise leaves
# installer defaults, docs, image bases and workflow steps on the old version.
#
# Usage:
#   scripts/ci/check-go-version-defaults.sh [repo-root]   # default: this repo
#   scripts/ci/check-go-version-defaults.sh --self-test
#
# Checked sites (each must match at least once, so a renamed variable fails
# the check instead of silently leaving it empty):
#   download-deps.sh, install_script_payload.sh, hacks/runner/install.sh
#                  GO_VERSION="${GO_VERSION:-X}" defaults
#   scripts/bundle/README.md   the `| Go | X |` table row; and no literal
#                  `GO_VERSION=<digits>` override example (use a placeholder)
#   every Dockerfile*          `golang:X` base images, including ARG defaults
#   .github/workflows/*.yml    literal `go-version: 'X'` steps (the workflows
#                  that read `go-version-file: go.mod` follow the directive on
#                  their own; the literals stay and join this check)
#   scripts/toolchains/tools.lock.json   the go tool version, its download
#                  URLs and the `built_with` stamp
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# grab FILE ERE : the first capture group of every matching line, one per line
grab() { grep -E "$2" "$1" 2>/dev/null | sed -E "s"$'\001'".*$2.*"$'\001'"\\1"$'\001' || true; }

# check_sites ROOT : prints one line per problem, returns 1 when there is any.
check_sites() {
  local root=${1%/} want bad=0 f v line
  local -a out
  want=$(awk '$1 == "go" && $2 ~ /^[0-9]/ {print $2; exit}' "$root/go.mod")
  if [ -z "$want" ]; then
    echo "go.mod: no go directive found under $root" >&2
    return 1
  fi

  # compare FILE LABEL VERSION... : every VERSION must equal $want, and at
  # least one must be present.
  compare() {
    local file=$1 label=$2 x
    shift 2
    if [ "$#" -eq 0 ]; then
      echo "MISSING  $file: no $label found (pattern renamed?)"; bad=1; return
    fi
    for x in "$@"; do
      if [ "$x" != "$want" ]; then
        echo "MISMATCH $file: $label names $x, go.mod pins $want"; bad=1
      fi
    done
  }

  for f in scripts/bundle/download-deps.sh internal/runner/install_script_payload.sh hacks/runner/install.sh; do
    mapfile -t out < <(grab "$root/$f" '^GO_VERSION="\$\{GO_VERSION:-([0-9][0-9.]*)\}"')
    compare "$f" 'GO_VERSION default' "${out[@]}"
  done

  f=scripts/bundle/README.md
  mapfile -t out < <(grab "$root/$f" '^\| Go \| ([0-9][0-9.]*) \|')
  compare "$f" 'Go table row' "${out[@]}"
  if grep -qE 'GO_VERSION=[0-9]' "$root/$f"; then
    echo "LITERAL  $f: override example names a literal version; use GO_VERSION=<version>"; bad=1
  fi

  while IFS= read -r f; do
    f=${f#"$root"/}
    mapfile -t out < <(grab "$root/$f" 'golang:([0-9][0-9.]*)([^0-9.]|$)')
    # a Dockerfile with no golang base is fine; one with a base must match
    [ "${#out[@]}" -eq 0 ] || compare "$f" 'golang base image' "${out[@]}"
  done < <(find "$root" -name 'Dockerfile*' -type f -not -path '*/node_modules/*' -not -path '*/.git/*' | sort)

  while IFS= read -r f; do
    f=${f#"$root"/}
    mapfile -t out < <(grab "$root/$f" "go-version: *['\"]?([0-9][0-9.]*)['\"]?[[:space:]]*(#.*)?\$")
    [ "${#out[@]}" -eq 0 ] || compare "$f" 'go-version literal' "${out[@]}"
    # a literal the strict pattern cannot parse (1.26.x, a matrix value) is a
    # failure, not a skip; `go-version-file:` and `${{ ... }}` values are exempt
    while IFS= read -r line; do
      if ! grep -qE "go-version: *['\"]?[0-9][0-9.]*['\"]?[[:space:]]*(#.*)?\$" <<<"$line"; then
        echo "UNPARSED $f: go-version literal not a plain x.y.z: ${line#"${line%%[![:space:]]*}"}"; bad=1
      fi
    done < <(grep -E "go-version: *[^[:space:]#$]" "$root/$f" || true)
  done < <(find "$root/.github/workflows" -name '*.yml' -type f | sort)

  f=scripts/toolchains/tools.lock.json
  mapfile -t out < <(grab "$root/$f" '/dl/go([0-9][0-9.]*)\.linux-')
  compare "$f" 'go download URL' "${out[@]}"
  mapfile -t out < <(grab "$root/$f" '"built_with": *"go([0-9][0-9.]*)"')
  compare "$f" 'built_with stamp' "${out[@]}"
  # the go tool's own version line: the first "version" after "name": "go"
  v=$(awk '/"name": *"go"/ {f=1; next} f && /"version"/ {gsub(/[^0-9.]/, ""); print; exit}' "$root/$f")
  compare "$f" 'go tool version' ${v:+"$v"}

  return "$bad"
}

# Seed a tree where every site agrees, then break each kind of site on its own.
self_test() {
  local tmp rc=0 v=1.99.7 old=1.98.0 name file expr
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' RETURN
  mk() {
    local r=$1 f
    mkdir -p "$r/scripts/bundle" "$r/internal/runner" "$r/hacks/runner" "$r/images/x" "$r/.github/workflows" "$r/scripts/toolchains"
    printf 'module m\n\ngo %s\n' "$v" >"$r/go.mod"
    for f in scripts/bundle/download-deps.sh internal/runner/install_script_payload.sh hacks/runner/install.sh; do
      printf 'GO_VERSION="${GO_VERSION:-%s}"\n' "$v" >"$r/$f"
    done
    printf '| Go | %s | matches go.mod |\n\nGO_VERSION=<version> make x\n' "$v" >"$r/scripts/bundle/README.md"
    printf 'FROM golang:%s-bookworm AS build\nARG G=docker.io/library/golang:%s-bookworm\n' "$v" "$v" >"$r/images/x/Dockerfile"
    printf "      - uses: a\n        with:\n          go-version: '%s'\n          go-version-file: go.mod\n" "$v" >"$r/.github/workflows/a.yml"
    printf "FROM golang:%s\n" "$v" >"$r/images/x/Dockerfile.bare"
    printf '{"tools":[{"name": "go",\n "version": "%s",\n "url": "https://go.dev/dl/go%s.linux-amd64.tar.gz"},\n {"built_with": "go%s"}]}\n' "$v" "$v" "$v" >"$r/scripts/toolchains/tools.lock.json"
  }
  mk "$tmp/ok"
  if ! check_sites "$tmp/ok" >/dev/null; then
    echo "self-test: consistent tree was rejected"; check_sites "$tmp/ok" || true; return 1
  fi
  echo "self-test: consistent tree passes"
  if ! check_sites "$tmp/ok/" >/dev/null; then
    echo "self-test: consistent tree with a trailing-slash root was rejected"; return 1
  fi
  # a trailing slash on the root must not hide a mismatch (it once skipped the Dockerfiles)
  mk "$tmp/slash"; sed -i -E "1s/$v/$old/" "$tmp/slash/images/x/Dockerfile"
  if check_sites "$tmp/slash/" >/dev/null; then
    echo "self-test: seeded 'trailing-slash-root' was NOT caught"; rc=1
  else
    echo "self-test: seeded 'trailing-slash-root' caught"
  fi
  while IFS='|' read -r name file expr; do
    mk "$tmp/$name"
    sed -i -E "$expr" "$tmp/$name/$file"
    if check_sites "$tmp/$name" >/dev/null; then
      echo "self-test: seeded '$name' was NOT caught"; rc=1
    else
      echo "self-test: seeded '$name' caught"
    fi
  done <<CASES
installer-default|internal/runner/install_script_payload.sh|s/$v/$old/
bundle-default|scripts/bundle/download-deps.sh|s/$v/$old/
runner-hack|hacks/runner/install.sh|s/$v/$old/
readme-row|scripts/bundle/README.md|s/^\| Go \| $v/| Go | $old/
readme-literal-example|scripts/bundle/README.md|s/GO_VERSION=<version>/GO_VERSION=$old/
dockerfile-from|images/x/Dockerfile|1s/$v/$old/
dockerfile-arg|images/x/Dockerfile|2s/$v/$old/
workflow-literal|.github/workflows/a.yml|s/go-version: '$v'/go-version: '$old'/
lock-url|scripts/toolchains/tools.lock.json|s/go$v\.linux/go$old.linux/
lock-built-with|scripts/toolchains/tools.lock.json|s/"go$v"/"go$old"/
lock-version|scripts/toolchains/tools.lock.json|s/"version": "$v"/"version": "$old"/
bare-from-eol|images/x/Dockerfile.bare|s/$v/1.26.0/
unparsable-workflow-literal|.github/workflows/a.yml|s/go-version: '$v'/go-version: '1.26.x'/
renamed-default|hacks/runner/install.sh|s/GO_VERSION/GOLANG_VER/g
CASES
  [ "$rc" -eq 0 ] && echo "self-test: ok"
  return "$rc"
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi
root=${1:-$(cd "$HERE/../.." && pwd)}
if check_sites "$root"; then
  echo "go version literals match go.mod ($(awk '$1=="go"{print $2;exit}' "$root/go.mod"))"
else
  echo "Go version literals above differ from go.mod; update them with the go directive (#4266)" >&2
  exit 1
fi
