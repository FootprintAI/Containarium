#!/usr/bin/env bash
# Offline tests for release-only-decide.sh: a throwaway git repo and a fake gh.
#   scripts/ci/release-only-decide_test.sh
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
fails=0

mkdir -p "$dir/bin" "$dir/repo/scripts/ci" "$dir/repo/pkg/version" "$dir/repo/internal"
cat >"$dir/bin/gh" <<'GH'
#!/usr/bin/env bash
[ "${GH_FAIL:-}" = 1 ] && exit 1
echo "${GH_RUNS:-0}"
GH
chmod +x "$dir/bin/gh"
cp "$here/release-only-diff.sh" "$dir/repo/scripts/ci/"

repo="$dir/repo"
git -C "$repo" init -q
git -C "$repo" config user.email t@example.com
git -C "$repo" config user.name t
printf '# Changelog\n' >"$repo/CHANGELOG.md"
printf 'package internal\n' >"$repo/internal/x.go"
git -C "$repo" add -A && git -C "$repo" commit -qm base
base="$(git -C "$repo" rev-parse HEAD)"
printf -- '- x\n' >>"$repo/CHANGELOG.md"
git -C "$repo" commit -qam release
release="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q --detach "$base"
printf '// y\n' >>"$repo/internal/x.go"
git -C "$repo" commit -qam code
code="$(git -C "$repo" rev-parse HEAD)"

# expect <want> <name> <head> <VAR=value>...
expect() {
  local want="$1" name="$2" head="$3" got
  shift 3
  git -C "$repo" checkout -q --detach "$head"
  : >"$dir/out"
  (cd "$repo" && env PATH="$dir/bin:$PATH" GITHUB_OUTPUT="$dir/out" GITHUB_REPOSITORY=o/r \
    WORKFLOW_REF=o/r/.github/workflows/ci.yml@refs/heads/main "$@" \
    bash "$here/release-only-decide.sh" >/dev/null 2>&1)
  got="$(sed -n 's/^release-only=//p' "$dir/out")"
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want $want, got '$got'"
    fails=$((fails + 1))
  fi
}

pr=(EVENT=pull_request BASE_REF=main)
push=(EVENT=push REF=refs/heads/main "BEFORE=$base")
mg=(EVENT=merge_group MG_BASE_REF=refs/heads/main "MG_BASE_SHA=$base")

expect true  "PR, release cut on a passed base"    "$release" "${pr[@]}" GH_RUNS=1
expect false "PR, base has no successful run"      "$release" "${pr[@]}" GH_RUNS=0
expect false "PR into another branch"              "$release" EVENT=pull_request BASE_REF=feature GH_RUNS=1
expect false "PR, code change"                     "$code"    "${pr[@]}" GH_RUNS=1
expect true  "push, release cut on a passed base"  "$release" "${push[@]}" GH_RUNS=1
expect false "push carrying two commits"           "$release" EVENT=push REF=refs/heads/main BEFORE=0000 GH_RUNS=1
expect true  "queue, release cut on a passed base" "$release" "${mg[@]}" GH_RUNS=1
expect false "queue, base has no successful run"   "$release" "${mg[@]}" GH_RUNS=0
expect false "queue, code change"                  "$code"    "${mg[@]}" GH_RUNS=1
expect false "queue into another branch"           "$release" EVENT=merge_group MG_BASE_REF=refs/heads/x "MG_BASE_SHA=$base" GH_RUNS=1
expect false "queue group is not one commit on its base" "$release" EVENT=merge_group MG_BASE_REF=refs/heads/main MG_BASE_SHA=0000 GH_RUNS=1
expect false "queue, run lookup fails"             "$release" "${mg[@]}" GH_FAIL=1
expect false "scheduled run"                       "$release" EVENT=schedule GH_RUNS=1

[ "$fails" = 0 ] || { echo "$fails case(s) failed" >&2; exit 1; }
echo "all cases passed"
