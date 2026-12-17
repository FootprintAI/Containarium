#!/usr/bin/env bash
# Writes release-only=true|false to $GITHUB_OUTPUT: may this run's heavy jobs
# skip? Called by .github/actions/release-only-diff from a checkout with
# fetch-depth: 2. Tests: release-only-decide_test.sh.
#
# Env: EVENT, REF, BASE_REF, BEFORE, MG_BASE_REF, MG_BASE_SHA, WORKFLOW_REF,
# GITHUB_REPOSITORY, GITHUB_OUTPUT, GH_TOKEN.
#
# True only when ALL of these hold; anything else, including any error while
# deciding, yields false and the full suite runs:
#   1. the event is a PR into main, a single-commit push to main, or a merge
#      queue group for main that is one commit on top of its base;
#   2. release-only-diff.sh says HEAD^1..HEAD is a release cut;
#   3. HEAD^1 has a successful push-to-main run of the calling workflow.
set -uo pipefail

decide() {
  echo "release-only=$1" >>"$GITHUB_OUTPUT"
  echo "release-only=$1: $2"
  [ "$1" = true ] && echo "::notice::Release-only diff on a tested base; heavy jobs skip. $2"
  exit 0
}

case "${EVENT:-}" in
  pull_request) [ "${BASE_REF:-}" = main ] || decide false "PR base is ${BASE_REF:-}, not main" ;;
  push) [ "${REF:-}" = refs/heads/main ] || decide false "push to ${REF:-}" ;;
  merge_group) [ "${MG_BASE_REF:-}" = refs/heads/main ] || decide false "merge group base is ${MG_BASE_REF:-}, not main" ;;
  *) decide false "${EVENT:-unknown} always runs the full suite" ;;
esac

base="$(git rev-parse -q --verify HEAD^1)" || decide false "no parent commit in the checkout"
if [ "$EVENT" = push ] && [ "${BEFORE:-}" != "$base" ]; then
  decide false "the push carries more than one commit"
fi
# A group stacked on other queued PRs has a base that is not HEAD^1, or one
# that never ran on main; either way it runs in full.
if [ "$EVENT" = merge_group ] && [ "${MG_BASE_SHA:-}" != "$base" ]; then
  decide false "the merge group is not a single commit on its base"
fi

verdict="$(scripts/ci/release-only-diff.sh "$base" HEAD)" || decide false "diff check errored"
[ "$verdict" = true ] || decide false "not a release-only diff"

wf="${WORKFLOW_REF%@*}"
wf="${wf##*/}"
n="$(gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/${wf}/runs?head_sha=${base}&event=push&branch=main&status=success&per_page=1" --jq .total_count)" \
  || decide false "could not query ${wf} runs for ${base}"
[ "${n:-0}" -ge 1 ] 2>/dev/null || decide false "${wf} has no successful main run on base ${base}"

decide true "base ${base} already passed ${wf} on main"
