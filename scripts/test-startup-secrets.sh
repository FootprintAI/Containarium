#!/usr/bin/env bash
# Startup-script secret handling:
#  1. terraform test: the three secret values are not handed to the templates
#     unless secrets_in_startup_script = true. A whole-module plan with a
#     mocked provider also pins the scopes on the sentinel instance.
#  2. Shell sandbox: the secret-handling blocks of the real startup scripts,
#     run against a throwaway directory, never delete or clobber an existing
#     secret file when the template value is empty.
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
terraform_bin="${TERRAFORM:-terraform}"
module="$repo_root/terraform/modules/containarium"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# --- 1. terraform locals ---------------------------------------------------
tf="$work/tf"
mkdir -p "$tf"
cp "$module/variables.tf" "$module/startup-secrets.tf" "$tf/"
cp "$module/tests/startup-secrets.tftest.hcl" "$tf/"
"$terraform_bin" -chdir="$tf" init -backend=false -input=false >/dev/null
"$terraform_bin" -chdir="$tf" validate
"$terraform_bin" -chdir="$tf" test -no-color

# --- sentinel instance wiring (whole module, mocked provider) --------------
# Needs Terraform >= 1.7 for mock_provider.
whole="$work/module"
mkdir -p "$whole/tests"
cp "$module"/*.tf "$whole/"
cp -R "$module/scripts" "$whole/scripts"
cp "$module/tests/sentinel-scopes.tftest.hcl" "$whole/tests/"
"$terraform_bin" -chdir="$whole" init -backend=false -input=false >/dev/null
"$terraform_bin" -chdir="$whole" test -no-color

# --- 2. rendered shell blocks ----------------------------------------------
set +e
fail=0
check() { # description, condition-exit-status
  if [ "$2" -eq 0 ]; then echo "ok   - $1"; else echo "FAIL - $1"; fail=1; fi
}

# run_case sets SB (sandbox dir) and is called directly, not in a command
# substitution, so its failures reach the parent shell.
# render <script> <start-regex> <end-regex> <jwt> <auth> <admin> <sandbox>
# Extracts the block between the two marker lines, substitutes the template
# variables and points /etc/containarium at the sandbox.
render() {
  local script="$1" start="$2" end="$3" jwt="$4" auth="$5" admin="$6" sb="$7"
  awk -v s="$start" -v e="$end" '$0 ~ s {on=1} $0 ~ e {on=0} on' "$script" |
    sed -e "s|\${jwt_secret}|$jwt|g" \
        -e "s|\${sentinel_auth_secret}|$auth|g" \
        -e "s|\${sentinel_admin_secret}|$admin|g" \
        -e "s|/etc/containarium|$sb|g"
}

run_case() { # name script start end jwt auth admin  (env.secrets seeded with KEEP lines)
  local name="$1" script="$2" start="$3" end="$4" jwt="$5" auth="$6" admin="$7"
  local sb="$work/$name"
  mkdir -p "$sb"
  printf 'CONTAINARIUM_SENTINEL_AUTH_SECRET=existing-do-not-use\nOTHER_KEY=keep-me\n' >"$sb/env.secrets"
  printf 'existing-jwt-do-not-use\n' >"$sb/jwt.secret"
  render "$script" "$start" "$end" "$jwt" "$auth" "$admin" "$sb" >"$work/$name.sh"
  SB="$sb"
  bash "$work/$name.sh" >"$work/$name.log" 2>&1 || { echo "FAIL - $name: block exited nonzero:"; cat "$work/$name.log"; fail=1; }
}

spot="$module/scripts/startup-spot.sh"
sentinel="$module/scripts/startup-sentinel.sh"
spot_start='^# Configure JWT secret for REST API'
spot_end='^# Phase 0.5: tell the daemon'
sent_start='^SENTINEL_AUTH_SECRET='
sent_end='^# Peer-CA private key'

for which in spot sentinel; do
  if [ "$which" = spot ]; then script=$spot s=$spot_start e=$spot_end; else script=$sentinel s=$sent_start e=$sent_end; fi

  run_case "$which-empty" "$script" "$s" "$e" "" "" ""; sb="$SB"
  [ -f "$sb/env.secrets" ]; check "$which: empty value keeps existing env.secrets" $?
  grep -q '^OTHER_KEY=keep-me$' "$sb/env.secrets" && grep -q '^CONTAINARIUM_SENTINEL_AUTH_SECRET=existing-do-not-use$' "$sb/env.secrets"; check "$which: empty value leaves env.secrets content unchanged" $?
  grep -q kept "$work/$which-empty.log"; check "$which: log says the file is kept" $?
  if [ "$which" = spot ]; then
    grep -qx 'existing-jwt-do-not-use' "$sb/jwt.secret"; check "spot: empty jwt keeps existing jwt.secret" $?
  fi

  # Absent file + empty value: warn, do not create a file.
  sb="$work/$which-absent"; mkdir -p "$sb"
  render "$script" "$s" "$e" "" "" "" "$sb" >"$work/$which-absent.sh"
  bash "$work/$which-absent.sh" >"$work/$which-absent.log" 2>&1 || true
  [ ! -e "$sb/env.secrets" ] && grep -q '⚠' "$work/$which-absent.log"; check "$which: absent file + empty value warns and creates nothing" $?
  if [ "$which" = spot ]; then
    [ -s "$sb/jwt.secret" ]; check "spot: absent jwt.secret is generated" $?
  fi

  # Non-empty value is written and other keys survive.
  run_case "$which-set" "$script" "$s" "$e" "" "test-secret-do-not-use-new" ""; sb="$SB"
  grep -q '^CONTAINARIUM_SENTINEL_AUTH_SECRET=test-secret-do-not-use-new$' "$sb/env.secrets" && grep -q '^OTHER_KEY=keep-me$' "$sb/env.secrets" && [ "$(grep -c '^CONTAINARIUM_SENTINEL_AUTH_SECRET=' "$sb/env.secrets")" = 1 ]; check "$which: a provided value replaces only its own line" $?
  mode=$(stat -c %a "$sb/env.secrets" 2>/dev/null) || mode=$(stat -f %Lp "$sb/env.secrets" 2>/dev/null) || mode=unknown
  [ "$mode" = 600 ]; check "$which: env.secrets is 0600" $?
done

exit "$fail"
