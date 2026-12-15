#!/usr/bin/env bash
#
# guardrail-data-e2e.sh — end-to-end lane for the data guardrail
# (docs/architecture/guardrail.md): scan, apply, verify, and every way
# verify and apply must refuse.
#
# The lane runs the real `containarium` CLI against a fixture engine
# (test/e2e/guardrail/fixtureengine), which flags only the literal markers
# in test/e2e/guardrail/testdata/marks.json. No detection engine ships in
# this repository, and the lane does not claim any detection quality: it
# proves the mechanism. Redaction is applied to the fixture's markers, the
# gate re-scans, the attestation is signed and verified, and a copy that is
# tampered with, re-signed by another key, edited after signing, attested
# under a weaker policy, or produced by an engine that cannot cover a kind
# is refused.
#
# Every check is a positive or negative assertion on the CLI's exit status,
# the reason it printed, or the bytes it wrote. A check that cannot fail is
# not a check, so the lane also verifies that the literal markers never reach
# the redacted output, the vault's secrets, the logs, or the scan report.
#
# Needs: go (module cache or network), jq, python3, bash 4+. No Incus, no
# root, no server. Set GR_E2E_WORK to keep the work directory at a fixed
# path (CI uploads it when the lane fails); otherwise a temp directory is
# used and removed on success.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${GR_E2E_WORK:-}" ]]; then
  WORK="$GR_E2E_WORK"
  mkdir -p "$WORK"
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/gr-e2e.XXXXXX")"
fi
MARKS="$ROOT/test/e2e/guardrail/testdata/marks.json"
PIDS=()
PASS=0
FAIL=0

cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  if [[ $FAIL -eq 0 ]]; then
    rm -rf "$WORK"
  else
    echo "logs kept at $WORK"
  fi
}
trap cleanup EXIT

ok()  { PASS=$((PASS + 1)); echo "PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL  $*"; }
# die keeps the work directory (FAIL > 0 tells cleanup to keep it), so the
# log named in the message is still there to read.
die() { FAIL=$((FAIL + 1)); echo "FATAL $*" >&2; exit 1; }

# check LABEL STATUS: STATUS 0 passes, anything else fails.
check() {
  local label="$1" status="$2"
  if [[ "$status" -eq 0 ]]; then ok "$label"; else bad "$label"; fi
}

# run LOG-NAME CMD...: run CMD with stdout+stderr in logs/LOG-NAME.log and
# leave its exit status in RC.
run() {
  local name="$1"
  shift
  "$@" >"$WORK/logs/$name.log" 2>&1
  RC=$?
}

# start_engine NAME CMD...: start a background engine on a unix socket and
# wait until it accepts connections. Fails at once if the engine exits.
start_engine() {
  local name="$1"
  shift
  local sock="$WORK/s/$name.sock"
  "$@" --listen "unix://$sock" >"$WORK/logs/engine-$name.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  for _ in $(seq 100); do
    [[ -S "$sock" ]] && return 0
    kill -0 "$pid" 2>/dev/null || die "engine $name exited before opening $sock; see $WORK/logs/engine-$name.log"
    sleep 0.1
  done
  die "engine $name did not open $sock; see $WORK/logs/engine-$name.log"
}

# Isolate the CLI from any login, server or environment on this machine.
unset CONTAINARIUM_SERVER CONTAINARIUM_CERTS_DIR CONTAINARIUM_TOKEN CONTAINARIUM_INSECURE CONTAINARIUM_HTTP
export HOME="$WORK/home"
mkdir -p "$HOME" "$WORK/bin" "$WORK/logs" "$WORK/s" "$WORK/data"
CLI="$WORK/bin/containarium"

echo "==> building the CLI and the fixture engine"
(
  cd "$ROOT" &&
    CGO_ENABLED=0 go build -tags containarium_client -o "$CLI" ./cmd/containarium &&
    CGO_ENABLED=0 go build -o "$WORK/bin/fixtureengine" ./test/e2e/guardrail/fixtureengine
) || die "build failed"
FIXTURE="$WORK/bin/fixtureengine"

# Literal markers the lane must never see in any output. Kept in order:
# [0] PII name, [1] PII phone, [2] secret token.
mapfile -t LITERALS < <(jq -r '.[].literal' "$MARKS")
[[ ${#LITERALS[@]} -eq 3 ]] || die "want 3 literals in $MARKS, got ${#LITERALS[@]}"

# --- Fixture data -----------------------------------------------------------
# Expected findings: note.txt holds PII name, PII phone, secret token;
# cjk.txt holds the PII name after four CJK characters and a space, so its
# start offset is 5 code points (13 bytes). Total: 4 findings, 3 PII, 1 secret.
IN="$WORK/data/export"
mkdir -p "$IN/sub"
{
  printf 'Name %s call %s\n' "${LITERALS[0]}" "${LITERALS[1]}"
  printf 'token %s\n' "${LITERALS[2]}"
} >"$IN/note.txt"
printf '\xe4\xb8\xad\xe6\x96\x87\xe5\xad\x97\xe7\xac\xa6 %s\n' "${LITERALS[0]}" >"$IN/cjk.txt"
printf 'release notes, nothing personal\n' >"$IN/sub/clean.txt"
CJK_START_CP=5

# Policy that redacts PII and explicitly allows secrets: the attestation
# must then record PII as the only kind scanned.
cat >"$WORK/data/pii-only-policy.json" <<'EOF'
{"rules":[
  {"kind":"GUARDRAIL_KIND_PII","action":"GUARDRAIL_ACTION_REDACT"},
  {"kind":"GUARDRAIL_KIND_SECRET","action":"GUARDRAIL_ACTION_ALLOW"}
]}
EOF

echo "==> keys"
run keygen-tenant "$CLI" guardrail keygen --out "$WORK/data/tenant"
check "keygen writes the tenant key pair" $RC
run keygen-other "$CLI" guardrail keygen --out "$WORK/data/other"
check "keygen writes a second, unrelated key pair" $RC

echo "==> engines"
start_engine full "$FIXTURE" --marks "$MARKS"
start_engine pii-only "$FIXTURE" --marks "$MARKS" --kinds pii
start_engine gap "$FIXTURE" --marks "$MARKS" --gap-all
start_engine mock "$CLI" guardrail engine serve --mock
FULL="unix://$WORK/s/full.sock"
PII_ONLY="unix://$WORK/s/pii-only.sock"
GAP="unix://$WORK/s/gap.sock"
MOCK="unix://$WORK/s/mock.sock"

echo "==> scan"
run scan-no-engine "$CLI" guardrail scan "$IN"
[[ $RC -ne 0 ]] && grep -q "not configured" "$WORK/logs/scan-no-engine.log"
check "scan without an engine is refused as not configured" $?

run scan-json "$CLI" guardrail scan "$IN" --engine "$FULL" --json
check "scan with the fixture engine exits 0" $RC
[[ "$(jq '.findings | length' "$WORK/logs/scan-json.log" 2>/dev/null)" == "4" ]]
check "scan reports the four markers" $?
[[ "$(jq -r '.findings[] | select(.unitId=="cjk.txt") | .start' "$WORK/logs/scan-json.log" 2>/dev/null)" == "$CJK_START_CP" ]]
check "a marker after multi-byte text is reported at its code-point offset" $?
for lit in "${LITERALS[@]}"; do
  ! grep -qF "$lit" "$WORK/logs/scan-json.log"
  check "scan report never prints the flagged text (${lit})" $?
done

echo "==> apply under the default policy"
OUT="$WORK/data/clean"
run apply-default "$CLI" guardrail apply "$IN" --out "$OUT" --engine "$FULL" --sign-key "$WORK/data/tenant.key"
check "apply exits 0 with a PASS re-scan" $RC
ATT="$WORK/data/clean.attestation.json"
check "apply writes the attestation beside --out" "$(test -f "$ATT"; echo $?)"
check "attestation verdict is PASS" "$(jq -e '.verdict == "GUARDRAIL_VERDICT_PASS"' "$ATT" >/dev/null; echo $?)"
check "attestation records PII and SECRET as scanned" \
  "$(jq -e '(.kindsScanned | sort) == ["GUARDRAIL_KIND_PII","GUARDRAIL_KIND_SECRET"]' "$ATT" >/dev/null; echo $?)"
check "attestation counts three PII and one SECRET finding" \
  "$(jq -e '([.found[] | {(.kind): (.findings|tonumber)}] | add) == {"GUARDRAIL_KIND_PII":3,"GUARDRAIL_KIND_SECRET":1}' "$ATT" >/dev/null; echo $?)"
for lit in "${LITERALS[@]}"; do
  ! grep -rqF "$lit" "$OUT"
  check "redacted output holds no marker (${lit})" $?
done
check "redaction left a placeholder token" "$(grep -rq '\[\[FIXTURE_NAME:' "$OUT"; echo $?)"
check "vault is written beside --out" "$(test -f "$OUT.vault.json"; echo $?)"
[[ -z "$(find "$OUT" \( -name '*vault*' -o -name '*.key' -o -name '*attestation*' \))" ]]
check "vault, key and attestation are not inside --out" $?
check "vault holds the PII originals (the only way back)" \
  "$(grep -qF "${LITERALS[0]}" "$OUT.vault.json"; echo $?)"
! grep -qF "${LITERALS[2]}" "$OUT.vault.json"
check "secrets are redacted but never vaulted" $?

echo "==> verify"
run verify-pass "$CLI" guardrail verify "$OUT" --attestation "$ATT" --public-key "$WORK/data/tenant.pub" \
  --require-kind pii,secret
check "verify of the untouched output with the owner's key exits 0" $RC

TAMPER="$WORK/data/tampered"
cp -r "$OUT" "$TAMPER"
check "tamper copy is made" $?
echo "an extra line added after attestation" >>"$TAMPER/note.txt"
run verify-tampered "$CLI" guardrail verify "$TAMPER" --attestation "$ATT" --public-key "$WORK/data/tenant.pub"
[[ $RC -ne 0 ]] && grep -q "does not match attested" "$WORK/logs/verify-tampered.log"
check "verify refuses output changed after attestation, for that reason" $?

run verify-wrong-key "$CLI" guardrail verify "$OUT" --attestation "$ATT" --public-key "$WORK/data/other.pub"
[[ $RC -ne 0 ]] && grep -q "not by the key supplied" "$WORK/logs/verify-wrong-key.log"
check "verify refuses an attestation checked against another key, for that reason" $?

# Forgeries: the signature must cover the verdict and the kinds scanned, not
# only the key id and the digest. Each edit below keeps the correct key id
# and digest, so only the signature can refuse it.
GAP_OUT="$WORK/data/gap"
run apply-gap "$CLI" guardrail apply "$IN" --out "$GAP_OUT" --engine "$GAP" --sign-key "$WORK/data/tenant.key"
[[ $RC -ne 0 ]]
check "apply fails when the engine reports coverage gaps" $?
check "the gap attestation is recorded as FAIL" \
  "$(jq -e '.verdict == "GUARDRAIL_VERDICT_FAIL"' "$GAP_OUT.attestation.json" >/dev/null; echo $?)"

jq '.verdict = "GUARDRAIL_VERDICT_PASS"' "$GAP_OUT.attestation.json" >"$WORK/data/forged-pass.json"
run verify-forged-pass "$CLI" guardrail verify "$GAP_OUT" --attestation "$WORK/data/forged-pass.json" \
  --public-key "$WORK/data/tenant.pub"
[[ $RC -ne 0 ]] && grep -q "signature does not verify" "$WORK/logs/verify-forged-pass.log"
check "a FAIL attestation edited to PASS is refused by its signature" $?

run verify-gap "$CLI" guardrail verify "$GAP_OUT" --attestation "$GAP_OUT.attestation.json" \
  --public-key "$WORK/data/tenant.pub"
[[ $RC -ne 0 ]]
check "verify refuses the FAIL attestation as recorded" $?

echo "==> a weaker policy is recorded, and a consumer can refuse it"
PII_OUT="$WORK/data/pii"
run apply-pii-only "$CLI" guardrail apply "$IN" --out "$PII_OUT" --engine "$PII_ONLY" \
  --sign-key "$WORK/data/tenant.key" --policy "$WORK/data/pii-only-policy.json"
check "apply under the PII-only policy exits 0" $RC
PII_ATT="$WORK/data/pii.attestation.json"
check "PII-only attestation records only PII as scanned" \
  "$(jq -e '.kindsScanned == ["GUARDRAIL_KIND_PII"]' "$PII_ATT" >/dev/null; echo $?)"
run verify-require-pii "$CLI" guardrail verify "$PII_OUT" --attestation "$PII_ATT" \
  --public-key "$WORK/data/tenant.pub" --require-kind pii
check "a consumer that needs only PII accepts it" $RC
run verify-require-secret "$CLI" guardrail verify "$PII_OUT" --attestation "$PII_ATT" \
  --public-key "$WORK/data/tenant.pub" --require-kind pii,secret
[[ $RC -ne 0 ]] && grep -q "does not cover kind" "$WORK/logs/verify-require-secret.log"
check "a consumer that needs SECRET refuses it by name" $?

# Widen the PII-only attestation's kinds_scanned by hand, keeping the key id
# and digest: the signature must refuse it, so a consumer cannot be told a
# kind was covered when it was not.
jq '.kindsScanned += ["GUARDRAIL_KIND_SECRET"]' "$PII_ATT" >"$WORK/data/forged-kinds.json"
run verify-forged-kinds "$CLI" guardrail verify "$PII_OUT" --attestation "$WORK/data/forged-kinds.json" \
  --public-key "$WORK/data/tenant.pub" --require-kind pii,secret
[[ $RC -ne 0 ]] && grep -q "signature does not verify" "$WORK/logs/verify-forged-kinds.log"
check "widening kinds_scanned by hand is refused by the signature" $?

echo "==> refusals that must write nothing"
NOKIND_OUT="$WORK/data/unsupported"
run apply-unsupported-kind "$CLI" guardrail apply "$IN" --out "$NOKIND_OUT" --engine "$PII_ONLY" \
  --sign-key "$WORK/data/tenant.key"
[[ $RC -ne 0 ]] && grep -q "does not support kind" "$WORK/logs/apply-unsupported-kind.log"
check "an engine that cannot scan a policy kind fails the run, for that reason" $?
check "the failed run wrote no output directory" "$(test ! -e "$NOKIND_OUT"; echo $?)"
check "the failed run wrote no attestation, vault or key" \
  "$(compgen -G "$NOKIND_OUT*" >/dev/null; [[ $? -ne 0 ]]; echo $?)"

MOCK_OUT="$WORK/data/mock"
run apply-mock "$CLI" guardrail apply "$IN" --out "$MOCK_OUT" --engine "$MOCK" --sign-key "$WORK/data/tenant.key"
[[ $RC -ne 0 ]] && grep -q "test mock" "$WORK/logs/apply-mock.log"
check "apply refuses the mock engine's answer, for that reason" $?
check "the mock refusal wrote no output directory" "$(test ! -e "$MOCK_OUT"; echo $?)"
check "the mock refusal wrote no attestation, vault or key" \
  "$(compgen -G "$MOCK_OUT*" >/dev/null; [[ $? -ne 0 ]]; echo $?)"

echo "==> nothing sensitive reached a log"
for lit in "${LITERALS[@]}"; do
  ! grep -rqF "$lit" "$WORK/logs"
  check "no CLI log carries the marker (${lit})" $?
done

echo
echo "guardrail data e2e: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
