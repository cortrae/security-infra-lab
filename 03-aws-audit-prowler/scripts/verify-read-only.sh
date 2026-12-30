#!/usr/bin/env bash
# verify-read-only.sh: checks that the audit user and role have only the intended access
# Usage: AWS_ACCOUNT_ID=<account-id> ./verify-read-only.sh
#   AWS_ACCOUNT_ID      required account ID
#   AUDITOR_PROFILE     IAM user profile (default: auditor)
#   AUDIT_ROLE_PROFILE  role profile with role_arn and external_id (default: audit-role)
#   AUDIT_ROLE_NAME     role name (default: ProwlerAuditRole)
#   VERIFY_OUT          output file (default: prowler-output/verify-read-only.txt)
# Exits 0 if all checks pass, 1 if any check fails, 2 on bad usage,
# 3 if a write or an assumption without the external ID unexpectedly succeeds.

set -uo pipefail
umask 077

if [[ ! ${AWS_ACCOUNT_ID:-} =~ ^[0-9]{12}$ ]]; then
  echo "Usage: AWS_ACCOUNT_ID=<account-id> $0" >&2
  exit 2
fi

AUDITOR=${AUDITOR_PROFILE:-auditor}
ROLE=${AUDIT_ROLE_PROFILE:-audit-role}
ROLE_ARN="arn:aws:iam::$AWS_ACCOUNT_ID:role/${AUDIT_ROLE_NAME:-ProwlerAuditRole}"
OUT=${VERIFY_OUT:-prowler-output/verify-read-only.txt}
export AWS_PAGER=""
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE

mkdir -p "$(dirname "$OUT")" || exit 2
: > "$OUT" || exit 2
TMP=$(mktemp -d) || exit 2
trap 'rm -rf "$TMP"' EXIT
FAIL=0

redact() {
  ACCOUNT="$AWS_ACCOUNT_ID" python3 -c '
import os, re, sys
s = sys.stdin.read()
s = s.replace(os.environ["ACCOUNT"], "<account-id>")
s = re.sub(r"(?<!\d)\d{12}(?!\d)", "<account-id>", s)
s = re.sub(r"[A-Za-z0-9._%+-]+" + chr(64) + r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "<email>", s)
s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", "<ip>", s)
sys.stdout.write(s)
'
}

log() {
  printf '%s\n' "$1" | redact >> "$OUT"
}

# check LABEL EXPECTED MODE aws-arguments...
check() {
  local label="$1" expected="$2" mode="$3"
  shift 3
  local rc result code detail
  aws "$@" > "$TMP/out" 2> "$TMP/err"
  rc=$?

  log "== $label"
  log "\$ aws $*"
  if [ "$rc" -eq 0 ]; then
    result="allowed"
    log "Result: allowed"
    case "$mode" in
      identity|users|buckets)
        detail=$(python3 - "$mode" "$TMP/out" <<'PY'
import json, sys
mode, path = sys.argv[1:]
with open(path) as f:
    d = json.load(f)
if mode == "identity":
    print(d["Arn"])
elif mode == "users":
    print("IAM users: " + ", ".join(u["UserName"] for u in d.get("Users", [])))
elif mode == "buckets":
    print("S3 buckets returned: %d" % len(d.get("Buckets", [])))
PY
)
        log "Details: $detail"
        ;;
    esac
  else
    code=$(sed -n 's/.*An error occurred (\([^)]*\)).*/\1/p' "$TMP/err" | head -n 1)
    case "$code" in
      AccessDenied*|UnauthorizedOperation*) result="AccessDenied" ;;
      "") result="Error" ;;
      *) result="$code" ;;
    esac
    log "Result: $result"
    detail=$(grep 'An error occurred' "$TMP/err" | tail -n 1 || true)
    [ -n "$detail" ] || detail=$(tail -n 1 "$TMP/err")
    log "Details: $detail"
  fi

  if [ "$result" = "$expected" ]; then
    log "Expected: $expected -> PASS"
  else
    log "Expected: $expected -> FAIL"
    FAIL=1
  fi
  log ""

  if [ "$rc" -eq 0 ] && [ "$mode" = "negative" ]; then
    log "STOPPED: an operation that should have been denied succeeded. Review the resource or configuration before continuing."
    cat "$OUT"
    exit 3
  fi
}

check "Auditor user identity" allowed identity \
  sts get-caller-identity --profile "$AUDITOR" --output json
check "Auditor user reading IAM directly" AccessDenied none \
  iam list-users --profile "$AUDITOR" --output json
check "Audit role assumed with external ID" allowed identity \
  sts get-caller-identity --profile "$ROLE" --output json
check "Audit role reading IAM" allowed users \
  iam list-users --profile "$ROLE" --output json
check "Audit role listing S3 buckets" allowed buckets \
  s3api list-buckets --profile "$ROLE" --output json
check "Audit role creating an IAM user" AccessDenied negative \
  iam create-user --user-name lab-should-fail --profile "$ROLE" --output json

BUCKET="lab-should-fail-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
check "Audit role creating an S3 bucket" AccessDenied negative \
  s3api create-bucket --bucket "$BUCKET" --region us-east-2 \
  --create-bucket-configuration LocationConstraint=us-east-2 --profile "$ROLE" --output json

check "Assume audit role without external ID" AccessDenied negative \
  sts assume-role --role-arn "$ROLE_ARN" --role-session-name no-external-id \
  --profile "$AUDITOR" --output json

if [ "$FAIL" -eq 0 ]; then
  log "Verification complete: ALL CHECKS PASSED"
else
  log "Verification complete: SOME CHECKS FAILED"
fi
cat "$OUT"
exit "$FAIL"
