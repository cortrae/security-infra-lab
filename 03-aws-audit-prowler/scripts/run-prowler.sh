#!/usr/bin/env bash
# run-prowler.sh: CIS 4.0 scan with Prowler using the read-only audit role
# Usage: ./run-prowler.sh
#   AUDIT_ROLE_PROFILE  role profile used for the scan (default: audit-role)
#   OUT_DIR             report directory (default: prowler-output)
#   OUT_NAME            report filename prefix (default: prowler-cis-<date>)
# Prowler resolves the role profile and scans with short-lived STS credentials.

set -euo pipefail
umask 077

PROFILE=${AUDIT_ROLE_PROFILE:-audit-role}
OUT=${OUT_DIR:-prowler-output}
NAME=${OUT_NAME:-prowler-cis-$(date +%F)}

unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE
export AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-us-east-2}

mkdir -p "$OUT"
LOG_TMP=$(mktemp -d)
trap 'rm -rf "$LOG_TMP"' EXIT

prowler aws \
  --profile "$PROFILE" \
  --compliance cis_4.0_aws \
  --filter-region us-east-1 us-east-2 \
  --output-formats csv html json-ocsf \
  --output-directory "$OUT" \
  --output-filename "$NAME" \
  --no-banner --ignore-exit-code-3 \
  --log-file "$LOG_TMP/prowler.log"
