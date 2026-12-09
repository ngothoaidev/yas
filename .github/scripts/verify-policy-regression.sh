#!/usr/bin/env bash
set -euo pipefail

POLICY=".github/config/security-policy.json"
CHECKER=".github/scripts/check-security-policy-diff.py"

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

BASELINE_SHA="7852798536d022822a55a391b090f5b079130aac"

case "$EVENT_NAME" in
  pull_request)
    BASE="$PR_BASE"
    ;;

  push)
    if [[ -z "$PUSH_BEFORE" || "$PUSH_BEFORE" =~ ^0+$ ]]; then
      BASE="origin/develop"
    else
      BASE="$PUSH_BEFORE"
    fi
    ;;

  workflow_dispatch)
    BASE="origin/develop"
    ;;

  *)
    echo "::error::Unsupported event: $EVENT_NAME"
    exit 2
    ;;
esac

BASE=$(git rev-parse --verify "${BASE}^{commit}")

test -s "$POLICY"

git show "$BASELINE_SHA:$POLICY" \
  > "$TEMP_DIR/bootstrap-policy.json"

echo "=== PINNED BASELINE CHECK ==="

python3 "$CHECKER" \
  --before "$TEMP_DIR/bootstrap-policy.json" \
  --after "$POLICY"

echo "Comparison base: $BASE"

if git cat-file -e "$BASE:$POLICY" 2>/dev/null; then
  git show "$BASE:$POLICY" > "$TEMP_DIR/previous-policy.json"
else
  echo "Base predates security policy; using bootstrap baseline"

  cp "$TEMP_DIR/bootstrap-policy.json" \
    "$TEMP_DIR/previous-policy.json"
fi

echo "=== EVENT BASELINE CHECK ==="

python3 "$CHECKER" \
  --before "$TEMP_DIR/previous-policy.json" \
  --after "$POLICY"

echo "POLICY VERIFICATION: PASS"
