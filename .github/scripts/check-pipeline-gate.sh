#!/usr/bin/env bash
set -euo pipefail

echo "Change detection: $DETECT_RESULT"
echo "CI Gate:          $CI_RESULT"
echo "Docker Build:     $DOCKER_RESULT"
echo "Snyk Security:    $SNYK_RESULT"
echo "Docker changes:   $HAS_DOCKER"

if [[ "$DETECT_RESULT" != "success" \
  || "$CI_RESULT" != "success" ]]; then
  echo "::error::Required CI jobs failed"
  exit 1
fi

if [[ "$SNYK_RESULT" != "success" ]]; then
  echo "::error::Snyk security gate did not pass"
  exit 1
fi

if [[ "$HAS_DOCKER" == "true" \
  && "$DOCKER_RESULT" == "success" ]]; then
  echo "PIPELINE GATE: PASS"
  exit 0
fi

if [[ "$HAS_DOCKER" == "false" \
  && "$DOCKER_RESULT" == "skipped" ]]; then
  echo "PIPELINE GATE: PASS - No Docker changes"
  exit 0
fi

echo "::error::Docker pipeline validation failed"
exit 1
