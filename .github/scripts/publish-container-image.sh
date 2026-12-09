#!/usr/bin/env bash
set -euo pipefail

: "${MODULE:?Missing MODULE}"
: "${GITHUB_SHA:?Missing GITHUB_SHA}"
: "${GITHUB_RUN_ID:?Missing GITHUB_RUN_ID}"
: "${RUNNER_TEMP:?Missing RUNNER_TEMP}"

if [[ "${GITHUB_ACTIONS:-}" != "true" \
   || "${GITHUB_EVENT_NAME:-}" != "push" \
   || "${GITHUB_REPOSITORY:-}" != "ngothoaidev/yas" \
   || "${GITHUB_REF_PROTECTED:-}" != "true" ]]
then
  echo "::error::Unauthorized publishing context"
  exit 1
fi

case "$GITHUB_REF" in
  refs/heads/main|refs/heads/develop)
    ;;
  *)
    echo "::error::Unauthorized release branch"
    exit 1
    ;;
esac

ARTIFACT="$RUNNER_TEMP/container-image"
METADATA="$ARTIFACT/metadata.json"

test -s "$METADATA"

jq -e \
  --arg module "$MODULE" \
  --arg commit "$GITHUB_SHA" \
  --arg run_id "$GITHUB_RUN_ID" \
  '
    .module == $module
    and .commit == $commit
    and .run_id == $run_id
    and .run_id != "0"
    and .test_fixture == false
  ' "$METADATA" > /dev/null

LOCAL_IMAGE="yas-$MODULE:sha-$GITHUB_SHA"
REPOSITORY="ghcr.io/ngothoaidev/yas-$MODULE"
REMOTE_IMAGE="$REPOSITORY:sha-$GITHUB_SHA"

EXPECTED_CONFIG=$(jq -er '.config_digest' "$METADATA")

[[ "$EXPECTED_CONFIG" =~ ^sha256:[0-9a-f]{64}$ ]]

docker image inspect "$LOCAL_IMAGE" > /dev/null

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

resolve_registry_config() {
  local ref="$1"
  local raw="$TEMP_DIR/manifest.json"
  local child

  docker buildx imagetools inspect "$ref" --raw > "$raw"

  if jq -e 'has("manifests")' "$raw" > /dev/null
  then
    child=$(jq -er '
      [
        .manifests[]
        | select(
            .platform.os == "linux"
            and .platform.architecture == "amd64"
          )
      ]
      | if length == 1
        then .[0].digest
        else error("Unexpected runtime manifest count")
        end
    ' "$raw")

    [[ "$child" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1

    docker buildx imagetools inspect \
      "$REPOSITORY@$child" \
      --raw > "$raw"
  fi

  jq -er '.config.digest' "$raw"
}

echo "=== GHCR PUBLISHING ==="
echo "Module: $MODULE"
echo "Commit: $GITHUB_SHA"
echo "Target: $REMOTE_IMAGE"

if docker buildx imagetools inspect "$REMOTE_IMAGE" \
  > "$TEMP_DIR/inspect.log" \
  2> "$TEMP_DIR/inspect-error.log"
then
  EXISTING_CONFIG=$(resolve_registry_config "$REMOTE_IMAGE")

  if [[ "$EXISTING_CONFIG" != "$EXPECTED_CONFIG" ]]
  then
    echo "::error::Existing commit tag points to a different image"
    exit 1
  fi

  STATUS="already-present"
  echo "Matching image already exists; skipping push"

else
  if ! grep -Eiq \
    'manifest unknown|name unknown|not found' \
    "$TEMP_DIR/inspect-error.log"
  then
    cat "$TEMP_DIR/inspect-error.log" >&2
    echo "::error::Unable to determine registry tag status"
    exit 1
  fi

  if grep -Eiq \
    'unauthorized|denied|forbidden|authentication|401|403|timeout' \
    "$TEMP_DIR/inspect-error.log"
  then
    cat "$TEMP_DIR/inspect-error.log" >&2
    echo "::error::Registry access failed"
    exit 1
  fi

  docker tag "$LOCAL_IMAGE" "$REMOTE_IMAGE"
  docker push "$REMOTE_IMAGE"

  STATUS="published"
fi

REGISTRY_DIGEST=$(
  docker buildx imagetools inspect "$REMOTE_IMAGE" \
    --format '{{json .Manifest}}' \
    | jq -er '.digest'
)

[[ "$REGISTRY_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]

ACTUAL_CONFIG=$(
  resolve_registry_config "$REPOSITORY@$REGISTRY_DIGEST"
)

if [[ "$ACTUAL_CONFIG" != "$EXPECTED_CONFIG" ]]
then
  echo "::error::Published image config digest mismatch"
  exit 1
fi

jq -n \
  --arg module "$MODULE" \
  --arg commit "$GITHUB_SHA" \
  --arg run_id "$GITHUB_RUN_ID" \
  --arg image "$REMOTE_IMAGE" \
  --arg digest "$REGISTRY_DIGEST" \
  --arg config_digest "$ACTUAL_CONFIG" \
  --arg deployment_image "$REPOSITORY@$REGISTRY_DIGEST" \
  --arg status "$STATUS" \
  '{
    schema_version: 1,
    module: $module,
    commit: $commit,
    run_id: $run_id,
    image: $image,
    registry_digest: $digest,
    config_digest: $config_digest,
    deployment_image: $deployment_image,
    status: $status
  }' > "$RUNNER_TEMP/release-metadata.json"

cat "$RUNNER_TEMP/release-metadata.json"

{
  echo "## GHCR Release"
  echo ""
  echo "| Field | Value |"
  echo "|---|---|"
  echo "| Module | $MODULE |"
  echo "| Commit | $GITHUB_SHA |"
  echo "| Image | $REMOTE_IMAGE |"
  echo "| Registry digest | $REGISTRY_DIGEST |"
  echo "| Status | $STATUS |"
  echo "| Runtime config verification | PASS |"
} >> "$GITHUB_STEP_SUMMARY"

echo "GHCR PUBLISHING: PASS"
