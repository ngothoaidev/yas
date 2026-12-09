
#!/usr/bin/env bash

set -euo pipefail

MAX_ATTEMPTS=4
BASE_DELAY=15

LOG_FILE=$(mktemp)
trap 'rm -f "$LOG_FILE"' EXIT

for ((attempt=1; attempt<=MAX_ATTEMPTS; attempt++)); do

    echo "========================================"
    echo "Maven attempt $attempt/$MAX_ATTEMPTS"
    echo "========================================"

    args=("$@")

    if (( attempt > 1 )); then
        args=(-U "${args[@]}")
    fi

    if mvn "${args[@]}" 2>&1 | tee "$LOG_FILE"; then
        echo "Maven build completed successfully."
        exit 0
    else
        EXIT_CODE=$?
    fi

    if grep -Ei 'Could not transfer artifact|Could not transfer metadata' "$LOG_FILE" \
        | grep -Eq 'status code: 429|429 Too Many Requests'; then

        if (( attempt == MAX_ATTEMPTS )); then
            echo "::error::Maven Central rate limit persists after $MAX_ATTEMPTS attempts."
            exit "$EXIT_CODE"
        fi

        DELAY=$((BASE_DELAY * (2 ** (attempt - 1))))
        JITTER=$((RANDOM % 10))
        WAIT_TIME=$((DELAY + JITTER))

        echo "::warning::HTTP 429 detected. Retrying in ${WAIT_TIME}s."

        sleep "$WAIT_TIME"

    else
        echo "::error::Non-retryable Maven build failure."
        exit "$EXIT_CODE"
    fi

done
