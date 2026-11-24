#!/bin/sh
# Usage: start-worker.sh <queue> [concurrency]
set -e
QUEUE="${1:-analysis}"
CONCURRENCY="${2:-${CELERY_CONCURRENCY:-2}}"
exec celery -A config worker \
    --queues "$QUEUE" \
    --concurrency "$CONCURRENCY" \
    --hostname "${QUEUE}@%h" \
    --loglevel "${CELERY_LOGLEVEL:-info}" \
    --max-tasks-per-child 20
