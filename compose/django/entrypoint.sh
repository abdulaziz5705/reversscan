#!/bin/sh
# Waits for PostgreSQL to accept connections, then execs the given command.
# Compose healthchecks cover the normal case; this guards restarts and CI.
set -e

python - <<'PY'
import os, sys, time
import psycopg

dsn = (
    f"dbname={os.environ.get('POSTGRES_DB','apkaudit')} "
    f"user={os.environ.get('POSTGRES_USER','apkaudit')} "
    f"password={os.environ.get('POSTGRES_PASSWORD','')} "
    f"host={os.environ.get('POSTGRES_HOST','postgres')} "
    f"port={os.environ.get('POSTGRES_PORT','5432')}"
)
for attempt in range(60):
    try:
        psycopg.connect(dsn, connect_timeout=2).close()
        break
    except Exception as exc:  # noqa: BLE001
        print(f"postgres not ready ({exc.__class__.__name__}), retry {attempt+1}/60", flush=True)
        time.sleep(1)
else:
    sys.exit("PostgreSQL never became available")
PY

exec "$@"
