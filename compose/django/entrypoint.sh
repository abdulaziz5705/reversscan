#!/bin/sh
# Waits for PostgreSQL to accept connections, then execs the given command.
#
# Local Compose provides the discrete POSTGRES_* vars; Railway (and most PaaS
# hosts) expose a single DATABASE_URL instead. Parse whichever is present —
# when both are set, DATABASE_URL wins, matching settings/base.py.
set -e

python - <<'PY'
import os, sys, time
from urllib.parse import urlparse

import psycopg

url = os.environ.get("DATABASE_URL", "").strip()
if url:
    u = urlparse(url)
    dsn = (
        f"dbname={(u.path or '/').lstrip('/') or 'postgres'} "
        f"user={u.username or ''} password={u.password or ''} "
        f"host={u.hostname or 'localhost'} port={u.port or 5432}"
    )
else:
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
