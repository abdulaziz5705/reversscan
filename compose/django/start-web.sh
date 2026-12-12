#!/bin/sh
set -e
python manage.py migrate --noinput
python manage.py collectstatic --noinput --clear
# Railway (and most PaaS hosts) inject $PORT; local Compose has none and we
# default to 8000, which is what docker-compose publishes.
exec gunicorn config.wsgi:application \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-3}" \
    --timeout 120 \
    --access-logfile - --error-logfile -
