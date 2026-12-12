#!/bin/sh
set -e
python manage.py migrate --noinput
python manage.py collectstatic --noinput --clear
# Railway (and most PaaS hosts) inject $PORT; local Compose has none and we
# default to 8000, which is what docker-compose publishes.
# EAGER-mode deployments run the whole scan inside the request, which can take
# several minutes on a 10-20 MB APK. The timeout is generous so those requests
# don't get killed; a proper worker setup can drop it back to 120.
exec gunicorn config.wsgi:application \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-2}" \
    --timeout "${GUNICORN_TIMEOUT:-600}" \
    --access-logfile - --error-logfile -
