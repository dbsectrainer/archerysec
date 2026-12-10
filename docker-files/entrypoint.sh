#!/bin/sh
# Entrypoint for web, Celery worker and Celery beat containers.
set -eu

ROLE="${1:-web}"
shift 2>/dev/null || true

if [ "${SKIP_MIGRATIONS:-0}" != "1" ]; then
    echo "Applying database migrations"
    python manage.py migrate --noinput
fi

case "$ROLE" in
    web)
        if [ -n "${DJANGO_ADMIN_EMAIL:-}" ] && [ -n "${DJANGO_ADMIN_PASSWORD:-}" ]; then
            python manage.py bootstrap_admin
        fi
        exec gunicorn archerysecurity.wsgi:application \
            --bind "0.0.0.0:${PORT:-8000}" \
            --workers "${GUNICORN_WORKERS:-3}" \
            --threads "${GUNICORN_THREADS:-2}" \
            --timeout "${GUNICORN_TIMEOUT:-120}" \
            --access-logfile - \
            --error-logfile -
        ;;
    worker)
        exec celery -A archerysecurity worker \
            --loglevel="${CELERY_LOG_LEVEL:-INFO}" \
            --concurrency="${CELERY_CONCURRENCY:-2}"
        ;;
    beat)
        exec celery -A archerysecurity beat \
            --loglevel="${CELERY_LOG_LEVEL:-INFO}" \
            --scheduler django_celery_beat.schedulers:DatabaseScheduler
        ;;
    *)
        exec "$@"
        ;;
esac
