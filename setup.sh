#!/usr/bin/env bash
# ArcherySec development setup.
#
# Production deployments should use docker compose (see docs/quickstart.md).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3.12}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "[ERROR] Python 3.12 is required but '$PYTHON_BIN' was not found." >&2
    exit 1
fi
PY_VERSION="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
if [ "$PY_VERSION" != "3.12" ]; then
    echo "[ERROR] ArcherySec requires Python 3.12; found $PY_VERSION." >&2
    exit 1
fi

if ! command -v uv >/dev/null 2>&1; then
    echo "[ERROR] uv is required. Install it with:" >&2
    echo "  curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
    echo "then re-run ./setup.sh" >&2
    exit 1
fi

if [ ! -f .env ]; then
    cp .env.example .env
    echo "[WARN] Created .env from .env.example. Edit it and set strong values,"
    echo "       especially DJANGO_SECRET_KEY, DB_PASSWORD and admin credentials."
fi

# Load local .env for interactive development only.
set -a
# shellcheck disable=SC1091
. ./.env
set +a

echo "[INSTALL] Syncing locked dependencies"
uv sync --frozen --extra dev

if [ -z "${ARCHERYSEC_SECRETS_KEY:-}" ]; then
    echo "[INSTALL] Generating a credential encryption key"
    SECRETS_KEY="$(uv run python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
    printf '\nARCHERYSEC_SECRETS_KEY=%s\n' "$SECRETS_KEY" >> .env
    export ARCHERYSEC_SECRETS_KEY="$SECRETS_KEY"
fi

export DJANGO_SETTINGS_MODULE="${DJANGO_SETTINGS_MODULE:-archerysecurity.settings.base}"

echo "[INSTALL] Applying migrations"
uv run python manage.py migrate --noinput

echo "[INSTALL] Loading default roles and organization (idempotent)"
uv run python manage.py loaddata fixtures/default_user_roles.json 2>/dev/null || true
uv run python manage.py loaddata fixtures/default_organization.json 2>/dev/null || true

if [ -n "${DJANGO_ADMIN_EMAIL:-}" ] && [ -n "${DJANGO_ADMIN_PASSWORD:-}" ]; then
    uv run python manage.py bootstrap_admin
fi

cat <<'EOF'

[OK] Installation complete.

Development server:
  uv run python manage.py runserver

Tests:
  DJANGO_SETTINGS_MODULE=archerysecurity.settings.test uv run python manage.py test

Production:
  cp .env.example .env   # then edit it
  docker compose up --build
EOF
