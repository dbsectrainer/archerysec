# ---- dependency + asset build -------------------------------------------
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

# git is required because two dependencies are pinned to upstream commits.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Copy the uv binary from the official image; works with both the classic and
# BuildKit builders.
COPY --from=ghcr.io/astral-sh/uv:0.7.0 /uv /usr/local/bin/uv

# Resolve dependencies from the lockfile first so application changes do not
# invalidate the dependency layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY . .

# collectstatic needs settings; these build-only values are never shipped.
RUN DJANGO_SETTINGS_MODULE=archerysecurity.settings.production \
    DJANGO_SECRET_KEY=build-only-not-a-runtime-secret \
    DJANGO_ALLOWED_HOSTS=build.invalid \
    .venv/bin/python manage.py collectstatic --noinput --verbosity 0

# ---- runtime -------------------------------------------------------------
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=archerysecurity.settings.production \
    HOME=/tmp \
    PATH="/app/.venv/bin:$PATH"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        libpq5 \
        tini \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 9901 archerysec \
    && useradd --system --uid 9901 --gid archerysec \
        --home-dir /app --shell /usr/sbin/nologin archerysec

WORKDIR /app

COPY --from=builder --chown=archerysec:archerysec /app /app

# The copied tree sits on a root-owned WORKDIR; make the writable runtime
# locations (media, collected static, gunicorn temp home) owned by the app user.
RUN mkdir -p /app/media /app/static /app/nikto_result \
    && chown -R archerysec:archerysec /app \
    && ln -s /app/bin/archerysec /usr/local/bin/archerysec

USER archerysec

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/ || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/app/docker-files/entrypoint.sh"]
CMD ["web"]
