# Getting started

The maintained installation path is Docker Compose. See the
[five-minute quickstart](quickstart.md).

## 1. Prerequisites

- Docker Engine, current release
- Docker Compose v2
- 2 GB RAM minimum (4 GB recommended)
- Ports 8000 (web) and optionally 8025 (Mailhog) available

## 2. Configure

```bash
git clone https://github.com/archerysec/archerysec.git
cd archerysec
cp .env.example .env
```

Edit `.env` and set `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`,
`DB_PASSWORD`, and (optionally) `DJANGO_ADMIN_EMAIL` /
`DJANGO_ADMIN_PASSWORD`. The application refuses to start with the historical
default secret.

## 3. Start

```bash
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8000/api/v1/
```

Open <http://127.0.0.1:8000/>.

## 4. Create the administrator

If `DJANGO_ADMIN_PASSWORD` was set, the web container creates or updates the
administrator on start. Otherwise:

```bash
docker compose exec web python manage.py bootstrap_admin
```

## Development

```bash
./setup.sh
uv run python manage.py runserver
```

Tests use SQLite and require no external services:

```bash
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test uv run python manage.py test
```

## Upgrading

Read the [upgrade guide](upgrade-guide.md) and take a database backup first.
Restore instructions are in [backup and restore](operations/backup-restore.md).
