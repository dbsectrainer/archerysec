# Five-minute quickstart

ArcherySec 2.1 runs on Python 3.12, Django 5.2, PostgreSQL 16, Redis 7, and
Celery. The supported production path is Docker Compose.

## 1. Prepare configuration (1 minute)

```bash
cp .env.example .env
```

Edit `.env` and set at minimum:

```dotenv
DJANGO_SECRET_KEY=<64+ random characters>
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1
DB_PASSWORD=<a strong database password>
DJANGO_ADMIN_EMAIL=you@example.com
DJANGO_ADMIN_PASSWORD=<at least 12 characters>
ARCHERYSEC_SECRETS_KEY=<Fernet key>
```

Generate the credential encryption key with:

```bash
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Back up this key separately: without it, stored scanner/Jira credentials cannot
be decrypted.

Generate the Django secret with:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(64))"
```

Keep `DJANGO_SECURE_SSL_REDIRECT=0` only for local HTTP. Set it to `1` when a
TLS-terminating proxy is in front of ArcherySec.

## 2. Start the stack (2–4 minutes on first build)

```bash
docker compose up --build -d
docker compose ps
```

This starts PostgreSQL 16, Redis 7, the web container, a Celery worker, and
Celery Beat. The web container applies migrations once; workers wait for it to
become healthy.

## 3. Verify (30 seconds)

```bash
curl -fsS http://127.0.0.1:8000/api/v1/
# {"message":"ArcherySec API working."}
```

Open <http://127.0.0.1:8000/> and sign in with the administrator credentials
from `.env`. If `DJANGO_ADMIN_PASSWORD` was blank, create the account with:

```bash
docker compose exec web python manage.py bootstrap_admin
```

## 4. First finding

1. Create a project under **Projects**.
2. Upload a supported scanner report under **Report Upload** (Bandit JSON is a
   small, useful first fixture).
3. Open the resulting static scan to see normalized findings.

Scheduled scans (ZAP/Burp/OpenVAS) are under **Scanners → Schedule** and are
executed by the Celery worker.

## Development without Docker

```bash
./setup.sh                 # checks Python 3.12 + uv, creates .env, migrates
uv run python manage.py runserver
```

Tests (offline SQLite):

```bash
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test uv run python manage.py test
```

## Troubleshooting

| Symptom                                      | Fix                                                                                                |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `ImproperlyConfigured: DJANGO_SECRET_KEY`    | Set a real secret in `.env`; the app refuses to start with the old default.                        |
| `ImproperlyConfigured: DJANGO_ALLOWED_HOSTS` | Set the hostname(s) users will use. Wildcards are not accepted.                                    |
| Container restarts on boot                   | `docker compose logs web`; usually a missing `.env` value or the DB not healthy yet.               |
| Scan schedule never runs                     | `docker compose logs worker beat`; confirm Redis is healthy and the schedule shows `enabled=true`. |
| Static assets 404                            | Rebuild the image; `collectstatic` runs at build time.                                             |
