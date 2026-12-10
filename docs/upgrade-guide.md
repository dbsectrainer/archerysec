# Upgrade guide: 2.0.6 → 2.1

**Read this fully before upgrading.** 2.1 changes the runtime, the secret
handling, and the background-job system. There is no in-place downgrade path
without a database backup.

## Before upgrading

1. **Back up the database and media.**
   ```bash
   pg_dump -Fc -U "$DB_USER" "$DB_NAME" > archerysec-before-2.1.dump
   tar czf archerysec-media-before-2.1.tar.gz media/
   ```
2. Record the running versions and the list of configured scanners.
3. Schedule a maintenance window for the migration. Legacy rows are preserved;
   the new organization columns default to organization 1 for historical data.
4. Confirm you have a working `DJANGO_SECRET_KEY`; the old `"SET ME"` default is
   rejected at startup.
5. Generate and back up `ARCHERYSEC_SECRETS_KEY` (Fernet). The migration
   encrypts existing scanner, cookie, and Jira credentials with it. Losing the
   key makes those credentials unrecoverable; plan a rotation window.

## Required environment changes

| Old                                               | New                                                              |
| ------------------------------------------------- | ---------------------------------------------------------------- |
| `DJANGO_SECRET_KEY` optional (default `"SET ME"`) | **Required**, 50+ random characters                              |
| `ALLOWED_HOSTS = ["*"]`                           | `DJANGO_ALLOWED_HOSTS=host1,host2` **required**                  |
| `CORS_ALLOW_ALL_ORIGINS=True`                     | `DJANGO_CORS_ALLOWED_ORIGINS=https://app.example.com`            |
| `ARCHERY_WORKER=True`                             | Separate `worker`/`beat` containers (`entrypoint.sh worker`)     |
| `NAME`/`EMAIL`/`PASSWORD`                         | `DJANGO_ADMIN_EMAIL`/`DJANGO_ADMIN_PASSWORD`/`DJANGO_ADMIN_NAME` |
| Poetry                                            | `uv` with `uv.lock`                                              |
| Python 3.10/3.11                                  | Python 3.12                                                      |
| PostgreSQL 12                                     | PostgreSQL 16                                                    |
| `django-background-tasks`                         | Celery + Redis + Celery Beat                                     |

## Procedure (Docker Compose)

```bash
git fetch --tags
git checkout v2.1.0
cp .env.example .env           # merge values from your old configuration
# edit .env: secret, database, allowed hosts, admin credentials
docker compose build
docker compose up -d db redis
docker compose run --rm web python manage.py migrate --noinput
docker compose up -d web worker beat
docker compose ps
curl -fsS http://127.0.0.1:8000/api/v1/
```

Existing scheduled scans are not automatically converted because the old
`django-background-tasks` rows have no reliable organization mapping. Review
the schedule pages and recreate any schedules; the new rows create matching
Celery Beat entries.

## What changes for users

- The debug toolbar is gone from production.
- `/api/v1/docs/` is Swagger UI backed by an OpenAPI 3 schema.
- Report upload rejects oversized files and unsupported image uploads by
  content, not extension.
- Users cannot be moved between organizations by an organization admin, and
  administrators cannot create users in another organization.
- API keys are bound to their owner's organization. Rotate any key that was
  shared across tenants.
- ZAP/Burp/OpenVAS schedules are executed by Celery; the web process no longer
  runs scan tasks.

## Rollback

1. Stop the 2.1 services.
2. Restore the pre-upgrade database dump into a fresh database.
3. Check out the previous release and start it with the old environment.
4. Restore `media/` from the backup.

Schema migrations added in 2.1 are additive (organization/default columns), so
a restored 2.0.6 dump does not require a reverse migration. Do not run a 2.0.6
binary against a 2.1 database.

## Verification checklist

- [ ] `/api/v1/` returns 200
- [ ] Login works for an administrator
- [ ] Existing projects and scan results are visible to the correct organization
- [ ] A second organization cannot read the first organization's scan IDs
- [ ] A test report upload succeeds
- [ ] A schedule fires (or check `next_run_at` in the schedule page)
- [ ] `docker compose logs worker beat` shows no connection errors
