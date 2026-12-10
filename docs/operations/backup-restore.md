# Backup and restore

## What to back up

| Data                                          | Location                              | Frequency                                        |
| --------------------------------------------- | ------------------------------------- | ------------------------------------------------ |
| PostgreSQL database                           | `pgdata` volume / external PostgreSQL | Daily + before every upgrade                     |
| Uploaded media/POC files                      | `media` volume                        | Daily                                            |
| Raw scanner reports                           | object storage (Phase 2)              | Daily                                            |
| `.env` and secrets                            | Secret manager / offline vault        | On change                                        |
| `ARCHERYSEC_SECRETS_KEY` (Phase 1 encryption) | Separate vault                        | On change; losing it makes secrets unrecoverable |

## Database backup (Docker Compose)

```bash
docker compose exec -T db pg_dump -Fc -U "$DB_USER" "$DB_NAME" \
  > "archerysec-$(date +%Y%m%d-%H%M).dump"
```

Keep at least 14 daily backups and one pre-upgrade backup outside the host.

## Restore

```bash
docker compose stop web worker beat
docker compose exec -T db dropdb -U "$DB_USER" --if-exists "$DB_NAME"
docker compose exec -T db createdb -U "$DB_USER" "$DB_NAME"
cat archerysec-YYYYMMDD-HHMM.dump | \
  docker compose exec -T db pg_restore -U "$DB_USER" -d "$DB_NAME" --clean --if-exists
docker compose up -d web worker beat
```

Verify:

```bash
curl -fsS http://127.0.0.1:8000/api/v1/
docker compose logs --tail=50 web
```

## Media

```bash
docker run --rm -v archerysec_media:/media -v "$PWD":/backup alpine \
  tar czf /backup/media-$(date +%Y%m%d).tar.gz -C /media .
```

Restore by extracting the archive back into the media volume while the web
container is stopped.

## Upgrade safety

The 2.1 migrations are additive. Always take a database dump immediately before
`migrate`; the upgrade guide's rollback path restores that dump.
