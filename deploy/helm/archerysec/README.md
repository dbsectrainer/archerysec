# ArcherySec Helm chart (skeleton)

This is a **skeleton**, not a production-hardened chart. It assumes
PostgreSQL 16, Redis 7, TLS, backups, and network policies are provided by the
platform. It is tracked as the Phase 2 "Helm chart skeleton" deliverable and
must be reviewed before a production release.

```bash
# Create the required secret out of band
kubectl create secret generic archerysec-secrets \
  --from-literal=DJANGO_SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_urlsafe(64))')" \
  --from-literal=DB_PASSWORD="$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')" \
  --from-literal=ARCHERYSEC_SECRETS_KEY="$(python3 -c 'from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())')"

helm upgrade --install archerysec deploy/helm/archerysec \
  --set config.djangoAllowedHosts=archerysec.example.com \
  --set config.dbHost=postgres.example.internal \
  --set config.redisUrl=redis://redis.example.internal:6379/0
```

## Production gaps

- Migrations run from the web container; use a pre-deploy Job for zero-downtime.
- No NetworkPolicy, PodDisruptionBudget, HPA, or topology spread constraints.
- Media uses an `emptyDir` unless a storage class is supplied; multi-replica
  web pods then share no uploads unless RWX storage is configured.
- No first-class values for S3/MinIO raw-report storage. The application supports
  it (`ARCHERYSEC_STORAGE_BACKEND=s3` plus the `AWS_*` variables) but the chart does
  not template those variables yet.
- The scanner-runner is not part of this chart; see
  [the scanner-runner design](../../../docs/security/scanner-runner-design.md).

## Lint and render

```bash
helm lint deploy/helm/archerysec
helm template archerysec deploy/helm/archerysec
```
