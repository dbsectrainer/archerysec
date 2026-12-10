# ArcherySec documentation

ArcherySec is a self-hosted, multi-tenant vulnerability assessment and
management platform. It runs scans, imports scanner reports, normalizes
findings, supports multiple client organizations, and produces client-ready
reports.

## Start here

| I want to…                                         | Read                                                                           |
| -------------------------------------------------- | ------------------------------------------------------------------------------ |
| Install and see a first finding in ~5 minutes      | [Quickstart](quickstart.md)                                                    |
| Understand supported versions and the upgrade path | [Supported versions](supported-versions.md), [Upgrade guide](upgrade-guide.md) |
| Understand the architecture                        | [Architecture](architecture.md)                                                |
| Report a vulnerability                             | [Security policy](../SECURITY.md)                                              |
| Operate backups and restore                        | [Backup and restore](operations/backup-restore.md)                             |
| Understand where the product is going              | [Roadmap](../ROADMAP.md), [execution status](roadmap/EXECUTION-STATUS.md)      |
| Contribute                                         | [Contributing](CONTRIBUTING.md), [ADRs](adr/)                                  |
| Use the REST API                                   | OpenAPI schema at `/api/schema/`, Swagger UI at `/api/v1/docs/`                |

## Requirements

Python 3.12, Django 5.2 LTS, PostgreSQL 16, Redis 7, and Docker Compose for
production. See [supported versions](supported-versions.md).

## Status

2.1 is the current release line. 3.0 (unified findings model, importer SDK,
API v2, HTMX shell) is conditional on the roadmap's decision gates and
staffing. 2.0.x is security-only and end of line.
