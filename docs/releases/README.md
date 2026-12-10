# Release preparation

These are the release artifacts that can be prepared without repository
release permissions. Publication remains a maintainer action.

| Release  | Artifact                                                                                     | Status      |
| -------- | -------------------------------------------------------------------------------------------- | ----------- |
| 2.1.0    | [Security advisories](2.1.0-advisory.md), [upgrade guide](../upgrade-guide.md), [changelog](../../CHANGELOG.md) | Draft ready |
| 3.0-beta | [Migration guide](3.0-beta-migration.md), [API v2 docs](../developers.md)                    | Draft ready |

2.0.7 was dropped: the upstream project is unmaintained and this fork ships the
fixes in 2.1.0. Process and cadence: [process.md](process.md). Image
verification for consumers: [verify-images.md](verify-images.md).

## Maintainer checklist before publishing

- [ ] Confirm the version and tag (`2.1.0`, `3.0.0-beta.1`).
- [ ] Run the full suite on SQLite and PostgreSQL 16.
- [ ] Run `pip-audit` and review the unaudited git dependency.
- [ ] Build and smoke-test the container; confirm the healthcheck.
- [ ] Verify the image digest and keyless signature yourself ([verify-images.md](verify-images.md)); CI also verifies it.
- [ ] Attach the CycloneDX SBOM.
- [ ] Publish the GitHub release and, for security releases, the advisory.
- [ ] Announce the upgrade notes and any scanner compatibility changes.
