# Release preparation

These are the release artifacts that can be prepared without repository
release permissions. Publication remains a maintainer action.

| Release  | Artifact                                                                  | Status      |
| -------- | ------------------------------------------------------------------------- | ----------- |
| 2.0.7    | [Security advisory](2.0.7-advisory.md)                                    | Draft ready |
| 2.1.0    | [Upgrade guide](../upgrade-guide.md), [changelog](../../CHANGELOG.md)     | Ready       |
| 3.0-beta | [Migration guide](3.0-beta-migration.md), [API v2 docs](../developers.md) | Draft ready |

## Maintainer checklist before publishing

- [ ] Confirm the version and tag (`2.0.7`, `2.1.0`, `3.0.0-beta.1`).
- [ ] Run the full suite on SQLite and PostgreSQL 16.
- [ ] Run `pip-audit` and review the unaudited git dependency.
- [ ] Build and smoke-test the container; confirm the healthcheck.
- [ ] Verify the image digest and keyless signature in the release workflow.
- [ ] Attach the CycloneDX SBOM.
- [ ] Publish the GitHub release and, for security releases, the advisory.
- [ ] Announce the upgrade notes and any scanner compatibility changes.
