# Release process

This fork is the maintained line. These rules replace the 19-month gap that
stalled the upstream project.

## Cadence

- **A release every four weeks** (the roadmap's principle 10; older text that
  says "monthly" means the same thing). Security fixes ship out of band.
- Start date: set when 2.1.0 is tagged; the next release date goes in the 2.1.0
  release notes. Until 2.1.0 exists there is no cadence to hold.
- If nothing releasable has merged, publish a "no changes" note instead of
  skipping silently; three consecutive misses trigger a roadmap review.

## Versioning and branches

- [Semantic Versioning](https://semver.org/). Breaking API or schema changes only
  in a major version; deprecations are announced one minor release ahead.
- `master` is always releasable. Release from a tag `vMAJOR.MINOR.PATCH`
  (pre-releases: `v3.0.0-beta.1`).
- A `release/X.Y` branch is cut only when a fix must ship to an older line while
  `master` has moved on. Until then there is no release branch.
- Hotfix: branch from the release tag, fix with a regression test, tag
  `vX.Y.(Z+1)`, merge forward to `master`.

## Support window

The current minor and the previous minor receive security fixes. Everything
older, including all upstream releases up to 2.0.6, is unsupported. State the
window in [SECURITY.md](../../SECURITY.md) and
[supported-versions.md](../supported-versions.md); keep them identical.

## Roles

| Role                    | Responsibility                                          | Who |
| ----------------------- | ------------------------------------------------------- | --- |
| Release manager         | Runs the checklist, tags, publishes, writes the notes   | _TBD_ |
| Backup release manager  | Can release if the manager is unavailable               | _TBD_ |
| Security reviewer       | Reviews security-relevant PRs and advisories            | _TBD_ |

Rotate the release manager every release once there are two people who can do it.
A project with one person who can release has a single point of failure; record
that risk in [GOVERNANCE.md](../../GOVERNANCE.md) rather than hiding it.

## Checklist (every release)

- [ ] `CHANGELOG.md` updated; upgrade notes written for breaking behaviour.
- [ ] Full suite green on SQLite and PostgreSQL 16 (CI).
- [ ] `pip-audit` clean; any ignore has a dated reason.
- [ ] Tag pushed; **release workflow** green (tests, SBOM, scan gate, build, sign,
      verify).
- [ ] Verify the published image yourself with
      [verify-images.md](verify-images.md); record the digest in the release notes.
- [ ] For security fixes: advisory published (GitHub advisory + CVE request), the
      fixed range set, reporter credited.
- [ ] Next release date announced.
