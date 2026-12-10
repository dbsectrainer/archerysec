# Governance inventory

**Last reviewed:** 2026-12-10
**Owner:** Maintainer/tech lead (single effective maintainer at baseline)

Phase 0 requires an inventory of every asset the project depends on for
distribution and identity. Public facts below were verified on 2026-12-10.
Items marked **unverified** need account-level access or legal review and
cannot be confirmed from the repository.

## Assets

| Asset                          | Current observation                                                     | Evidence                                              | Status / action                                                                                              |
| ------------------------------ | ----------------------------------------------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Source repository              | `github.com/archerysec/archerysec` exists and is public                 | GitHub HTTP 200                                       | Active. Require branch protection, required review, and 2FA for admins.                                      |
| GitHub organization            | `github.com/archerysec` exists                                          | GitHub HTTP 200                                       | Ownership/2FA **unverified**.                                                                                |
| Default branch                 | `master`, no commits between 2024-10-08 and the 2026-12-10 roadmap work | `git log`                                             | Add a protected release branch and PR-only policy.                                                           |
| Releases                       | Last release v2.0.6 (2024-05-31)                                        | Roadmap baseline                                      | Publish 2.0.7/2.1 with advisories.                                                                           |
| Docker Hub                     | `archerysec/archerysec` repository is active                            | Docker Hub API HTTP 200, `status_description: active` | Add signed images and provenance attestations in Phase 1.                                                    |
| PyPI project name `archerysec` | No package                                                              | PyPI API HTTP 404                                     | Do not assume the name is available; register/verify before publishing.                                      |
| PyPI `archerysec-cli`          | Published; latest 3.1.17                                                | `pip index versions archerysec-cli`                   | Separate CLI package; coordinate API compatibility.                                                          |
| Domain                         | `archerysec.com` resolves and serves a site                             | HTTP 200                                              | Registrar/owner **unverified**; renewal and DNSSEC status unknown.                                           |
| Security contact               | `info@archerysec.com` is documented                                     | `SECURITY.md`, issue #676                             | #676 reports a delivery failure for this address. **Action:** verify and publish a working security address. |
| Social accounts                | `@archerysec` referenced in README                                      | README badge/link                                     | Ownership and recovery **unverified**.                                                                       |
| Trademark                      | No registration evidence in the repository                              | —                                                     | **Legal review required** before relying on the brand for a relaunch.                                        |
| License                        | GPL-3.0-only                                                            | `LICENSE`, `pyproject.toml`                           | Preserve attribution; contributor consent required for any relicensing.                                      |
| Funding                        | Donation links in README                                                | README                                                | No current funding commitment; 3.0 is conditional on staffing.                                               |
| GitHub Actions secrets         | Referenced by old workflows                                             | `.github/workflows/`                                  | Review/rotate; the legacy integration workflow used `ARCHERYSEC_*` secrets.                                  |

## Maintainer commitments (G0)

The roadmap requires **two maintainers and one reviewer** committed for six
months before Phase 2 starts.

| Role                   | Name          | Commitment | Evidence |
| ---------------------- | ------------- | ---------- | -------- |
| Maintainer / tech lead | _to be named_ | _pending_  |          |
| Maintainer             | _to be named_ | _pending_  |          |
| Security reviewer      | _to be named_ | _pending_  |          |

**Status:** not satisfied. This is a human/organizational action, not a code
change. Until it is satisfied, the committed plan remains 2.0.7 + 2.1 and
Phase 2 is not authorized.

## Access and security checklist

- [ ] Enforce 2FA for GitHub organization owners and Docker Hub maintainers.
- [ ] Enable branch protection: required PR, required review, required CI.
- [ ] Rotate any legacy CI, Docker Hub, and PyPI credentials.
- [ ] Verify the security e-mail address and add a backup alias.
- [ ] Record domain registrar, DNS, and TLS ownership.
- [ ] Document release signing keys and custody.
- [ ] Obtain legal advice on trademark and GPL/commercial model.
