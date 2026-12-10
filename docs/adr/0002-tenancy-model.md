# ADR 0002: Organization-scoped tenancy

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** Maintainer/tech lead, security reviewer

## Context

ArcherySec is multi-tenant: `Organization` owns users, projects, scans,
settings, and findings. Historically, several views filtered only by
client-supplied identifiers (`scan_id`, `vuln_id`, `uu_id`), producing issue
#676 and similar exposures. A vulnerability manager with cross-tenant leakage
is not shippable.

## Decision

1. Every tenant-owned row carries an `organization` foreign key.
2. Every read and write filters by `request.user.organization` (or an
   equivalent server-derived organization). Client-supplied organization IDs
   are never trusted.
3. API keys authenticate as their owner and are bound to the owner's
   organization. A session user may not present another tenant's key.
4. Platform-global models are an explicit allowlist: `Organization`,
   `UserRoles`, Celery schedule tables, content types, permissions, sessions,
   notifications' content-type plumbing, and static scanner issue definitions.
   Anything else without an organization filter is a bug.
5. Regression tests create two organizations and a fully-privileged user in
   each; at least one test covers every scan-result read and delete endpoint.
6. New Phase 2 models use an organization-scoped manager/queryset by default;
   unscoped access requires a named escape hatch and review.

## Consequences

- Adding a new tenant-owned model requires an organization FK, migrations for
  legacy rows, and a two-organization test.
- Some legacy tables (`cookie_db`, `excluded_db`, `zap_spider_db`) required
  migrations to add the organization column; legacy rows default to
  organization 1.
- The static inventory in `docs/security/api-view-inventory.md` is
  regenerated in CI reviews to find unscoped querysets.
- Self-service authentication flows keyed by e-mail are outside this model but
  still require rate limiting and enumeration review.

## Alternatives considered

- **Database row-level security:** stronger, but couples the application to a
  specific database policy and is not portable to SQLite tests in the short
  term. Revisit after PostgreSQL-only deployment is enforced.
- **Per-request global queryset filter via middleware:** too implicit and
  error-prone for background workers and management commands. Explicit
  filters plus scoped managers are auditable.
