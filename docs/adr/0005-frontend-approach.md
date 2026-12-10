# ADR 0005: Frontend approach

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

The current UI is server-rendered Django templates on the Matrix Admin theme.
It is dated and several pages are broken, but a full SPA rewrite before the
findings model and API v2 exist would consume the roadmap's limited capacity
and freeze the data model in the old shape.

## Decision

- Keep the legacy server-rendered UI through 2.1 and Phase 2. Phase 2 pages
  read from compatibility views so old URLs continue to work.
- In Phase 3, introduce a **Tailwind CSS + HTMX** shell with server-rendered
  fragments.
- New dashboards: risk trend, findings by severity, SLA breaches, scan health.
- Findings table with bulk actions, saved views, and keyboard navigation.
- Legacy pages remain behind a feature flag until parity is proven.
- No React/TypeScript rewrite before OpenAPI 3 and the unified findings model
  are stable.

## Consequences

- Frontend work stays incremental and testable with Django tests.
- Accessibility and progressive enhancement are requirements, not a later
  polish pass.
- The Matrix Admin theme is removed only when its replacement covers the
  supported workflows.
