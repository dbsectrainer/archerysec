# ADR 0001: Product positioning

- **Status:** Accepted (maintainer sign-off still required for G0)
- **Date:** 2026-12-10
- **Deciders:** Maintainer/tech lead; roadmap reviewers

## Context

ArcherySec has a working Django application, 30+ scanner parsers, built-in scan
launching, a multi-organization data model, and a large community history. Its
runtime is stale, CI does not run, secrets are stored in plaintext, and a
cross-tenant IDOR is public. Competitors are broad (DefectDojo) or
pentest/agent-centric (Faraday); copying either is not affordable.

## Decision

Position ArcherySec as the **self-hosted, multi-tenant, batteries-included
scanning and vulnerability management platform for MSSPs, consultancies, and
lean product-security teams**.

- Keep scanning and management in one stack.
- Win on time-to-value, tenant isolation, and client-ready reporting.
- Commit to 2.0.7 + 2.1 (one or two engineers).
- Treat 3.0 as conditional on the roadmap decision gates and staffing.
- Do not claim ASPM, 200+ importers, or autonomous pentesting before the
  product supports them.

## Consequences

- Security and tenancy outrank new scanners and integrations.
- Scope is deliberately bounded: 20 importers done well, SARIF first.
- If G0/G1 cannot be met, the fallback is a maintenance/security release and an
  honest hand-off or archive, not an unbounded relaunch.
- The brand/domain trademark situation must be resolved before a relaunch
  under the existing name.

## Alternatives considered

- **Management-first parity with DefectDojo:** rejected; expensive and
  undifferentiated.
- **Pentest-first parity with Faraday:** rejected for now.
- **Maintenance-only:** retained as the explicit fallback if gates fail.
