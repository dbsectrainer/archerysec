# Scanner-runner security design (draft for review)

**Status:** Draft — **not approved**. Phase 2 exit requires a reviewed and
approved design before any code that launches scanner containers is written.
**Date:** 2026-12-10
**Scope:** Phase 3 execution of ZAP, nuclei, Trivy, Semgrep, Gitleaks, Nmap,
and future scanner containers.

## Why this is a security boundary

A worker that can start containers or call an orchestrator API is
root-equivalent on its host. A scanner also receives untrusted reports and
makes outbound requests to customer-selected targets. The design must contain
both a container-escape path and an SSRF/scan-abuse path.

## Threat model

| Threat                              | Impact                                      | Mitigation                                                                                                                            |
| ----------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Docker socket exposed to web/worker | Host root, full tenant compromise           | Never mount the Docker socket into web or general workers. Use a dedicated runner with a scoped orchestrator API or rootless runtime. |
| Malicious scanner image             | Host compromise, data exfiltration          | Approved image allowlist, digest pinning, signature verification, non-root, read-only root filesystem, no host mounts.                |
| SSRF / scanning internal networks   | Access to cloud metadata, internal services | Target authorization attestation, allowlist/denylist, egress policy, block link-local/metadata ranges.                                |
| Cross-tenant artifact leak          | Confidentiality breach                      | Per-job service account and namespace, per-org object-storage prefix, no shared scratch volumes.                                      |
| Resource exhaustion                 | Denial of service                           | CPU/memory/ephemeral-storage limits, job deadlines, concurrency caps per organization.                                                |
| Secret exposure                     | Credential compromise                       | Secrets injected as short-lived, job-scoped credentials; never in image/env dumps or logs.                                            |
| Report parser exploit               | Runner compromise                           | Parse in an isolated worker with no orchestrator credentials; size/type limits; defused XML.                                          |

## Options considered

| Option                                                   | Isolation              | Operational cost | Verdict                                                          |
| -------------------------------------------------------- | ---------------------- | ---------------- | ---------------------------------------------------------------- |
| Docker socket + containers                               | Weak (root-equivalent) | Low              | Reject.                                                          |
| Rootless Podman/Docker runner                            | Medium                 | Medium           | Acceptable for single-host/self-hosted. No socket in web/worker. |
| Kubernetes Jobs + scoped service account + NetworkPolicy | Strong                 | Medium/High      | **Recommended default** for production.                          |
| gVisor/Kata runtime                                      | Strong                 | High             | Optional hardening profile.                                      |
| External CI/scanner service                              | Depends                | Low for us       | Optional connector, not the default.                             |

## Recommended architecture

```
web ──enqueue──> Redis ──> orchestrator worker ──Kubernetes API──> ephemeral Job
                                  │                                  │
                                  │                           scanner container
                                  │                                  │
                                  └──── artifacts/report <───────────┘
                                              │
                                      isolated import worker
                                              │
                                        findings DB
```

- **Orchestrator worker** holds a scoped service account restricted to
  `create/get/delete jobs` and `pods/log` in a dedicated namespace. It must not
  hold cluster-admin, secrets, or exec permissions.
- **Scanner Job** runs with `runAsNonRoot`, read-only root filesystem,
  dropped capabilities, no hostPath, resource limits, an active deadline, and a
  per-job `serviceAccountName` with no API permissions.
- **NetworkPolicy** denies all ingress/egress by default; allow the target
  ranges and the artifact endpoint only. Cloud metadata and cluster service
  CIDRs are denied.
- **Artifacts** are uploaded to a per-organization prefix with server-side
  encryption. The runner returns only a reference; parsing happens in the
  isolated import worker.
- **Authorization**: the user attests they are authorized to scan the target
  and an allowlist is enforced. This is also required for SSRF protection.
- **Audit**: job creation, target, scanner image digest, resource use, and
  artifact digest emit audit events.

## Required approvals before implementation

- [ ] Security reviewer confirms the threat model and the isolation choice.
- [ ] Platform owner confirms the Kubernetes/RBAC and NetworkPolicy design.
- [ ] Legal/product confirms target-authorization attestation language.
- [ ] A staging test proves a scanner Job cannot reach the Kubernetes API,
      cloud metadata, other tenants' artifacts, or the host filesystem.
- [ ] A kill-switch and per-organization concurrency cap are implemented.

## Open questions

1. Kubernetes-only for 3.0 GA, or also a rootless single-host profile?
2. Maximum scan duration and artifact size per plan/tier?
3. Which scanner images are approved and who owns digest updates?
4. How are customer-supplied scanner credentials rotated and scoped?
