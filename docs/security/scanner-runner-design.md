# Scanner-runner security design (draft for review)

**Status:** Draft — **not approved**. Phase 2 exit requires a reviewed and
approved design before any code that launches scanner containers is written.
**Date:** 2026-12-10
**Scope decision (maintainer):** two profiles: a **Kubernetes** profile for
production and multi-tenant use, and a **rootless single-host** profile for
small self-hosted deployments. See [Profiles](#profiles).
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

## Profiles

| | Kubernetes profile (default for MSSP / multi-tenant) | Rootless single-host profile |
| --- | --- | --- |
| Launcher | Orchestrator worker creates a `Job` through a scoped service account | A dedicated, unprivileged runner user starts rootless containers; web/worker never see the container socket |
| Isolation | Namespace + Pod Security `restricted` + NetworkPolicy; optional sandboxed runtime (gVisor) | User namespaces, `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, cgroup limits |
| Egress control | NetworkPolicy (default deny, DNS only, per-job target allow) | Host firewall rules on a dedicated container network (no per-job policy object) |
| Per-job identity | Dedicated service account with **no** API permissions | None; all jobs share the runner user |
| Multi-tenant safe? | **Yes**, this is the supported profile | **No.** Use only when every organization on the instance is trusted (e.g. one company) |
| Reference | [runner-reference/](runner-reference/) | Section below |

A deployment that hosts mutually untrusting clients **must** use the Kubernetes
profile. The single-host profile is weaker by design (shared kernel and a shared
runner identity) and the product must say so in its documentation and UI.

### Rootless single-host profile (controls)

*(Flags are the standard Podman/Docker rootless options; verify them against the
runtime version you ship, since this profile has not been exercised.)*

- Run scans as a separate Unix user with no shell, no sudo, and **no access to the
  web/worker environment or secrets**.
- Per scan: `--rm --read-only --cap-drop=ALL --security-opt no-new-privileges
  --pids-limit N --memory M --cpus C --tmpfs /tmp:size=256m`, a hard wall-clock
  timeout enforced by the runner, and a dedicated network.
- Egress: firewall rules on that network that allow DNS and the authorized target
  only, and **drop `169.254.0.0/16`, the host's own addresses, and RFC1918 ranges
  unless the target is inside them**. The SSRF guard in the application is a first
  line, not the enforcement point.
- Images: only digests from the approved list; verify the cosign signature before
  `pull`.
- Artifacts: written to a per-job directory owned by the runner user and moved to
  object storage under a per-organization prefix; parsing still happens in the
  isolated import worker.

## Threats in STRIDE form

| | Threat | Where | Primary controls |
| --- | --- | --- | --- |
| **S**poofing | A job impersonates the orchestrator or another tenant's job | Job ↔ API/artifact store | Per-job service account with no permissions; per-job, short-lived artifact credential; no shared tokens |
| **T**ampering | Scanner image or report modified in transit/at rest | Image pull, artifact upload | Digest-pinned, signature-verified images; artifact digest recorded in the audit event; per-org prefix with server-side encryption |
| **R**epudiation | A scan of a third party cannot be attributed | Scan launch | Target attestation stored with user, time, target, image digest; audit events (already emitted for launch/blocked) |
| **I**nformation disclosure | Cross-tenant artifact or credential leak; metadata service read | Storage, network, secrets | Per-job namespace-scoped secrets deleted on completion; no shared volumes; default-deny egress; metadata range blocked and never allowed by a later policy |
| **D**enial of service | Runaway or abusive scans | Cluster/host | ResourceQuota, per-job limits, `activeDeadlineSeconds`, per-organization concurrency cap, kill switch |
| **E**levation of privilege | Container escape or orchestrator abuse | Runner | No Docker socket in web/worker; restricted PSS; non-root, read-only, no capabilities; scoped Role; optional sandboxed runtime |

## Scanner image supply chain

- **Allowlist:** `docs/security/scanner-images.md` (to be created with the first
  runner PR) lists each approved image **by digest**, its upstream, version, and
  the date it was reviewed. Anything not on the list cannot be launched.
- **Verification:** the orchestrator (or an admission policy such as Kyverno or the
  Sigstore policy-controller) verifies the signature before creating the Job;
  images without a verifiable signature need an explicit, recorded exception.
- **Updates:** a digest bump is a reviewed pull request (Dependabot/Renovate
  opens it; a maintainer reviews the upstream changelog). The maintainers own
  this; there is no automatic promotion.

## Target authorization attestation (draft for counsel)

Shown and recorded at every scan launch. **Not legal advice; counsel must review
before use.**

> I confirm that I own the systems at the target(s) listed, or that I have the
> owner's explicit written authorization to run security scans against them, for
> the dates and scope of this scan. I understand that scanning systems without
> authorization may be unlawful, that this scan can cause load or disruption, and
> that this instance records my identity, the targets, the time and this
> confirmation.

Recorded fields: user, organization, targets, scanner and image digest, time,
attestation text version, IP address.

## Approval, split in two

The previous single checklist mixed design review with implementation. They are
separate gates.

### A. Design approval (required **before** any runner code)

- [ ] Security reviewer (independent of the author) confirms the threat model,
      the two profiles, and the multi-tenant restriction on the single-host profile.
- [ ] Platform owner confirms the RBAC, Pod Security and NetworkPolicy design
      against [runner-reference/](runner-reference/).
- [ ] Legal/product confirms the attestation text and the data-handling terms.
- [ ] The open questions below are answered and recorded.

### B. Pre-GA verification (required **before the runner is enabled in production**)

- [ ] A staging test proves a scanner Job cannot reach the Kubernetes API, cloud
      metadata, other tenants' artifacts, or the host filesystem (negative tests,
      kept in CI where a cluster is available).
- [ ] Kill switch and per-organization concurrency cap are implemented and tested.
- [ ] Image allowlist, signature verification and the audit events are in place.
- [ ] A re-review of the implemented design confirms it matches what was approved.

## Questions and proposed answers

| # | Question | Proposed answer |
| - | -------- | --------------- |
| 1 | Kubernetes-only or also single-host? | **Both**, with the multi-tenant restriction above. |
| 2 | Max scan duration and artifact size? | 2 hours and 512 MiB by default, configurable per deployment; hard limits enforced by the runtime, not the scanner. |
| 3 | Approved images and digest ownership? | Allowlist in-repo by digest; maintainers own bumps via reviewed PRs. |
| 4 | Customer scanner credentials: rotation and scope? | Encrypted at rest (Fernet) in ArcherySec; materialized as a per-job Secret created and deleted by the orchestrator; never in args, env dumps or logs; rotation is by the customer in the UI. |

## Re-review triggers

Re-review is required if any of these change: runner isolation mechanism, a new
class of scanner image, any added capability or privilege, a new egress
allowance, handling of customer credentials, or after any security incident
involving the runner.

## Review record

*(Fill in; a review that is not recorded here did not happen.)*

| Field | Value |
| ----- | ----- |
| Reviewer (name/handle, and their independence from the author) | |
| Date | |
| Commit of this document reviewed | |
| Outcome (approved / approved with conditions / rejected) | |
| Conditions and who owns each | |
| Next re-review date or trigger | |

Reference manifests were checked for YAML syntax only; they have **not** been
applied to a cluster or validated against the Kubernetes API.
