# Verifying release images

Release images are published to GitHub Container Registry and signed with
[Sigstore cosign](https://docs.sigstore.dev/) **keyless** signing: the signing
identity is the release workflow's GitHub OIDC token, so there is no private key
to store, rotate or leak. Always verify against the immutable **digest**, not a
tag; tags (including `major.minor`) can move.

## 1. Find the digest

```bash
docker buildx imagetools inspect ghcr.io/dbsectrainer/archerysec:2.1.0
# Name:      ghcr.io/dbsectrainer/archerysec:2.1.0
# Digest:    sha256:<digest>
```

## 2. Verify the signature (identity and issuer constrained)

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/dbsectrainer/archerysec/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/dbsectrainer/archerysec@sha256:<digest>
```

A passing result proves the image was signed by *this repository's* release
workflow on a `v*` tag. A bare `cosign verify` without the identity and issuer
flags proves nothing about who signed.

## 3. Pin and inspect

Deploy by digest (`image: ghcr.io/dbsectrainer/archerysec@sha256:<digest>`).
The build attaches BuildKit provenance and a CycloneDX SBOM as image
attestations; inspect them with
`docker buildx imagetools inspect <image> --format '{{ json .Provenance }}'`
(and `.SBOM`). These BuildKit attestations are **not** separately cosign-signed;
the signature in step 2 covers the image digest they are attached to.

## What the release workflow guarantees

- Tests pass before anything is built.
- The image is scanned with Trivy; the release **fails** on fixable
  critical/high vulnerabilities.
- GitHub Actions and base images are pinned by commit SHA / digest.
- The signature is verified in CI with the same command as above.

Not covered: SLSA level 3 builder isolation (the build runs in the repository's
own workflow), and the unaudited git dependency `django-notifications-hq`.
