# ADR 0018: Phase 13c Kubernetes manifests and signed images

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 13a produced hardened images, but they were only built locally and in CI and never published. There was no way to run AgentShield on a cluster, and no way for an operator to know that an image came from this repository's source.

## Decision

**Kustomize, not Helm.** `infrastructure/kubernetes` has a base with an overlay for a local cluster and one for production. `kubectl apply -k` needs no other tool, and each overlay's output is plain YAML that can be reviewed before it is applied. A Helm chart can be generated from these later if operators ask for one.

**Restricted by default.**
- The namespace enforces the `restricted` Pod Security Standard. Every pod, including the dev data stores, runs as non-root with seccomp, no capabilities, no privilege escalation, a read-only root filesystem, and no service account token.
- A default-deny NetworkPolicy covers both directions. Per-service rules then open only what each service needs.
- The analyzer, which receives raw tool content, accepts only the gateway and opens no connection of its own.
- The gateway's outbound HTTPS excludes private, loopback, carrier-grade NAT, and link-local ranges. This repeats the `http.request` adapter's SSRF checks at the network layer.
- Egress to data stores is allowed by port, because in production they are usually managed services outside the cluster.

**The app role everywhere.** Even the dev overlay connects every service as `agentshield_app`, so a local cluster exercises the same row level security as production. Only the bootstrap Job gets the schema owner's credentials.

**One source for migrations.** A kustomization next to `infrastructure/docker/postgres/migrations` packages the same SQL files that Compose mounts. A repository test fails if a migration is missing from it.

**Published only from tags, signed without keys.** `.github/workflows/release.yml` runs on a `v*.*.*` tag or by hand, never on a branch or pull request. It does four things:
- builds each image for amd64 and arm64
- attaches an SBOM and maximal build provenance
- pushes to `ghcr.io/<owner>/agentshield-<service>`
- signs the digest with cosign keyless signing

The signature binds the image to this repository's release workflow through GitHub's OIDC identity. No signing key exists to leak. The workflow verifies its own signatures before it finishes. Every third-party action is pinned to a commit, because the job can write packages and mint a signing identity.

## Consequences

- An operator can verify an image with `cosign verify` and the workflow identity before deploying it, and can enforce that at admission with a policy controller. Neither is automatic.
- The production overlay is a starting point. Hosts, TLS, managed data stores, and Secrets are the operator's.
- NetworkPolicy has effect only on a network plugin that enforces it.
- Dependency and image vulnerability scanning are still not part of CI.
