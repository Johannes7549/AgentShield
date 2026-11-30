# Kubernetes

Kustomize manifests for the five services. `kubectl` has Kustomize built in, so nothing else is needed.

```
base/                 the services, their config, and NetworkPolicies
overlays/dev/         a whole stack on a local cluster, with in-cluster data stores
overlays/production/  a starting point for a real cluster: published images, two replicas, ingress
```

## What the base enforces

- **Pod Security.** The `agentshield` namespace enforces the `restricted` Pod Security Standard. Every pod runs as a non-root user with seccomp `RuntimeDefault`, no privilege escalation, all capabilities dropped, and a read-only root filesystem. No pod gets a service account token.
- **Network.** The default policy denies everything in both directions. Each service is then allowed only its own connections:

  | Service | May accept | May open |
  | --- | --- | --- |
  | Gateway | Agents on 8081 | Database, Redis, the analyzer, and public HTTPS for `http.request` (private and link-local ranges excluded) |
  | Analyzer | The gateway only | Nothing |
  | Control plane | The dashboard only | Database, object storage, and SMTP |
  | Dashboard | Users on 3000 | The control plane |
  | Event relay | Nothing except scrapes | Database, NATS, and object storage |

  Metrics ports accept only pods labelled `agentshield.io/metrics-scraper: "true"`. Your network plugin must enforce NetworkPolicy. Calico, Cilium, and most managed plugins do. The default network in kind and minikube does not.
- **Database role.** Every service connects as `agentshield_app`, the role row level security applies to. Only the one-off bootstrap Job in the dev overlay uses the schema owner.
- **Probes.** Each service's `/health/live` and `/health/ready` are wired to Kubernetes probes.
- **Secrets.** Credentials are referenced, never written into the base. The Secrets a deployment needs are listed in `base/config.yaml`.

## Local cluster

This needs a cluster whose network plugin enforces policy, for example minikube with Calico:

```powershell
minikube start --driver=docker --cni=calico
docker compose --profile app build
foreach ($s in "gateway","event-relay","control-plane","dashboard","intelligence") { minikube image load "agentshield/${s}:local" }
kubectl apply -k infrastructure/kubernetes/overlays/dev
kubectl -n agentshield wait --for=condition=Available deployment --all --timeout=300s
kubectl -n agentshield port-forward svc/dashboard 3000:3000
```

The console is then on `http://127.0.0.1:3000`. Sign in with the bootstrap owner from `.env.example`. To reach the gateway, run `kubectl -n agentshield port-forward svc/gateway 8081:8081`. The dev overlay uses the development credentials from `.env.example` and pulls no AgentShield image from a registry.

## Production

Images are published to `ghcr.io/<owner>/agentshield-<service>` by `.github/workflows/release.yml` when a `v*.*.*` tag is pushed. Each image is built for amd64 and arm64, carries an SBOM and build provenance, and is signed with Sigstore keyless signing tied to that workflow.

Verify an image before you deploy it:

```sh
cosign verify ghcr.io/johannes7549/agentshield-gateway@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/Johannes7549/AgentShield/\.github/workflows/release\.yml@refs/tags/v'
```

Then work through the checklist at the top of `overlays/production/kustomization.yaml`:

1. Pin every image by digest.
2. Create the Secrets.
3. Set your hosts and TLS.
4. Point the config at your managed PostgreSQL, Redis, NATS with TLS, and S3-compatible storage with TLS.

The services refuse to start in production mode with the schema owner's database URL, plain NATS, plain object storage, or a missing analyzer token.

In the production overlay the analyzer runs as a sidecar in each gateway pod and listens on `127.0.0.1:8082`, so its traffic never leaves the pod and production mode's rule against plain HTTP to a remote analyzer is met without TLS. The standalone analyzer Deployment and its policy are removed there. See `docs/adr/0019-analyzer-sidecar-in-production.md`. To run a separate analyzer tier instead, put TLS in front of it and set an `https://` `INTELLIGENCE_URL`. To enforce signatures at admission, add a policy controller such as Sigstore's policy-controller or Kyverno with the identity above.

## Not included

- A Helm chart.
- Operators or managed setups for PostgreSQL, Redis, NATS, or object storage.
- Autoscaling. The gateway and analyzer are stateless and can scale on CPU. The relay should stay at one replica.
- A Prometheus or Grafana deployment. Point your own at the pods labelled `agentshield.io/metrics: "true"`, and label the scraper `agentshield.io/metrics-scraper: "true"`.
