# ADR 0019: The analyzer runs as a gateway sidecar in production

- Status: Accepted
- Date: 2026-11-30

## Context

ADR 0015 requires the gateway to reach the intelligence engine over HTTPS in production unless the analyzer is on loopback, because the gateway sends it raw tool arguments and results. ADR 0018's production overlay kept the base value `INTELLIGENCE_URL=http://intelligence:8082` with `AGENTSHIELD_ENV=production`. The gateway refuses that combination at startup, so the production overlay as shipped did not run. CI did not notice because it validates the production overlay against the API server but does not start it.

Two fixes keep the ADR 0015 rule intact: terminate TLS in front of a separate analyzer Service, or keep the traffic on loopback. TLS needs a certificate issuer, which the manifests do not assume. Relaxing the rule for cluster-internal HTTP would rely on NetworkPolicy, which only some network plugins enforce.

## Decision

The production overlay runs the intelligence engine as a second container in each gateway pod. It listens on `127.0.0.1:8082`, and `INTELLIGENCE_URL` is `http://127.0.0.1:8082`, which production mode accepts. The standalone analyzer Deployment, Service, ServiceAccount, NetworkPolicy, and PodDisruptionBudget are removed from that overlay. Its metrics stay on port 9082, which the base metrics policy already admits for scraper pods. Probes use the image's own loopback health command, because the kubelet cannot reach a loopback listener.

The base and the dev overlay keep the analyzer as its own Service, so a local cluster still exercises the network policy that admits only the gateway.

No code changes. The gateway's transport rule is unchanged.

## Consequences

- The production overlay starts, and analyzer traffic never leaves the pod. Nothing outside the pod can reach the analyzer, which is a stronger isolation than the NetworkPolicy it replaces, and does not depend on the network plugin.
- Analyzer replicas follow gateway replicas. Scale them together; an analyzer outage still yields `analysis: unavailable` rather than a failed call.
- The base gateway egress rule to analyzer pods matches nothing in production. It is left in place so the base stays shared.
- An operator who wants a separate analyzer tier must put TLS in front of it and set an `https://` `INTELLIGENCE_URL`.

## Alternatives

- **TLS between pods.** Correct, but needs cert-manager or a mesh, which the manifests do not assume.
- **Allowing plain HTTP to cluster-internal hosts in production.** Rejected. It would move the protection for raw tool content from the process to NetworkPolicy, which is not enforced by every plugin.
