# ADR 0017: Phase 13b metrics and benchmarks

- Status: Accepted
- Date: 2026-11-30

## Context

Operators could see each service's health checks and the console's per-organization reliability page. There were no time series: no request rates, no latency, and no way to see the analyzer go dark or the outbox grow before readiness failed. `infrastructure/monitoring` said nothing was deployed, and no benchmark existed.

AgentShield is multi-tenant. A metrics endpoint is usually unauthenticated and scraped by infrastructure that tenants' administrators do not control. Whatever it exposes is effectively visible to the operator's whole monitoring stack.

## Decision

**Prometheus pull, one port per service.** Each process serves `/metrics` on a listener separate from its API: `9081` for the gateway, `9080` for the control plane, `9082` for intelligence. The event relay adds `/metrics` to its existing internal health port. From source, the listeners bind loopback. The images bind all interfaces so that Prometheus can reach them on the Compose network, and Compose does not publish those ports. A service refuses a metrics address equal to its API address, so metrics are never reachable through the API's ingress by accident.

**No tenant labels.** No metric is labelled with an organization, agent, user, resource, or id. Every label value comes from a fixed set: routes, outcomes, registered tool names, and known rule ids. Anything else is recorded as `other` or `unregistered`. This bounds cardinality, so a caller cannot grow the series count with crafted paths. It also means a scrape reveals platform totals and nothing about any one tenant. Per-organization figures stay in the control plane, behind roles.

**Libraries.** The gateway and relay use `prometheus/client_golang`, and the control plane uses `prom-client`. The intelligence engine writes the text format itself, so that service keeps no third-party dependencies.

**Prometheus and Grafana in Compose.** The `observability` profile runs Prometheus v3.1.0 and Grafana 11.4.0, pinned by digest, on loopback ports. The dashboard and data source are provisioned from files and cannot be edited in the UI. Eight alert rules ship with Prometheus. No Alertmanager is configured.

**Benchmarks next to the code.** Go benchmarks measure policy evaluation, signature verification, and a full in-memory authorization. A Python script measures the analyzer. `benchmarks/README.md` records a baseline with the machine and the conditions it ran under.

## Consequences

- A scrape shows platform totals. An operator who wants per-tenant time series has to build them from the control plane's API, which applies roles.
- The dashboard shows which tools fail and how often, but not for whom. That is deliberate.
- The baseline shows that `policy.Evaluate` re-validates both documents on every call, which is most of its cost: about 10 µs for a typical policy. The check stays, because it guards against a stored document that bypassed validation, and it is small next to the database round trips on the same path. If policies grow to hundreds of entries, the change to make is validating once per loaded version.
- Tracing, log shipping, and long-term metric storage are not included.
