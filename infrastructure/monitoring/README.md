# Monitoring

Every service exposes Prometheus metrics on a port of its own, never on the port that serves the API. Prometheus and Grafana run in the Compose `observability` profile with a provisioned dashboard and alert rules.

```powershell
docker compose --profile app --profile observability up -d --build
```

Grafana opens on `http://127.0.0.1:3001` with the **AgentShield** dashboard as its home page. Sign in as `admin` with `GRAFANA_ADMIN_PASSWORD`, which defaults to a development value. Prometheus is on `http://127.0.0.1:9090`. The services' metrics ports are reachable only on the Compose network, where Prometheus scrapes them.

## Endpoints

| Service | Variable | Default from source | In the image |
| --- | --- | --- | --- |
| Gateway | `GATEWAY_METRICS_ADDR` | `127.0.0.1:9081` | `0.0.0.0:9081` |
| Control plane | `CONTROL_PLANE_METRICS_ADDR` | `127.0.0.1:9080` | `0.0.0.0:9080` |
| Intelligence | `INTELLIGENCE_METRICS_ADDR` | `127.0.0.1:9082` | `0.0.0.0:9082` |
| Event relay | `RELAY_HTTP_ADDR` (`/metrics` next to its health checks) | `127.0.0.1:8083` | `0.0.0.0:8083` |

`off` disables a metrics listener. A metrics address must differ from the service's API address, and each service refuses to start otherwise.

## Metrics

No metric carries an organization, agent, user, resource, or request id. Every label comes from a fixed set, and anything outside it is counted as `other` or `unregistered`. A caller therefore cannot create new series, and a scrape does not reveal any one tenant's activity. Per-organization numbers stay in the control plane, behind its roles.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `agentshield_gateway_http_requests_total` | `route`, `code` | Requests. Route is `authorize`, `execute`, `health_live`, `health_ready`, or `other` |
| `agentshield_gateway_http_request_duration_seconds` | `route` | Request latency histogram |
| `agentshield_gateway_decisions_total` | `outcome` | `allow`, `deny`, `require_approval` |
| `agentshield_gateway_executions_total` | `tool`, `result` | Tool is a registered adapter or `unregistered`. Result is `completed`, `timeout`, or a failure code such as `circuit_open` |
| `agentshield_gateway_adapter_duration_seconds` | `tool` | Time inside the adapter |
| `agentshield_gateway_analysis_total` | `status` | `clean`, `flagged`, `unavailable` |
| `agentshield_gateway_analysis_findings_total` | `rule_id` | Findings by rule, for example `PI001` |
| `agentshield_relay_events_published_total` | | Events acknowledged by JetStream |
| `agentshield_relay_publish_failures_total` | | Drains that stopped on a publish failure |
| `agentshield_relay_outbox_backlog` | | Events waiting to be published. `-1` when the relay cannot read the outbox |
| `agentshield_relay_outbox_oldest_seconds` | | Age of the oldest waiting event |
| `agentshield_relay_evidence_total` | `result` | `written`, `duplicate`, `dropped`, `retry` |
| `agentshield_relay_reliability_rows_total` | | Reliability minute rows written |
| `agentshield_control_plane_http_requests_total` | `method`, `route`, `code` | Route is the Express pattern, such as `/api/v1/agents/:agentId`, or `unmatched` |
| `agentshield_control_plane_http_request_duration_seconds` | `route` | Request latency histogram |
| `agentshield_intelligence_http_requests_total` | `route`, `code` | Analyzer HTTP requests |
| `agentshield_intelligence_analyze_duration_seconds` | | Time to analyze one request |
| `agentshield_intelligence_items_total`, `_verdicts_total`, `_findings_total` | `verdict`, `rule_id` | Content analyzed and what it found |

The Go and Node processes also export runtime metrics (`go_*`, `process_*`, `agentshield_control_plane_nodejs_*`). Counters with a fixed label set start at zero, so `rate()` and `increase()` see the first event.

## Alerts

`alerts.yml` holds starting thresholds. Tune them to your traffic.

| Alert | Fires when |
| --- | --- |
| `AgentShieldServiceDown` | A service has not answered scrapes for 2 minutes |
| `GatewayServerErrors` | Over 5% of gateway requests return 5xx for 5 minutes |
| `GatewayCircuitOpen` | An open circuit refused calls to a tool |
| `AnalyzerUnavailable` | Over 10% of analyses were unavailable for 10 minutes |
| `PromptInjectionSpike` | More than 20 prompt-injection findings in 15 minutes |
| `OutboxFallingBehind` | The oldest unpublished event is over a minute old for 5 minutes |
| `OutboxUnreadable` | The relay cannot read the outbox |
| `EvidenceWritesFailing` | Evidence bundles are being retried or dropped |

Prometheus evaluates the rules. No Alertmanager is configured, so alerts appear in Prometheus and Grafana but notify nobody. To page someone, add an Alertmanager with your own receivers.

Check the files with promtool:

```powershell
docker run --rm --entrypoint promtool -v "${PWD}/infrastructure/monitoring:/m:ro" prom/prometheus:v3.1.0 check rules /m/alerts.yml
```

## Not included

- Tracing. There is no OpenTelemetry collector and no spans.
- Log shipping.
- Long-term storage. Prometheus keeps 15 days in a local volume.
