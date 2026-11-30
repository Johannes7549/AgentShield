# Benchmarks

The benchmarks measure the work AgentShield adds to a tool call. They do not measure throughput under load. The gateway limits each agent to 60 requests and 30 calls per tool per minute, so a single-agent load test only measures the rate limiter. A fleet test needs many registered agents and is not included.

## Run

```powershell
# Go: policy evaluation, signature verification, and authorization in memory
.tools/go/bin/go test -run '^$' -bench . -benchtime 2s -count 5 ./runtime/gateway/internal/authz/ ./runtime/policy-engine/ ./runtime/identity/

# Python: the content analyzer
$env:PYTHONPATH = "apps/intelligence-engine"
python benchmarks/analyzer_bench.py
```

| Benchmark | Where | Measures |
| --- | --- | --- |
| `BenchmarkEvaluate` | `runtime/policy-engine` | One decision against an organization and an agent policy. `small` has 5 entries per list, `large` 200 |
| `BenchmarkVerify` | `runtime/identity` | Verifying the Ed25519 signature on a 1 KiB request |
| `BenchmarkAuthorize` | `runtime/gateway/internal/authz` | A full signed authorization with every dependency in memory: parsing, principal lookup, signature, nonce, policy, and the decision record. Requests are signed before the timer starts. No PostgreSQL or Redis round trip |
| `analyzer_bench.py` | `benchmarks/` | Parsing and analyzing tool results of several sizes with the full rule set, without HTTP |

## Baseline

Recorded on 2026-11-30, revision `feat/observability`.

- Machine: laptop, Intel Core i5-11320H (4 cores, 8 threads), Windows 11.
- Software: Go 1.23, Python 3.12.4.
- Conditions: the full Compose stack was running at the same time. The laptop throttles under sustained load. The first of five runs was 25 to 40% faster than the other four, so the figures below are medians of the five. Compare numbers taken on the same machine, not across machines.

### Go

| Benchmark | Median | Memory | Allocations |
| --- | --- | --- | --- |
| `Evaluate/small` | 13.8 µs | 2.4 KB | 4 |
| `Evaluate/large` | 565 µs | 125 KB | 47 |
| `Verify` | 80.9 µs | 432 B | 6 |
| `Authorize/allow` | 126 µs | 12.4 KB | 240 |
| `Authorize/deny` | 127 µs | 12.4 KB | 240 |
| `Authorize/require_approval` | 138 µs | 12.4 KB | 240 |

Signature verification is most of an in-memory authorization. Most of `Evaluate` is re-validating both documents on every call. That is deliberate, and ADR 0017 says when it would be worth changing.

### Analyzer

| Case | p50 | p95 | Throughput |
| --- | --- | --- | --- |
| Clean, 1 KiB | 0.27 ms | 0.30 ms | 3.9 MB/s |
| Clean, 16 KiB | 4.1 ms | 4.2 ms | 4.0 MB/s |
| Clean, 64 KiB (the per-item limit) | 16.9 ms | 21.9 ms | 3.8 MB/s |
| Injection inside 16 KiB | 5.2 ms | 5.4 ms | 3.1 MB/s |
| Base64-hidden injection | 0.31 ms | 0.75 ms | 1.9 MB/s |
| 32 items of 2 KiB | 32.1 ms | 52.3 ms | 2.0 MB/s |

Time grows linearly with content size, as the bounded patterns intend. At the 512 KB request limit, analysis takes about 130 ms. The gateway's analysis deadline should allow for the largest results its tools return.

### End to end

25 signed authorizations that were denied, sent one at a time by the Python SDK to the containerized gateway on the same machine. Each includes PostgreSQL, Redis, and the HTTP round trip.

| p50 | p95 | Max |
| --- | --- | --- |
| 8.0 ms | 9.8 ms | 18.4 ms |

The gateway's own histogram, `agentshield_gateway_http_request_duration_seconds{route="authorize"}`, reported a median of about 6 ms for the same kind of traffic. The rest is the client and Docker's port forwarding. The in-memory figure above (about 0.13 ms) shows that nearly all of the server time is the database and Redis.
