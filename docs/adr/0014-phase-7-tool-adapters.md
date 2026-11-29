# ADR 0014: Phase 7 tool adapters and the HTTP tool

- Status: Accepted
- Date: 2026-11-29

## Context

Through Phase 6, execute ran only `sample.echo`, and the check was hard-coded in the gateway. Any other tool returned 501, so AgentShield could not stand in front of a real side effect. Three gaps blocked a real tool:

1. Execute knew the operation and resource but not the arguments. Only a redacted copy and a hash of the arguments are stored.
2. The adapter ran inside the transaction that recorded completion. If that commit failed after a real call, the execution stayed `running` and a retry would repeat the side effect.
3. There was no place to register a tool, configure it, or keep its credentials out of the agent's hands.

## Decision

**Registry.** The gateway holds a registry that maps a tool name to one adapter. An adapter declares its operations, whether it uses arguments, and its deadline. It validates a call before anything is claimed, and runs it. A tool or operation with no adapter stays HTTP 501. `sample.echo` is always registered. Other adapters are enabled by the JSON file named in `GATEWAY_TOOLS_CONFIG`, and unknown fields in that file are refused.

**Arguments are bound by hash, not stored.** Execute accepts an optional `arguments` object. For an adapter that uses arguments, the gateway computes the canonical hash the same way authorize did and compares it with `tool_invocations.arguments_hash`. A mismatch is 409 `conflict`, and nothing is claimed. Omitted arguments are the empty object. The raw arguments are never written to PostgreSQL. The execute body is signed like every other agent request.

**At most once.** `Finish` has three steps:

1. In one transaction: lock the execution, return the stored result if it completed, consume a presented approval, check the circuit, and write `dispatched_at`. A circuit error rolls the whole step back, so the execution and the approval stay usable.
2. Run the adapter outside any transaction.
3. In a second transaction: write `completed` with the redacted result and append `tool.executed`, or write `failed` with the failure kind (`timeout`, `rejected`, or `adapter_error`) and append `tool.failed`.

An execution that is `failed`, or that has `dispatched_at` without an outcome, is refused with 409. The agent must authorize a new execution. Circuit bookkeeping after dispatch is best effort and cannot hide the outcome of a call that already ran.

**`http.request`.** The first real adapter. Operations are `http.get`, `http.head`, `http.post`, `http.put`, `http.patch`, and `http.delete`. The resource is the canonical URL `scheme://host[:port]/path`.

- **Resource form.** The URL has no userinfo, query, or fragment, and no dot segments. A second spelling of the URL is refused. Policy resource rules compare exactly, so one URL has one spelling.
- **Hosts.** Only hosts listed in the tools file are reachable. HTTPS is required unless `allow_insecure_http` is set, and production refuses that setting.
- **Network checks.** The dialer checks the resolved address before connecting. Loopback, private, link-local, CGNAT, multicast, documentation, and NAT64 ranges are refused. This holds even when DNS changes between lookups. `allow_private_networks` turns the check off for development, and production refuses it. Proxy environment variables are ignored.
- **Redirects** are not followed. A 3xx comes back as the result.
- **Arguments** are `query` (string or string-list values), `headers` (only `Accept`, `Accept-Language`, `If-Match`, `If-None-Match`), and `body` (JSON, at most 256 KiB, only for post, put, and patch). Any other key is refused.
- **Credentials** are injected per host from environment variables that the tools file names. The agent cannot set `Authorization`, cookies, or `Host`.
- **Responses** are read up to `max_response_bytes`: 256 KiB by default, 4 MiB at most. A longer body is cut off and the result says `truncated: true`. JSON bodies are returned parsed, other UTF-8 as text, and binary as base64. Only a short list of response headers is returned, and `Set-Cookie` is dropped.
- **Deadline.** The default is 5 seconds, and the tools file can set up to 30.

The stored result is redacted with the same key rules as arguments. A repeated execute returns that redacted copy. The first execute returns the live result.

## Consequences

- An HTTP API can sit behind AgentShield, with policy, approval, budgets, the circuit, and the audit chain applied to it.
- A retry after a timeout or a gateway crash needs a new decision. That trades availability for never repeating a side effect.
- The Python and TypeScript `call_tool` send the authorized arguments to execute. A caller that executes an approved decision must pass the same arguments.
- Policy resource rules are exact. Allowing a whole host is done with the tools file host list and an action-level allow, not with a resource wildcard. A prefix rule would need a change to ADR 0004.
- `executions.metadata` now carries `dispatched_at`, `adapter`, and on failure `failure`. No migration is needed because the column is already JSON.

## Alternatives

- **Storing raw arguments** so execute could load them was rejected, because tool arguments often carry secrets and the schema deliberately stores only a redacted copy.
- **Keeping the adapter inside the completion transaction** was rejected, because a failed commit after a real call would allow a second call.
- **Following redirects with a check at each hop** was rejected. Returning the 3xx keeps the decision tied to the URL policy saw.
- **A generic shell or SQL adapter** was not added in this phase. Each needs its own design for the scope it is limited to.
