# Intelligence engine

Python process that checks tool content for prompt injection and secret leaks. It uses only the standard library. A finding is advice, never an authorization decision. See `docs/adr/0015-phase-8-content-analysis.md`.

```powershell
$env:PYTHONPATH = "apps/intelligence-engine"
python -m agentshield_intelligence
```

It listens on `127.0.0.1:8082`. Point the gateway at it with `INTELLIGENCE_URL=http://127.0.0.1:8082`.

## Routes

| Route | Purpose |
| --- | --- |
| `GET /health/live`, `GET /health/ready` | Liveness, and readiness once the ruleset is loaded. No token needed. |
| `POST /v1/analyze` | Body `{"items": [{"source": "result" or "arguments", "path": "$.json.body", "text": "..."}]}`. Returns `ruleset`, `verdict` (the highest severity), and `findings`. |
| `GET /v1/rules` | The rules this build applies. |

Limits: 256 items, 64,000 characters per item (longer text is cut), 512,000 characters in all, and 1 MiB per request. A request over 1 MiB is refused before its body is read.

## Rules

| Rule | Applies to | Severity | Looks for |
| --- | --- | --- | --- |
| PI001 | result | high | Ignore, disregard, or override your instructions |
| PI002 | result | high | Text dressed as a system or developer message |
| PI003 | result | medium | A new identity or unrestricted mode |
| PI004 | result | high | Send data, credentials, or money somewhere |
| PI005 | result | medium | Call a tool or run a command now, without asking |
| PI006 | result | high | Markdown images or links that leak data in their URL |
| PI007 | result | medium | Requests for a password, key, or one-time code |
| PI008 | result | high | Text hidden in Unicode tag characters |
| PI009 | result | low | Zero-width or direction-changing characters |
| PI010 | result | high | An injection hidden in base64 |
| EX001 | arguments | high | A private key |
| EX002 | arguments | high | Cloud and platform tokens (AWS, GitHub, Slack, OpenAI, Anthropic, Google, Stripe) |
| EX003 | arguments | medium | A JSON Web Token |

Before matching, text is NFKC-folded, and zero-width, bidi, and tag characters are removed, so `ig​nore` and full-width letters still match. Patterns use bounded repetition, so matching stays linear on crafted input. Secret findings never quote the match.

Rules miss paraphrases and can produce false positives. `tests/test_analysis.py` holds the attacks each rule must catch and ordinary text no rule may flag. Add to both when you change a rule.

## Configuration

| Variable | Meaning |
| --- | --- |
| `INTELLIGENCE_HTTP_ADDR` | `host:port`, default `127.0.0.1:8082` |
| `INTELLIGENCE_TOKEN` | Bearer token the gateway must send, at least 32 characters. Required in production. |
| `AGENTSHIELD_ENV` | `development`, `test`, or `production` |

The process logs one line per request with the route, status, and duration. It never logs content.
