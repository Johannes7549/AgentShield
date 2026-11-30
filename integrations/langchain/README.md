# LangChain integration

Status: implemented.

## Install

From the repository root:

```powershell
python -m pip install ./sdk/python ./integrations/langchain
```

`GatewayTool` is a LangChain `BaseTool` with no local function. When a LangChain or LangGraph agent calls it, the call goes through `authorize` and `execute` on the AgentShield gateway. Policy, approval, budgets, content analysis, and the audit chain all apply, and the tool runs only in a gateway adapter.

```python
from agentshield_langchain import GatewayTool, ToolSpec
from agentshield_sdk import Client

client = Client(gateway="http://127.0.0.1:8081", agent_id=AGENT_ID, organization_id=ORG_ID, seed=SEED)

fetch_page = GatewayTool(
    client,
    ToolSpec(
        name="fetch_page",
        description="Fetch a public web page over HTTPS.",
        tool_name="http.request",
        operation="http.get",
        parameters={"type": "object", "properties": {"query": {"type": "object"}}},
    ),
)

agent = create_agent(model, [fetch_page])  # langchain.agents, or model.bind_tools([fetch_page])
```

`gateway_tools(client, specs)` builds several tools and checks that their names are unique.

## The spec

| Field | Meaning |
| --- | --- |
| `name` | What the model sees. Letters, digits, `_`, `-`, at most 64 characters, so OpenAI, Anthropic, and Gemini all accept it. |
| `description` | How the model decides to use the tool. Required. |
| `tool_name`, `operation` | What the gateway authorizes, for example `http.request` and `http.get`. |
| `resource` | Optional. When set, every call uses it and the model cannot change it. When unset, the model must pass `resource`, and policy checks it. |
| `parameters` | JSON Schema object for the other arguments. |
| `approval_timeout` | Seconds to wait for a person to approve a held call, up to 3600. With `0`, the tool returns at once and tells the model the call is waiting. |

## What the model gets back

Every outcome is a JSON tool result, not an exception, so the model can read it and explain it to the user:

- `allow`: the adapter result, plus `analysis` and a `warning` when the intelligence engine flagged the content.
- `deny`: the policy reason, and an instruction not to reach the same result another way.
- `require_approval`: the approval id and expiry. With `approval_timeout`, the tool waits, polling every two seconds. It runs the call once a person approves, or reports `rejected`, `approval_expired`, or that no one decided in time.
- `error`: the gateway's error code, for example `rate_limited` or `circuit_open`.

The constructor takes only a client and a spec. Passing `func`, `coroutine`, or any other field is a `TypeError`, so there is no way to attach code that runs outside the gateway. Async agents are supported: `ainvoke` runs the call on a worker thread.

Requires `langchain-core` 0.3 or later.
