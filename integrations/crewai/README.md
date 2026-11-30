# CrewAI integration

Status: implemented.

## Install

From the repository root:

```powershell
python -m pip install ./sdk/python ./integrations/crewai
```

`GatewayCrewTool` is a CrewAI `BaseTool` with no local function. When an agent in a crew uses it, the call goes through `authorize` and `execute` on the AgentShield gateway. Policy, approval, budgets, content analysis, and the audit chain all apply, and the tool runs only in a gateway adapter.

```python
from agentshield_crewai import ToolSpec, gateway_crew_tools
from agentshield_sdk import Client
from crewai import Agent

client = Client(gateway="http://127.0.0.1:8081", agent_id=AGENT_ID, organization_id=ORG_ID, seed=SEED)

tools = gateway_crew_tools(client, [
    ToolSpec(
        name="fetch_page",
        description="Fetch a public web page over HTTPS.",
        tool_name="http.request",
        operation="http.get",
        parameters={"type": "object", "properties": {"query": {"type": "object"}}},
        approval_timeout=300,
    ),
])

researcher = Agent(role="Researcher", goal="...", backstory="...", tools=tools)
```

The spec is the same `agentshield_sdk.tools.ToolSpec` the LangChain integration uses. The [LangChain README](../langchain/README.md) describes its fields and the JSON results the model gets for allow, deny, approval, and errors.

CrewAI shows the model a Pydantic model of the arguments. `args_model(spec)` builds it from the spec's JSON Schema. It refuses unknown arguments, and arguments the model left out are not sent to the gateway.

The constructor takes only a client and a spec, so no local function can be attached. A crew agent's identity is the AgentShield agent whose key the client signs with. Give each crew its own agent and policy when they need different permissions.

Requires `crewai` 0.100 or later.
