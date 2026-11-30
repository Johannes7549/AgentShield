import { ServerCodeBlock } from 'fumadocs-ui/components/codeblock.rsc';
import { Tab, Tabs } from 'fumadocs-ui/components/tabs';

/**
 * Every sample uses the public API of the SDKs and integrations exactly as
 * implemented in sdk/ and integrations/. Placeholders are upper-case names.
 */
const SAMPLES: { label: string; lang: string; code: string }[] = [
  {
    label: 'Python',
    lang: 'python',
    code: `from pathlib import Path

from agentshield_sdk import ApprovalRequired, Client, Denied

client = Client(
    gateway="http://127.0.0.1:8081",
    agent_id=AGENT_ID,
    organization_id=ORGANIZATION_ID,
    seed=Path("agent.seed").read_bytes(),  # 32-byte Ed25519 seed. Never sent.
)

try:
    executed = client.call_tool(
        tool_name="sample.echo",
        operation="sample.echo",
        resource="demo",
        arguments={},
    )
    print(executed.adapter, executed.result)
except Denied as exc:
    print("denied:", exc.decision.explanation["reason"])
except ApprovalRequired as exc:
    print("waiting for a person:", exc.decision.approval_id)`,
  },
  {
    label: 'TypeScript',
    lang: 'ts',
    code: `import { readFileSync } from "node:fs";
import { ApprovalRequired, Client, Denied } from "@agentshield/sdk";

const client = new Client({
  gateway: "http://127.0.0.1:8081",
  agentId: process.env.AGENT_ID!,
  organizationId: process.env.ORGANIZATION_ID!,
  seed: readFileSync("agent.seed"), // 32 bytes. Never sent.
});

try {
  const executed = await client.callTool({
    toolName: "http.request",
    operation: "http.get",
    resource: "https://api.github.com/repos/octo/hello",
    arguments: { headers: { Accept: "application/json" } },
  });
  console.log(executed.result, executed.warning ?? "");
} catch (error) {
  if (error instanceof Denied || error instanceof ApprovalRequired) {
    console.log(error.decision.outcome, error.decision.explanation.reason);
  } else throw error;
}`,
  },
  {
    label: 'LangChain',
    lang: 'python',
    code: `from agentshield_langchain import GatewayTool, ToolSpec

fetch_page = GatewayTool(
    client,
    ToolSpec(
        name="fetch_page",
        description="Fetch a public web page over HTTPS.",
        tool_name="http.request",
        operation="http.get",
        parameters={"type": "object", "properties": {"query": {"type": "object"}}},
        approval_timeout=300,  # wait up to five minutes for a person
    ),
)

# No func or coroutine can be attached: the call only runs in the gateway.
model_with_tools = model.bind_tools([fetch_page])`,
  },
  {
    label: 'CrewAI',
    lang: 'python',
    code: `from agentshield_crewai import ToolSpec, gateway_crew_tools
from crewai import Agent

tools = gateway_crew_tools(client, [
    ToolSpec(
        name="fetch_page",
        description="Fetch a public web page over HTTPS.",
        tool_name="http.request",
        operation="http.get",
        parameters={"type": "object", "properties": {"query": {"type": "object"}}},
    ),
])

researcher = Agent(role="Researcher", goal=GOAL, backstory=BACKSTORY, tools=tools)`,
  },
  {
    label: 'LangGraph',
    lang: 'python',
    code: `from agentshield_langgraph import GatewayToolNode

# Each tool call in the last message goes through client.call_tool.
# Calls must carry "resource"; "operation" defaults to the tool name.
graph.add_node("tools", GatewayToolNode(client))`,
  },
  {
    label: 'MCP',
    lang: 'bash',
    code: `export PYTHONPATH="sdk/python:integrations/mcp"
export AGENTSHIELD_GATEWAY="http://127.0.0.1:8081"
export AGENTSHIELD_AGENT_ID="<agent-uuid>"
export AGENTSHIELD_ORGANIZATION_ID="<organization-uuid>"
export AGENTSHIELD_SEED_FILE="$HOME/.agentshield/agent.seed"
export AGENTSHIELD_TOOLS="sample.echo,http.request"

# stdio server: initialize, tools/list, ping, tools/call
python -m agentshield_mcp`,
  },
];

export function CodeSamples() {
  return (
    <Tabs items={SAMPLES.map((sample) => sample.label)} className="my-0">
      {SAMPLES.map((sample) => (
        <Tab key={sample.label} value={sample.label}>
          <ServerCodeBlock lang={sample.lang} code={sample.code} />
        </Tab>
      ))}
    </Tabs>
  );
}
