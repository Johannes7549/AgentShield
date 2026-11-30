import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "integrations" / "crewai"))
sys.path.insert(0, str(ROOT / "tests"))

from test_sdk_tools import FakeClient  # noqa: E402

HAVE_CREWAI = importlib.util.find_spec("crewai") is not None


@unittest.skipUnless(HAVE_CREWAI, "crewai is not installed")
class CrewAIGatewayTests(unittest.TestCase):
    def setUp(self):
        from agentshield_crewai import GatewayCrewTool, ToolSpec, args_model, gateway_crew_tools

        self.GatewayCrewTool = GatewayCrewTool
        self.ToolSpec = ToolSpec
        self.args_model = args_model
        self.gateway_crew_tools = gateway_crew_tools
        self.spec = ToolSpec(
            name="fetch_page",
            description="Fetch a public web page.",
            tool_name="http.request",
            operation="http.get",
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "object", "description": "Query parameters"},
                    "limit": {"type": "integer"},
                },
            },
        )

    def test_a_crew_tool_call_goes_through_the_gateway(self):
        client = FakeClient("allow")
        tool = self.GatewayCrewTool(client, self.spec)
        content = tool.run(resource="https://x.example/", query={"q": "a"})
        self.assertEqual(json.loads(content)["outcome"], "allow")
        self.assertEqual(client.authorized[0]["resource"], "https://x.example/")
        # limit was not given, so it is not sent.
        self.assertEqual(client.executed[0]["arguments"], {"query": {"q": "a"}})

    def test_approval_and_deny_are_reported_and_nothing_runs(self):
        for outcome in ("deny", "require_approval"):
            with self.subTest(outcome=outcome):
                client = FakeClient(outcome)
                content = self.GatewayCrewTool(client, self.spec).run(resource="https://x.example/")
                self.assertEqual(json.loads(content)["outcome"], outcome)
                self.assertEqual(client.executed, [])

    def test_argument_model(self):
        model = self.args_model(self.spec)
        fields = model.model_fields
        self.assertTrue(fields["resource"].is_required())
        self.assertFalse(fields["limit"].is_required())
        model(resource="https://x.example/", limit=3)
        with self.assertRaises(ValueError):
            model(resource="https://x.example/", url="https://elsewhere.example/")
        with self.assertRaises(ValueError):
            model(limit=3)

    def test_no_local_function_can_be_attached(self):
        with self.assertRaises(TypeError):
            self.GatewayCrewTool(FakeClient(), self.spec, func=lambda **_: "ran locally")
        with self.assertRaises(TypeError):
            self.GatewayCrewTool(object(), self.spec)

    def test_tools_work_in_an_agent_definition(self):
        from crewai import Agent

        tools = self.gateway_crew_tools(FakeClient(), [self.spec])
        agent = Agent(
            role="Researcher",
            goal="Read pages safely",
            backstory="Uses AgentShield",
            tools=tools,
            llm="gpt-4o-mini",
        )
        self.assertEqual([tool.name for tool in agent.tools], ["fetch_page"])
        with self.assertRaises(ValueError):
            self.gateway_crew_tools(FakeClient(), [self.spec, self.spec])


if __name__ == "__main__":
    unittest.main()
