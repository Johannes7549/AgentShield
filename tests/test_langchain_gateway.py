import asyncio
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "integrations" / "langchain"))
sys.path.insert(0, str(ROOT / "tests"))

from test_sdk_tools import FakeClient  # noqa: E402

HAVE_LANGCHAIN = importlib.util.find_spec("langchain_core") is not None


@unittest.skipUnless(HAVE_LANGCHAIN, "langchain-core is not installed")
class LangChainGatewayTests(unittest.TestCase):
    def setUp(self):
        from agentshield_langchain import GatewayTool, ToolSpec, gateway_tools

        self.GatewayTool = GatewayTool
        self.ToolSpec = ToolSpec
        self.gateway_tools = gateway_tools
        self.spec = ToolSpec(
            name="fetch_page",
            description="Fetch a public web page.",
            tool_name="http.request",
            operation="http.get",
            parameters={"type": "object", "properties": {"query": {"type": "object"}}},
        )

    def test_a_model_tool_call_goes_through_the_gateway(self):
        from langchain_core.messages import ToolMessage

        client = FakeClient("allow")
        tool = self.GatewayTool(client, self.spec)
        message = tool.invoke(
            {
                "type": "tool_call",
                "id": "call-1",
                "name": "fetch_page",
                "args": {"resource": "https://x.example/", "query": {"q": "a"}},
            }
        )
        self.assertIsInstance(message, ToolMessage)
        self.assertEqual(message.tool_call_id, "call-1")
        self.assertEqual(json.loads(message.content)["outcome"], "allow")
        self.assertEqual(client.authorized[0]["operation"], "http.get")
        self.assertEqual(client.executed[0]["arguments"], {"query": {"q": "a"}})

    def test_deny_is_content_the_model_reads_and_nothing_runs(self):
        client = FakeClient("deny")
        content = self.GatewayTool(client, self.spec).invoke({"resource": "https://x.example/"})
        self.assertEqual(json.loads(content)["outcome"], "deny")
        self.assertEqual(client.executed, [])

    def test_async_agents_work(self):
        client = FakeClient("allow")
        content = asyncio.run(
            self.GatewayTool(client, self.spec).ainvoke({"resource": "https://x.example/"})
        )
        self.assertEqual(json.loads(content)["outcome"], "allow")

    def test_schema_the_model_sees(self):
        from langchain_core.utils.function_calling import convert_to_openai_tool

        function = convert_to_openai_tool(self.GatewayTool(FakeClient(), self.spec))["function"]
        self.assertEqual(function["name"], "fetch_page")
        self.assertEqual(function["parameters"]["required"], ["resource"])
        fixed = self.ToolSpec(
            name="status",
            description="Service status.",
            tool_name="http.request",
            operation="http.get",
            resource="https://api.example.com/status",
        )
        parameters = convert_to_openai_tool(self.GatewayTool(FakeClient(), fixed))["function"][
            "parameters"
        ]
        self.assertNotIn("resource", parameters.get("properties", {}))

    def test_no_local_function_can_be_attached(self):
        for extra in (
            {"func": lambda **_: "ran locally"},
            {"coroutine": None},
            {"callbacks": None},
        ):
            with self.subTest(extra=list(extra)), self.assertRaises(TypeError):
                self.GatewayTool(FakeClient(), self.spec, **extra)
        with self.assertRaises(TypeError):
            self.GatewayTool(object(), self.spec)
        with self.assertRaises(TypeError):
            self.GatewayTool(FakeClient(), {"name": "fetch_page"})

    def test_toolkit_names_are_unique(self):
        tools = self.gateway_tools(FakeClient(), [self.spec])
        self.assertEqual([tool.name for tool in tools], ["fetch_page"])
        with self.assertRaises(ValueError):
            self.gateway_tools(FakeClient(), [self.spec, self.spec])


if __name__ == "__main__":
    unittest.main()
