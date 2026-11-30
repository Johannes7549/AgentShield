import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from agentshield_sdk.errors import Decision, ExecuteResult, GatewayError  # noqa: E402
from agentshield_sdk.tools import ToolSpec, invoke  # noqa: E402

DECISION = "44444444-4444-4444-8444-444444444444"
APPROVAL = "55555555-5555-4555-8555-555555555555"


class FakeClient:
    """Records gateway calls. execute_errors are raised in order before success."""

    def __init__(self, outcome="allow", execute_errors=(), authorize_error=None):
        self.outcome = outcome
        self.execute_errors = list(execute_errors)
        self.authorize_error = authorize_error
        self.authorized = []
        self.executed = []

    def authorize(self, **kwargs):
        if self.authorize_error:
            raise self.authorize_error
        self.authorized.append(kwargs)
        return Decision(
            decision_id=DECISION,
            outcome=self.outcome,
            explanation={"reason": f"policy says {self.outcome}"},
            idempotency_key="idem-fixed-key-123",
            approval_id=APPROVAL if self.outcome == "require_approval" else None,
            approval_expires_at="2026-12-01T00:00:00Z"
            if self.outcome == "require_approval"
            else None,
        )

    def execute(self, decision_id, key, approval_id=None, arguments=None):
        self.executed.append(
            {"decision_id": decision_id, "approval_id": approval_id, "arguments": arguments}
        )
        if self.execute_errors:
            raise self.execute_errors.pop(0)
        return ExecuteResult(
            decision_id=decision_id, outcome="allow", adapter="http.request", result={"status": 200}
        )


class Clock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds

    def monotonic(self):
        return self.now


def spec(**overrides):
    values = {
        "name": "fetch_page",
        "description": "Fetch a public web page.",
        "tool_name": "http.request",
        "operation": "http.get",
        "parameters": {"type": "object", "properties": {"query": {"type": "object"}}},
    }
    values.update(overrides)
    return ToolSpec(**values)


class SpecTests(unittest.TestCase):
    def test_model_facing_schema(self):
        schema = spec().json_schema()
        self.assertEqual(schema["required"], ["resource"])
        self.assertIn("query", schema["properties"])
        self.assertFalse(schema["additionalProperties"])
        fixed = spec(resource="https://api.example.com/status").json_schema()
        self.assertNotIn("resource", fixed["properties"])
        self.assertNotIn("required", fixed)

    def test_rejects_unsafe_or_unusable_specs(self):
        bad = [
            {"name": "http.request"},
            {"name": "x" * 65},
            {"description": "  "},
            {"tool_name": ""},
            {"resource": ""},
            {"parameters": {"type": "array"}},
            {"parameters": {"type": "object", "properties": {"resource": {"type": "string"}}}},
            {"approval_timeout": -1},
            {"approval_timeout": 7200},
        ]
        for overrides in bad:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                spec(**overrides)


class InvokeTests(unittest.TestCase):
    def test_allow_authorizes_then_executes_the_same_arguments(self):
        client = FakeClient("allow")
        result = json.loads(
            invoke(client, spec(), {"resource": "https://x.example/", "query": {"q": "a"}})
        )
        self.assertEqual(result["outcome"], "allow")
        self.assertEqual(client.authorized[0]["resource"], "https://x.example/")
        self.assertEqual(client.authorized[0]["arguments"], {"query": {"q": "a"}})
        self.assertEqual(client.executed[0]["arguments"], {"query": {"q": "a"}})
        self.assertIsNone(client.executed[0]["approval_id"])

    def test_deny_never_executes(self):
        client = FakeClient("deny")
        result = json.loads(invoke(client, spec(), {"resource": "https://x.example/"}))
        self.assertEqual(result["outcome"], "deny")
        self.assertEqual(result["reason"], "policy says deny")
        self.assertEqual(client.executed, [])

    def test_resource_rules(self):
        client = FakeClient("allow")
        missing = json.loads(invoke(client, spec(), {}))
        self.assertEqual(missing["error"], "resource_required")
        fixed = spec(resource="https://api.example.com/status")
        redirected = json.loads(invoke(client, fixed, {"resource": "https://evil.example/"}))
        self.assertEqual(redirected["error"], "resource_fixed")
        self.assertEqual(client.authorized, [])
        json.loads(invoke(client, fixed, {}))
        self.assertEqual(client.authorized[0]["resource"], "https://api.example.com/status")

    def test_gateway_errors_are_reported_not_raised(self):
        client = FakeClient(
            authorize_error=GatewayError(429, "rate_limited", "tool-call budget exceeded")
        )
        result = json.loads(invoke(client, spec(), {"resource": "r"}))
        self.assertEqual((result["outcome"], result["error"]), ("error", "rate_limited"))
        client = FakeClient(
            "allow", execute_errors=[GatewayError(501, "not_implemented", "no adapter")]
        )
        result = json.loads(invoke(client, spec(), {"resource": "r"}))
        self.assertEqual(result["error"], "not_implemented")

    def test_approval_without_waiting_tells_the_model(self):
        client = FakeClient("require_approval")
        result = json.loads(invoke(client, spec(), {"resource": "r"}))
        self.assertEqual(result["outcome"], "require_approval")
        self.assertEqual(result["approval_id"], APPROVAL)
        self.assertIn("approve", result["message"])
        self.assertEqual(client.executed, [])

    def test_approval_wait_runs_once_approved(self):
        pending = GatewayError(409, "approval_required", "decision requires approval")
        client = FakeClient("require_approval", execute_errors=[pending, pending])
        clock = Clock()
        result = json.loads(
            invoke(
                client,
                spec(approval_timeout=30),
                {"resource": "r"},
                sleep=clock.sleep,
                monotonic=clock.monotonic,
            )
        )
        self.assertEqual(result["outcome"], "allow")
        self.assertEqual(len(client.executed), 3)
        self.assertTrue(all(call["approval_id"] == APPROVAL for call in client.executed))
        self.assertEqual(clock.slept, [2.0, 2.0])

    def test_approval_wait_reports_rejection_expiry_and_timeout(self):
        cases = {
            "rejected": [GatewayError(409, "conflict", "execution cannot be completed")],
            "approval_expired": [GatewayError(409, "approval_expired", "approval has expired")],
        }
        for expected, errors in cases.items():
            with self.subTest(expected=expected):
                client = FakeClient("require_approval", execute_errors=errors)
                clock = Clock()
                result = json.loads(
                    invoke(
                        client,
                        spec(approval_timeout=30),
                        {"resource": "r"},
                        sleep=clock.sleep,
                        monotonic=clock.monotonic,
                    )
                )
                self.assertIn(expected, (result["outcome"], result.get("error")))
        pending = GatewayError(409, "approval_required", "decision requires approval")
        client = FakeClient("require_approval", execute_errors=[pending] * 100)
        clock = Clock()
        result = json.loads(
            invoke(
                client,
                spec(approval_timeout=5),
                {"resource": "r"},
                sleep=clock.sleep,
                monotonic=clock.monotonic,
            )
        )
        self.assertEqual(result["outcome"], "require_approval")
        self.assertIn("in time", result["message"])
        self.assertLessEqual(clock.now, 5.0)


if __name__ == "__main__":
    unittest.main()
