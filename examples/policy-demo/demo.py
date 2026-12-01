"""Four tool calls against a local gateway: allowed, denied, held for approval, and forged.

Run it after the Quickstart with this organization policy:

    {"permissions": {"allowed": ["sample.echo"],
                     "denied": ["database.delete"],
                     "approval_required": ["payments.refund"]}}

    python examples/policy-demo/demo.py --seed-file agent.seed \
        --agent-id "$AGENT_ID" --organization-id "$ORGANIZATION_ID"

Every call goes to the gateway; nothing runs in this process. The forged call signs
with a fresh key that was never registered, so the gateway rejects it before policy.
"""

from __future__ import annotations

import argparse
import secrets
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

from agentshield_sdk import Client, GatewayError  # noqa: E402


def attempt(client: Client, operation: str, *, execute: bool = False) -> str:
    try:
        decision = client.authorize(
            tool_name="sample.echo",
            operation=operation,
            resource="demo",
            arguments={},
            execution_id=str(uuid.uuid4()),
            idempotency_key="demo-" + secrets.token_hex(8),
        )
    except GatewayError as exc:
        return f"REJECT  {operation:<16} {exc.status} {exc.code}: signed with an unregistered key"

    rule = decision.explanation.get("matched_rule", "")
    if decision.outcome == "allow":
        if not execute:
            return f"ALLOW   {operation:<16} {rule}"
        result = client.execute(decision.decision_id, decision.idempotency_key)
        status = (result.analysis or {}).get("status", "n/a")
        return f"ALLOW   {operation:<16} {rule} -> executed (content scan: {status})"
    if decision.outcome == "deny":
        return f"DENY    {operation:<16} {rule}"
    approval = (decision.approval_id or "")[:8]
    return f"HOLD    {operation:<16} {rule} -> waiting for a person (approval {approval})"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed-file", type=Path, required=True)
    parser.add_argument("--agent-id", required=True)
    parser.add_argument("--organization-id", required=True)
    parser.add_argument("--gateway", default="http://127.0.0.1:8081")
    args = parser.parse_args()

    def client(seed: bytes) -> Client:
        return Client(
            gateway=args.gateway,
            agent_id=args.agent_id,
            organization_id=args.organization_id,
            seed=seed,
        )

    agent = client(args.seed_file.read_bytes())
    print(attempt(agent, "sample.echo", execute=True))
    print(attempt(agent, "database.delete"))
    print(attempt(agent, "payments.refund"))
    print(attempt(client(secrets.token_bytes(32)), "sample.echo"))


if __name__ == "__main__":
    main()
