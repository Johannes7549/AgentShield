import assert from "node:assert/strict";
import test from "node:test";
import { assignableRoles, can, type Role } from "./permissions";

test("each role sees what the control plane allows it", () => {
  const expected: Record<Role, string[]> = {
    owner: [
      "agents.register",
      "agents.manage",
      "approvals.decide",
      "policies.edit",
      "chaos.run",
      "events.read",
      "incidents.read",
      "audit.read",
      "members.manage",
      "alerts.read",
      "alerts.manage",
      "evidence.read",
      "metrics.read",
      "lab.run",
    ],
    admin: [
      "agents.register",
      "agents.manage",
      "approvals.decide",
      "policies.edit",
      "chaos.run",
      "events.read",
      "incidents.read",
      "audit.read",
      "members.manage",
      "alerts.read",
      "alerts.manage",
      "evidence.read",
      "metrics.read",
      "lab.run",
    ],
    operator: ["agents.register", "events.read", "metrics.read"],
    auditor: ["events.read", "incidents.read", "audit.read", "alerts.read", "evidence.read", "metrics.read"],
    approver: ["approvals.decide"],
  };
  const all = expected.owner;
  for (const [role, allowed] of Object.entries(expected) as [Role, string[]][]) {
    for (const capability of all) {
      assert.equal(can(role, capability as never), allowed.includes(capability), `${role} ${capability}`);
    }
  }
  assert.equal(can(undefined, "audit.read"), false);
});

test("only an owner can assign the owner role", () => {
  assert.ok(assignableRoles("owner").includes("owner"));
  assert.ok(!assignableRoles("admin").includes("owner"));
  assert.deepEqual(assignableRoles("operator"), []);
  assert.deepEqual(assignableRoles(undefined), []);
});
