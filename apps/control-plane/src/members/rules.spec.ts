import { refuseMemberChange, refuseNewMember } from "./rules";

const base = {
  actorRole: "owner" as const,
  actorUserId: "actor",
  targetUserId: "target",
  targetRole: "operator" as const,
  targetStatus: "active" as const,
  activeOwners: 1,
};

describe("member rules", () => {
  it("lets an owner or admin change a non-owner", () => {
    expect(refuseMemberChange({ ...base, change: { role: "approver" } })).toBeNull();
    expect(refuseMemberChange({ ...base, actorRole: "admin", change: { status: "disabled" } })).toBeNull();
  });

  it("refuses roles that do not manage members", () => {
    for (const actorRole of ["operator", "auditor", "approver"] as const) {
      expect(refuseMemberChange({ ...base, actorRole, change: { role: "auditor" } })).toBe("insufficient role");
      expect(refuseNewMember(actorRole, "auditor")).toBe("insufficient role");
    }
  });

  it("refuses changes to yourself", () => {
    expect(refuseMemberChange({ ...base, targetUserId: "actor", change: { role: "admin" } })).toMatch(/your own/);
    expect(refuseMemberChange({ ...base, targetUserId: "actor", change: { status: "disabled" } })).toMatch(/your own/);
  });

  it("keeps the owner role in owners' hands", () => {
    expect(refuseMemberChange({ ...base, actorRole: "admin", change: { role: "owner" } })).toMatch(/only an owner/);
    expect(
      refuseMemberChange({ ...base, actorRole: "admin", targetRole: "owner", activeOwners: 2, change: { status: "disabled" } }),
    ).toMatch(/only an owner/);
    expect(refuseNewMember("admin", "owner")).toMatch(/only an owner/);
    expect(refuseNewMember("owner", "owner")).toBeNull();
    expect(refuseNewMember("admin", "approver")).toBeNull();
  });

  it("keeps at least one active owner", () => {
    const lastOwner = { ...base, targetRole: "owner" as const, activeOwners: 1 };
    expect(refuseMemberChange({ ...lastOwner, change: { role: "admin" } })).toMatch(/keep an active owner/);
    expect(refuseMemberChange({ ...lastOwner, change: { status: "disabled" } })).toMatch(/keep an active owner/);
    expect(refuseMemberChange({ ...lastOwner, activeOwners: 2, change: { role: "admin" } })).toBeNull();
    // A disabled owner does not count, so re-enabling it is always allowed.
    expect(refuseMemberChange({ ...lastOwner, targetStatus: "disabled", change: { status: "active" } })).toBeNull();
    // Keeping the owner role is not a loss.
    expect(refuseMemberChange({ ...lastOwner, change: { role: "owner" } })).toBeNull();
  });
});
