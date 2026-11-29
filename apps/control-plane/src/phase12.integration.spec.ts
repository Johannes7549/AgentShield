import { randomUUID } from "crypto";
import { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import { Pool } from "pg";
import request from "supertest";
import { AppModule } from "./app.module";
import { hashPassword } from "./auth/passwords";
import { applicationOptions, configureApp } from "./http/configure-app";
import { hashInvitationToken } from "./invitations/tokens";
import { MAILER, MemoryMailer } from "./mail/mailer";
import { removeTestOrganization } from "./testing/cleanup";

const databaseUrl =
  process.env.AGENTSHIELD_TEST_DATABASE_URL ??
  "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable";

const PASSWORD = "local-test-password";

describe("invitations and forced password changes", () => {
  let app: INestApplication | undefined;
  let pool: Pool | undefined;
  let organizationId = "";
  let slug = "";
  let ownerToken = "";
  const mailer = new MemoryMailer();

  beforeAll(async () => {
    if (!databaseUrl.includes("127.0.0.1") && !databaseUrl.includes("localhost")) {
      return;
    }
    const probe = new Pool({ connectionString: databaseUrl, connectionTimeoutMillis: 1000 });
    try {
      await probe.query("SELECT 1 FROM member_invitations LIMIT 0");
    } catch {
      // No database, or one without 0005.
      return;
    } finally {
      await probe.end();
    }
    process.env.AGENTSHIELD_ENV = "test";
    process.env.DATABASE_URL = databaseUrl;
    process.env.DASHBOARD_URL = "http://127.0.0.1:3000";
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(MAILER)
      .useValue(mailer)
      .compile();
    app = moduleRef.createNestApplication(applicationOptions);
    configureApp(app);
    await app.init();
    pool = new Pool({ connectionString: databaseUrl });

    slug = `p12-${randomUUID().slice(0, 8)}`;
    organizationId = (
      await pool.query<{ id: string }>(`INSERT INTO organizations (name, slug) VALUES ('Acme Robotics', $1) RETURNING id::text`, [slug])
    ).rows[0].id;
    await insertMember(pool, organizationId, `${slug}-owner@example.com`, await hashPassword(PASSWORD), "owner", false);
    ownerToken = await login(app, `${slug}-owner@example.com`, PASSWORD);
  });

  afterAll(async () => {
    await app?.close();
    delete process.env.DASHBOARD_URL;
    if (pool && organizationId) {
      try {
        await removeTestOrganization(pool, organizationId, `${slug}-`);
      } finally {
        await pool.end();
      }
    }
  });

  it("lets a session with a temporary password do nothing but replace it", async () => {
    if (!app || !pool) {
      return;
    }
    const server = app.getHttpServer();
    const email = `${slug}-temp@example.com`;
    await insertMember(pool, organizationId, email, await hashPassword(PASSWORD), "admin", true);

    const signIn = await request(server).post("/api/v1/sessions").send({ email, password: PASSWORD });
    expect(signIn.status).toBe(201);
    expect(signIn.body.password_change_required).toBe(true);
    const token = signIn.body.token as string;

    for (const [method, path] of [
      ["get", "/api/v1/agents"],
      ["get", "/api/v1/members"],
      ["post", "/api/v1/members"],
      ["get", "/api/v1/policies"],
    ] as const) {
      const blocked = await request(server)[method](path).set("Authorization", `Bearer ${token}`).send({});
      expect(blocked.status).toBe(403);
      expect(blocked.body.error.code).toBe("password_change_required");
    }
    const current = await request(server).get("/api/v1/sessions/current").set("Authorization", `Bearer ${token}`);
    expect(current.status).toBe(200);
    expect(current.body.must_change_password).toBe(true);

    const changed = await request(server)
      .post("/api/v1/sessions/current/password")
      .set("Authorization", `Bearer ${token}`)
      .send({ current_password: PASSWORD, new_password: "picked-by-the-admin" });
    expect(changed.status).toBe(204);
    expect((await request(server).get("/api/v1/agents").set("Authorization", `Bearer ${token}`)).status).toBe(200);
    const again = await request(server).post("/api/v1/sessions").send({ email, password: "picked-by-the-admin" });
    expect(again.body.password_change_required).toBe(false);

    const signOut = await request(server).delete("/api/v1/sessions/current").set("Authorization", `Bearer ${again.body.token}`);
    expect(signOut.status).toBe(204);
  });

  it("invites by email and lets the invitee choose a password once", async () => {
    if (!app || !pool) {
      return;
    }
    const server = app.getHttpServer();
    const email = `${slug}-invitee@example.com`;
    mailer.sent.length = 0;

    const added = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ email, display_name: "Grace Invitee", role: "approver" });
    expect(added.status).toBe(201);
    expect(added.body).toMatchObject({ delivery: "email", invitation_pending: true, must_change_password: false });
    expect(added.body.temporary_password).toBeUndefined();

    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0].to).toBe(email);
    expect(mailer.sent[0].subject).toContain("Acme Robotics");
    const token = tokenFrom(mailer.sent[0].text);
    expect(mailer.sent[0].text).toContain(`http://127.0.0.1:3000/invite#token=${token}`);

    // Only the hash is stored.
    const stored = await pool.query(`SELECT 1 FROM member_invitations WHERE token_hash = $1`, [hashInvitationToken(token)]);
    expect(stored.rowCount).toBe(1);

    const unknown = await request(server).post("/api/v1/invitations/lookup").send({ token: "A".repeat(43) });
    expect(unknown.status).toBe(404);
    const malformed = await request(server).post("/api/v1/invitations/lookup").send({ token: "short" });
    expect(malformed.status).toBe(404);

    const found = await request(server).post("/api/v1/invitations/lookup").send({ token });
    expect(found.status).toBe(200);
    expect(found.body).toMatchObject({ email, display_name: "Grace Invitee", organization_name: "Acme Robotics" });

    const weak = await request(server).post("/api/v1/invitations/accept").send({ token, password: "short" });
    expect(weak.status).toBe(400);
    const accepted = await request(server).post("/api/v1/invitations/accept").send({ token, password: "graces-own-password" });
    expect(accepted.status).toBe(204);
    const reused = await request(server).post("/api/v1/invitations/accept").send({ token, password: "someone-elses-password" });
    expect(reused.status).toBe(404);
    expect((await request(server).post("/api/v1/invitations/lookup").send({ token })).status).toBe(404);

    const signIn = await request(server).post("/api/v1/sessions").send({ email, password: "graces-own-password" });
    expect(signIn.status).toBe(201);
    expect(signIn.body.password_change_required).toBe(false);
    const hijack = await request(server).post("/api/v1/sessions").send({ email, password: "someone-elses-password" });
    expect(hijack.status).toBe(401);

    const resendAccepted = await request(server)
      .post(`/api/v1/members/${added.body.user_id}/invitation`)
      .set("Authorization", `Bearer ${ownerToken}`);
    expect(resendAccepted.status).toBe(409);
  });

  it("replaces an invitation on resend, refuses expired links, and adds nobody when mail fails", async () => {
    if (!app || !pool) {
      return;
    }
    const server = app.getHttpServer();
    mailer.sent.length = 0;
    const added = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ email: `${slug}-late@example.com`, display_name: "Late", role: "auditor" });
    expect(added.status).toBe(201);
    const first = tokenFrom(mailer.sent[0].text);

    const resent = await request(server)
      .post(`/api/v1/members/${added.body.user_id}/invitation`)
      .set("Authorization", `Bearer ${ownerToken}`);
    expect(resent.status).toBe(201);
    expect(mailer.sent).toHaveLength(2);
    const second = tokenFrom(mailer.sent[1].text);
    expect(second).not.toBe(first);
    expect((await request(server).post("/api/v1/invitations/lookup").send({ token: first })).status).toBe(404);
    expect((await request(server).post("/api/v1/invitations/lookup").send({ token: second })).status).toBe(200);

    await pool.query(
      `UPDATE member_invitations SET created_at = now() - interval '4 days', expires_at = now() - interval '1 day'
       WHERE token_hash = $1`,
      [hashInvitationToken(second)],
    );
    expect((await request(server).post("/api/v1/invitations/lookup").send({ token: second })).status).toBe(404);
    const expired = await request(server).post("/api/v1/invitations/accept").send({ token: second, password: "too-late-password" });
    expect(expired.status).toBe(404);

    mailer.fail = true;
    const failed = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ email: `${slug}-nomail@example.com`, display_name: "No Mail", role: "auditor" });
    mailer.fail = false;
    expect(failed.status).toBe(502);
    const created = await pool.query(`SELECT 1 FROM users WHERE email = $1`, [`${slug}-nomail@example.com`]);
    expect(created.rowCount).toBe(0);

    const events = await pool.query<{ event_type: string }>(
      `SELECT event_type FROM security_events
       WHERE organization_id = $1 AND event_type IN ('member.invited', 'member.invitation_accepted')`,
      [organizationId],
    );
    expect(events.rows.filter((row) => row.event_type === "member.invited")).toHaveLength(3);
    expect(events.rows.filter((row) => row.event_type === "member.invitation_accepted")).toHaveLength(1);
  });
});

function tokenFrom(text: string): string {
  const match = /#token=([A-Za-z0-9_-]{43})/.exec(text);
  if (!match) {
    throw new Error("no invitation token in the email");
  }
  return match[1];
}

async function insertMember(
  pool: Pool,
  organizationId: string,
  email: string,
  passwordHash: string,
  role: string,
  mustChange: boolean,
): Promise<string> {
  const user = await pool.query<{ id: string }>(
    `INSERT INTO users (email, password_hash, display_name, must_change_password) VALUES ($1, $2, $3, $4) RETURNING id::text`,
    [email, passwordHash, role, mustChange],
  );
  await pool.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [organizationId, user.rows[0].id, role]);
  return user.rows[0].id;
}

async function login(app: INestApplication, email: string, password: string): Promise<string> {
  const response = await request(app.getHttpServer()).post("/api/v1/sessions").send({ email, password });
  if (response.status !== 201) {
    throw new Error(`login failed with ${response.status}`);
  }
  return response.body.token as string;
}
