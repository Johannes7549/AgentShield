import { generateKeyPairSync, randomUUID } from "crypto";
import { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import { Pool } from "pg";
import request from "supertest";
import { AppModule } from "./app.module";
import { hashPassword } from "./auth/passwords";
import { applicationOptions, configureApp } from "./http/configure-app";

const databaseUrl =
  process.env.AGENTSHIELD_TEST_DATABASE_URL ??
  "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable";

const PASSWORD = "local-test-password";

describe("phase 11 accounts and agent lifecycle", () => {
  let app: INestApplication | undefined;
  let pool: Pool | undefined;
  let organizationId = "";
  let slug = "";
  let ownerId = "";
  let ownerToken = "";
  let operatorToken = "";

  beforeAll(async () => {
    if (!databaseUrl.includes("127.0.0.1") && !databaseUrl.includes("localhost")) {
      return;
    }
    const probe = new Pool({ connectionString: databaseUrl, connectionTimeoutMillis: 1000 });
    try {
      await probe.query("SELECT 1");
    } catch {
      return;
    } finally {
      await probe.end();
    }
    process.env.AGENTSHIELD_ENV = "test";
    process.env.DATABASE_URL = databaseUrl;
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
    app = moduleRef.createNestApplication(applicationOptions);
    configureApp(app);
    await app.init();
    pool = new Pool({ connectionString: databaseUrl });

    slug = `p11-${randomUUID().slice(0, 8)}`;
    const passwordHash = await hashPassword(PASSWORD);
    organizationId = (
      await pool.query<{ id: string }>(`INSERT INTO organizations (name, slug) VALUES ('Phase 11', $1) RETURNING id::text`, [slug])
    ).rows[0].id;
    ownerId = await insertMember(pool, organizationId, `${slug}-owner@example.com`, passwordHash, "owner");
    await insertMember(pool, organizationId, `${slug}-operator@example.com`, passwordHash, "operator");
    ownerToken = await login(app, `${slug}-owner@example.com`, PASSWORD);
    operatorToken = await login(app, `${slug}-operator@example.com`, PASSWORD);
  });

  afterAll(async () => {
    await app?.close();
    if (pool && organizationId) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query(`ALTER TABLE audit_chain DISABLE TRIGGER audit_chain_append_only`);
        await client.query(`ALTER TABLE audit_chain_heads DISABLE TRIGGER audit_chain_heads_no_delete`);
        await client.query(`ALTER TABLE security_events DISABLE TRIGGER security_events_append_only`);
        await client.query(`DELETE FROM audit_chain WHERE organization_id = $1`, [organizationId]);
        await client.query(`DELETE FROM audit_chain_heads WHERE organization_id = $1`, [organizationId]);
        await client.query(`DELETE FROM security_events WHERE organization_id = $1`, [organizationId]);
        await client.query(`ALTER TABLE audit_chain ENABLE TRIGGER audit_chain_append_only`);
        await client.query(`ALTER TABLE audit_chain_heads ENABLE TRIGGER audit_chain_heads_no_delete`);
        await client.query(`ALTER TABLE security_events ENABLE TRIGGER security_events_append_only`);
        await client.query(`DELETE FROM user_sessions WHERE organization_id = $1`, [organizationId]);
        await client.query(`DELETE FROM agent_credentials WHERE organization_id = $1`, [organizationId]);
        await client.query(`DELETE FROM agents WHERE organization_id = $1`, [organizationId]);
        await client.query(`DELETE FROM memberships WHERE organization_id = $1`, [organizationId]);
        await client.query(
          `DELETE FROM users u WHERE u.email LIKE $1 AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id)`,
          [`${slug}-%`],
        );
        await client.query(`DELETE FROM organizations WHERE id = $1`, [organizationId]);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
        await pool.end();
      }
    }
  });

  it("reports the caller's role and ends a session on sign-out", async () => {
    if (!app) {
      return;
    }
    const current = await request(app.getHttpServer()).get("/api/v1/sessions/current").set("Authorization", `Bearer ${ownerToken}`);
    expect(current.status).toBe(200);
    expect(current.body).toMatchObject({ user_id: ownerId, role: "owner", organization_id: organizationId });
    expect(current.body.email).toBe(`${slug}-owner@example.com`);

    const anonymous = await request(app.getHttpServer()).get("/api/v1/sessions/current");
    expect(anonymous.status).toBe(401);

    const extra = await login(app, `${slug}-owner@example.com`, PASSWORD);
    const ended = await request(app.getHttpServer()).delete("/api/v1/sessions/current").set("Authorization", `Bearer ${extra}`);
    expect(ended.status).toBe(204);
    const after = await request(app.getHttpServer()).get("/api/v1/agents").set("Authorization", `Bearer ${extra}`);
    expect(after.status).toBe(401);
    const others = await request(app.getHttpServer()).get("/api/v1/agents").set("Authorization", `Bearer ${ownerToken}`);
    expect(others.status).toBe(200);
  });

  it("adds members with a one-time password and enforces who may change whom", async () => {
    if (!app) {
      return;
    }
    const server = app.getHttpServer();
    const forbidden = await request(server).get("/api/v1/members").set("Authorization", `Bearer ${operatorToken}`);
    expect(forbidden.status).toBe(403);

    const added = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ email: `${slug}-Admin@Example.com`, display_name: "Admin", role: "admin" });
    expect(added.status).toBe(201);
    expect(added.body).toMatchObject({ email: `${slug}-admin@example.com`, role: "admin", status: "active" });
    expect(added.body.temporary_password).toEqual(expect.stringMatching(/^[A-Za-z0-9_-]{24}$/));
    const adminId = added.body.user_id as string;
    const adminToken = await login(app, `${slug}-admin@example.com`, added.body.temporary_password);

    const listed = await request(server).get("/api/v1/members").set("Authorization", `Bearer ${adminToken}`);
    expect(listed.status).toBe(200);
    expect(listed.body.items).toHaveLength(3);
    expect(JSON.stringify(listed.body)).not.toContain("password");

    const duplicate = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ email: `${slug}-admin@example.com`, display_name: "Again", role: "auditor" });
    expect(duplicate.status).toBe(409);

    const adminGrantsOwner = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${adminToken}`)
      .send({ email: `${slug}-owner2@example.com`, display_name: "Owner 2", role: "owner" });
    expect(adminGrantsOwner.status).toBe(403);

    const adminTouchesOwner = await request(server)
      .patch(`/api/v1/members/${ownerId}`)
      .set("Authorization", `Bearer ${adminToken}`)
      .send({ status: "disabled" });
    expect(adminTouchesOwner.status).toBe(403);

    const selfChange = await request(server)
      .patch(`/api/v1/members/${ownerId}`)
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ role: "admin" });
    expect(selfChange.status).toBe(403);
    expect(selfChange.body.error.message).toMatch(/your own/);

    const approver = await request(server)
      .post("/api/v1/members")
      .set("Authorization", `Bearer ${adminToken}`)
      .send({ email: `${slug}-approver@example.com`, display_name: "Approver", role: "approver" });
    expect(approver.status).toBe(201);
    const approverToken = await login(app, `${slug}-approver@example.com`, approver.body.temporary_password);

    const promoted = await request(server)
      .patch(`/api/v1/members/${approver.body.user_id}`)
      .set("Authorization", `Bearer ${adminToken}`)
      .send({ role: "auditor" });
    expect(promoted.status).toBe(200);
    expect(promoted.body.role).toBe("auditor");
    // The role is read on every request, so the change applies at once.
    const asAuditor = await request(server).get("/api/v1/sessions/current").set("Authorization", `Bearer ${approverToken}`);
    expect(asAuditor.body.role).toBe("auditor");

    const disabled = await request(server)
      .patch(`/api/v1/members/${approver.body.user_id}`)
      .set("Authorization", `Bearer ${adminToken}`)
      .send({ status: "disabled" });
    expect(disabled.status).toBe(200);
    expect(disabled.body.status).toBe("disabled");
    const refused = await request(server).get("/api/v1/agents").set("Authorization", `Bearer ${approverToken}`);
    expect(refused.status).toBe(401);
    const blockedLogin = await request(server)
      .post("/api/v1/sessions")
      .send({ email: `${slug}-approver@example.com`, password: approver.body.temporary_password });
    expect(blockedLogin.status).toBe(401);

    const enabled = await request(server)
      .patch(`/api/v1/members/${approver.body.user_id}`)
      .set("Authorization", `Bearer ${adminToken}`)
      .send({ status: "active" });
    expect(enabled.status).toBe(200);
    await login(app, `${slug}-approver@example.com`, approver.body.temporary_password);

    const empty = await request(server).patch(`/api/v1/members/${adminId}`).set("Authorization", `Bearer ${ownerToken}`).send({});
    expect(empty.status).toBe(400);

    const events = await pool!.query<{ event_type: string }>(
      `SELECT event_type FROM security_events WHERE organization_id = $1 AND event_type LIKE 'member.%' ORDER BY occurred_at`,
      [organizationId],
    );
    expect(events.rows.map((row) => row.event_type)).toEqual([
      "member.added",
      "member.added",
      "member.role_changed",
      "member.disabled",
      "member.enabled",
    ]);
  });

  it("changes a password and ends the user's other sessions", async () => {
    if (!app) {
      return;
    }
    const server = app.getHttpServer();
    const email = `${slug}-operator@example.com`;
    const other = await login(app, email, PASSWORD);

    const wrong = await request(server)
      .post("/api/v1/sessions/current/password")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ current_password: "not-the-password", new_password: "a-new-local-password" });
    expect(wrong.status).toBe(403);
    const short = await request(server)
      .post("/api/v1/sessions/current/password")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ current_password: PASSWORD, new_password: "short" });
    expect(short.status).toBe(400);

    const changed = await request(server)
      .post("/api/v1/sessions/current/password")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ current_password: PASSWORD, new_password: "a-new-local-password" });
    expect(changed.status).toBe(204);
    expect((await request(server).get("/api/v1/agents").set("Authorization", `Bearer ${operatorToken}`)).status).toBe(200);
    expect((await request(server).get("/api/v1/agents").set("Authorization", `Bearer ${other}`)).status).toBe(401);
    const oldLogin = await request(server).post("/api/v1/sessions").send({ email, password: PASSWORD });
    expect(oldLogin.status).toBe(401);
    await login(app, email, "a-new-local-password");
  });

  it("resumes a suspended agent but not a revoked one", async () => {
    if (!app) {
      return;
    }
    const server = app.getHttpServer();
    const created = await request(server)
      .post("/api/v1/agents")
      .set("Authorization", `Bearer ${ownerToken}`)
      .send({ name: "phase11-agent", framework: "python", public_key: rawKey() });
    expect(created.status).toBe(201);
    const id = created.body.id as string;

    await request(server).post(`/api/v1/agents/${id}/suspend`).set("Authorization", `Bearer ${ownerToken}`).expect(200);
    const operator = await request(server).post(`/api/v1/agents/${id}/resume`).set("Authorization", `Bearer ${operatorToken}`);
    expect(operator.status).toBe(403);
    const resumed = await request(server).post(`/api/v1/agents/${id}/resume`).set("Authorization", `Bearer ${ownerToken}`);
    expect(resumed.status).toBe(200);
    expect(resumed.body).toMatchObject({ status: "active", credential_status: "active" });

    await request(server).post(`/api/v1/agents/${id}/revoke`).set("Authorization", `Bearer ${ownerToken}`).expect(200);
    const afterRevoke = await request(server).post(`/api/v1/agents/${id}/resume`).set("Authorization", `Bearer ${ownerToken}`);
    expect(afterRevoke.status).toBe(409);

    const events = await pool!.query<{ event_type: string }>(
      `SELECT event_type FROM security_events WHERE agent_id = $1 ORDER BY occurred_at`,
      [id],
    );
    expect(events.rows.map((row) => row.event_type)).toEqual(["agent.suspended", "agent.resumed", "agent.revoked"]);
  });
});

function rawKey(): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ format: "der", type: "spki" });
  return Buffer.from(der).subarray(Buffer.from(der).length - 32).toString("base64url");
}

async function insertMember(pool: Pool, organizationId: string, email: string, passwordHash: string, role: string): Promise<string> {
  const user = await pool.query<{ id: string }>(
    `INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3) RETURNING id::text`,
    [email, passwordHash, role],
  );
  await pool.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [
    organizationId,
    user.rows[0].id,
    role,
  ]);
  return user.rows[0].id;
}

async function login(app: INestApplication, email: string, password: string): Promise<string> {
  const response = await request(app.getHttpServer()).post("/api/v1/sessions").send({ email, password });
  if (response.status !== 201) {
    throw new Error(`login failed with ${response.status}`);
  }
  return response.body.token as string;
}
