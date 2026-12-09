import { randomUUID } from "crypto";
import { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import { Pool } from "pg";
import request from "supertest";
import { AppModule } from "./app.module";
import { appendAudit } from "./audit/append";
import { hashPassword } from "./auth/passwords";
import { applicationOptions, configureApp } from "./http/configure-app";
import { removeTestOrganization } from "./testing/cleanup";

const databaseUrl =
  process.env.AGENTSHIELD_TEST_DATABASE_URL ??
  "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable";

const PASSWORD = "local-test-password";

describe("request journeys and rejected requests", () => {
  let app: INestApplication | undefined;
  let pool: Pool | undefined;
  let organizationId = "";
  let slug = "";
  let auditorToken = "";
  let approverToken = "";
  let ownerToken = "";
  let agentId = "";
  let executionId = "";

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
    delete process.env.GATEWAY_URL;
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
    app = moduleRef.createNestApplication(applicationOptions);
    configureApp(app);
    await app.init();
    pool = new Pool({ connectionString: databaseUrl });

    slug = `p13-${randomUUID().slice(0, 8)}`;
    organizationId = (
      await pool.query<{ id: string }>(`INSERT INTO organizations (name, slug) VALUES ('Journeys', $1) RETURNING id::text`, [slug])
    ).rows[0].id;
    const passwordHash = await hashPassword(PASSWORD);
    for (const role of ["owner", "auditor", "approver"]) {
      const user = await pool.query<{ id: string }>(
        `INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3) RETURNING id::text`,
        [`${slug}-${role}@example.com`, passwordHash, role],
      );
      await pool.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [organizationId, user.rows[0].id, role]);
    }
    ownerToken = await login(app, `${slug}-owner@example.com`);
    auditorToken = await login(app, `${slug}-auditor@example.com`);
    approverToken = await login(app, `${slug}-approver@example.com`);

    agentId = (
      await pool.query<{ id: string }>(`INSERT INTO agents (organization_id, name, framework) VALUES ($1, 'journey-agent', 'custom') RETURNING id::text`, [
        organizationId,
      ])
    ).rows[0].id;
    executionId = randomUUID();
    await pool.query(`INSERT INTO executions (organization_id, id, agent_id, status) VALUES ($1, $2, $3, 'completed')`, [
      organizationId,
      executionId,
      agentId,
    ]);
    const invocation = await pool.query<{ id: string }>(
      `INSERT INTO tool_invocations (
         organization_id, execution_id, agent_id, idempotency_key, tool_name, operation,
         resource, arguments_redacted, arguments_hash, requested_at
       ) VALUES ($1, $2, $3, $6, 'sample.echo', 'sample.echo', 'demo', $4::jsonb, $5, now())
       RETURNING id::text`,
      [organizationId, executionId, agentId, JSON.stringify({ contact: "[REDACTED:email]" }), "cd".repeat(32), `idem-${executionId}`],
    );
    await pool.query(
      `INSERT INTO authorization_decisions (organization_id, tool_invocation_id, agent_id, outcome, explanation, risk_level)
       VALUES ($1, $2, $3, 'allow', '{"matched_rule":"allowed:sample.echo"}'::jsonb, 'low')`,
      [organizationId, invocation.rows[0].id, agentId],
    );
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await appendAudit(client, {
        organizationId,
        agentId,
        executionId,
        eventType: "authorization.decided",
        payload: { outcome: "allow" },
      });
      await appendAudit(client, {
        organizationId,
        agentId,
        executionId: null,
        eventType: "request.rejected",
        payload: { reason: "bad_signature", endpoint: "authorize" },
      });
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  });

  afterAll(async () => {
    await app?.close();
    if (pool && organizationId) {
      try {
        await removeTestOrganization(pool, organizationId, `${slug}-`);
      } finally {
        await pool.end();
      }
    }
  });

  it("returns one execution's call, decision and chained events", async () => {
    if (!app) {
      return;
    }
    const response = await request(app.getHttpServer())
      .get(`/api/v1/journeys/${executionId}`)
      .set("Authorization", `Bearer ${auditorToken}`);
    expect(response.status).toBe(200);
    expect(response.body.execution).toMatchObject({ id: executionId, agent_name: "journey-agent", status: "completed" });
    expect(response.body.invocations).toHaveLength(1);
    expect(response.body.invocations[0]).toMatchObject({
      tool_name: "sample.echo",
      arguments_redacted: { contact: "[REDACTED:email]" },
      arguments_hash: "cd".repeat(32),
      decision: { outcome: "allow", risk_level: "low", explanation: { matched_rule: "allowed:sample.echo" } },
      approval: null,
    });
    expect(response.body.events.map((event: { event_type: string }) => event.event_type)).toEqual(["authorization.decided"]);
    expect(response.body.events[0].audit.event_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("answers 404 for an unknown execution and 400 for a malformed id", async () => {
    if (!app) {
      return;
    }
    const server = app.getHttpServer();
    expect((await request(server).get(`/api/v1/journeys/${randomUUID()}`).set("Authorization", `Bearer ${auditorToken}`)).status).toBe(404);
    expect((await request(server).get(`/api/v1/journeys/not-a-uuid`).set("Authorization", `Bearer ${auditorToken}`)).status).toBe(400);
    expect((await request(server).get(`/api/v1/journeys/${executionId}`).set("Authorization", `Bearer ${approverToken}`)).status).toBe(403);
  });

  it("lists rejected requests by type and shows one with its audit link", async () => {
    if (!app) {
      return;
    }
    const server = app.getHttpServer();
    const listed = await request(server)
      .get("/api/v1/events?type=request.rejected,execute.refused")
      .set("Authorization", `Bearer ${auditorToken}`);
    expect(listed.status).toBe(200);
    expect(listed.body.items).toHaveLength(1);
    expect(listed.body.items[0]).toMatchObject({ event_type: "request.rejected", payload_redacted: { reason: "bad_signature" } });

    const detail = await request(server).get(`/api/v1/events/${listed.body.items[0].id}`).set("Authorization", `Bearer ${auditorToken}`);
    expect(detail.status).toBe(200);
    expect(detail.body.audit.sequence).toBeGreaterThan(0);

    expect((await request(server).get("/api/v1/events?type=DROP TABLE").set("Authorization", `Bearer ${auditorToken}`)).status).toBe(400);
  });

  it("keeps the test lab off without a gateway", async () => {
    if (!app) {
      return;
    }
    const server = app.getHttpServer();
    expect((await request(server).get("/api/v1/lab").set("Authorization", `Bearer ${ownerToken}`)).status).toBe(404);
    expect(
      (await request(server).post("/api/v1/lab/runs").set("Authorization", `Bearer ${ownerToken}`).send({ scenario: "replay" })).status,
    ).toBe(404);
    expect((await request(server).get("/api/v1/lab").set("Authorization", `Bearer ${auditorToken}`)).status).toBe(403);
  });
});

async function login(app: INestApplication, email: string): Promise<string> {
  const response = await request(app.getHttpServer()).post("/api/v1/sessions").send({ email, password: PASSWORD });
  if (response.status !== 201) {
    throw new Error(`login failed with ${response.status}`);
  }
  return response.body.token as string;
}
