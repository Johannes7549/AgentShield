import { createHash, randomUUID } from "crypto";
import { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import { Pool } from "pg";
import request from "supertest";
import { AppModule } from "./app.module";
import { hashPassword } from "./auth/passwords";
import { OBJECT_READER, type ObjectReader } from "./evidence/evidence.service";
import { applicationOptions, configureApp } from "./http/configure-app";
import { removeTestOrganization } from "./testing/cleanup";

const databaseUrl =
  process.env.AGENTSHIELD_TEST_DATABASE_URL ??
  "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield?sslmode=disable";

const PASSWORD = "local-test-password";

class MemoryReader implements ObjectReader {
  objects = new Map<string, Buffer>();
  async read(bucket: string, key: string): Promise<Buffer> {
    const body = this.objects.get(`${bucket}/${key}`);
    if (!body) {
      throw new Error("missing");
    }
    return body;
  }
}

describe("phase 9 evidence and reliability", () => {
  let app: INestApplication | undefined;
  let pool: Pool | undefined;
  let organizationId = "";
  let slug = "";
  const tokens: Record<string, string> = {};
  const reader = new MemoryReader();

  beforeAll(async () => {
    if (!databaseUrl.includes("127.0.0.1") && !databaseUrl.includes("localhost")) {
      return;
    }
    const probe = new Pool({ connectionString: databaseUrl, connectionTimeoutMillis: 1000 });
    try {
      await probe.query("SELECT 1 FROM evidence_objects LIMIT 0");
    } catch {
      return;
    } finally {
      await probe.end();
    }
    process.env.AGENTSHIELD_ENV = "test";
    process.env.DATABASE_URL = databaseUrl;
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).overrideProvider(OBJECT_READER).useValue(reader).compile();
    app = moduleRef.createNestApplication(applicationOptions);
    configureApp(app);
    await app.init();
    pool = new Pool({ connectionString: databaseUrl });

    slug = `p9-${randomUUID().slice(0, 8)}`;
    const hash = await hashPassword(PASSWORD);
    organizationId = (await pool.query<{ id: string }>(`INSERT INTO organizations (name, slug) VALUES ('P9', $1) RETURNING id::text`, [slug])).rows[0].id;
    for (const role of ["owner", "auditor", "operator", "approver"]) {
      const email = `${slug}-${role}@example.com`;
      const user = await pool.query<{ id: string }>(
        `INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3) RETURNING id::text`,
        [email, hash, role],
      );
      await pool.query(`INSERT INTO memberships (organization_id, user_id, role) VALUES ($1, $2, $3)`, [organizationId, user.rows[0].id, role]);
      tokens[role] = (await request(app.getHttpServer()).post("/api/v1/sessions").send({ email, password: PASSWORD })).body.token;
    }
  });

  afterAll(async () => {
    await app?.close();
    if (pool && organizationId) {
      try {
        await pool.query(`DELETE FROM evidence_objects WHERE organization_id = $1`, [organizationId]);
        await pool.query(`DELETE FROM reliability_metrics WHERE organization_id = $1`, [organizationId]);
        await removeTestOrganization(pool, organizationId, `${slug}-`);
      } finally {
        await pool.end();
      }
    }
  });

  async function storeEvidence(executionId: string | null): Promise<{ id: string; key: string }> {
    const eventId = randomUUID();
    await pool!.query(
      `INSERT INTO security_events (id, organization_id, execution_id, event_type, payload_redacted, occurred_at)
       VALUES ($1, $2, NULL, 'content.flagged', '{}', now())`,
      [eventId, organizationId],
    );
    const body = Buffer.from(JSON.stringify({ schema_version: 1, event: { id: eventId }, invocation: { tool_name: "http.request" } }));
    const key = `${organizationId}/2026/11/30/${eventId}.json`;
    reader.objects.set(`agentshield-evidence/${key}`, body);
    const sha = createHash("sha256").update(body).digest("hex");
    const id = (
      await pool!.query<{ id: string }>(
        `INSERT INTO evidence_objects (organization_id, event_id, execution_id, event_type, bucket, object_key, sha256, size_bytes)
         VALUES ($1, $2, $3, 'content.flagged', 'agentshield-evidence', $4, $5, $6) RETURNING id::text`,
        [organizationId, eventId, executionId, key, sha, body.length],
      )
    ).rows[0].id;
    return { id, key };
  }

  it("returns a bundle only when its hash still matches, and audits every read", async () => {
    if (!app || !pool) {
      return;
    }
    const server = app.getHttpServer();
    const good = await storeEvidence(null);
    const tampered = await storeEvidence(null);

    const listed = await request(server).get("/api/v1/evidence").set("Authorization", `Bearer ${tokens.auditor}`);
    expect(listed.status).toBe(200);
    expect((listed.body.items as { id: string }[]).map((item) => item.id).sort()).toEqual([good.id, tampered.id].sort());
    expect(listed.body.items[0]).not.toHaveProperty("object_key");

    for (const role of ["operator", "approver"]) {
      expect((await request(server).get(`/api/v1/evidence/${good.id}`).set("Authorization", `Bearer ${tokens[role]}`)).status).toBe(403);
    }
    const read = await request(server).get(`/api/v1/evidence/${good.id}`).set("Authorization", `Bearer ${tokens.auditor}`);
    expect(read.status).toBe(200);
    expect(read.body.bundle.invocation.tool_name).toBe("http.request");
    expect(read.body.record.sha256).toMatch(/^[0-9a-f]{64}$/);

    // Someone edits the object in storage after the relay recorded its hash.
    const path = `agentshield-evidence/${tampered.key}`;
    const original = reader.objects.get(path)!;
    reader.objects.set(path, Buffer.from(original.toString("utf8").replace("http.request", "sample.echo!")));
    const refused = await request(server).get(`/api/v1/evidence/${tampered.id}`).set("Authorization", `Bearer ${tokens.owner}`);
    expect(refused.status).toBe(409);
    expect(refused.body.error.code).toBe("evidence_integrity_failed");

    reader.objects.delete(`agentshield-evidence/${good.key}`);
    expect((await request(server).get(`/api/v1/evidence/${good.id}`).set("Authorization", `Bearer ${tokens.owner}`)).status).toBe(502);
    expect((await request(server).get(`/api/v1/evidence/${randomUUID()}`).set("Authorization", `Bearer ${tokens.owner}`)).status).toBe(404);
    expect((await request(server).get("/api/v1/evidence?execution_id=nope").set("Authorization", `Bearer ${tokens.owner}`)).status).toBe(400);

    const events = await pool.query<{ event_type: string }>(
      `SELECT event_type FROM security_events WHERE organization_id = $1 AND event_type LIKE 'evidence.%' ORDER BY occurred_at`,
      [organizationId],
    );
    expect(events.rows.map((row) => row.event_type)).toEqual(["evidence.viewed", "evidence.integrity_failed"]);
  });

  it("summarizes reliability per tool from the relay's minute rows", async () => {
    if (!app || !pool) {
      return;
    }
    const server = app.getHttpServer();
    const insert = (name: string, value: number, minutesAgo: number, labels: Record<string, string>) =>
      pool!.query(
        `INSERT INTO reliability_metrics (organization_id, metric_name, metric_value, window_start, window_end, labels)
         VALUES ($1, $2, $3, date_trunc('minute', now()) - make_interval(mins => $4), date_trunc('minute', now()) - make_interval(mins => $4 - 1), $5::jsonb)`,
        [organizationId, name, value, minutesAgo, JSON.stringify(labels)],
      );
    await insert("tool_calls_completed", 3, 10, { tool_name: "http.request" });
    await insert("tool_latency_ms_avg", 100, 10, { tool_name: "http.request" });
    await insert("tool_latency_ms_max", 180, 10, { tool_name: "http.request" });
    await insert("tool_calls_completed", 1, 5, { tool_name: "http.request" });
    await insert("tool_latency_ms_avg", 500, 5, { tool_name: "http.request" });
    await insert("tool_latency_ms_max", 500, 5, { tool_name: "http.request" });
    await insert("tool_calls_failed", 1, 5, { tool_name: "http.request", failure: "timeout" });
    await insert("tool_calls_completed", 9, 120, { tool_name: "sample.echo" });

    expect((await request(server).get("/api/v1/metrics/reliability").set("Authorization", `Bearer ${tokens.approver}`)).status).toBe(403);
    expect((await request(server).get("/api/v1/metrics/reliability?minutes=2").set("Authorization", `Bearer ${tokens.owner}`)).status).toBe(400);
    const summary = await request(server).get("/api/v1/metrics/reliability?minutes=60").set("Authorization", `Bearer ${tokens.operator}`);
    expect(summary.status).toBe(200);
    expect(summary.body.tools).toEqual([
      {
        tool_name: "http.request",
        completed: 4,
        failed: 1,
        failures: { timeout: 1 },
        success_rate: 0.8,
        // Weighted by calls: (3 * 100 + 1 * 500) / 4.
        latency_ms_avg: 200,
        latency_ms_max: 500,
      },
    ]);
    expect(summary.body.series).toHaveLength(2);
  });
});
