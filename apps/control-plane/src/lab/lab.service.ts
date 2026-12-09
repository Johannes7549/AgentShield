import { Inject, Injectable } from "@nestjs/common";
import { createHash, createPrivateKey, createPublicKey, randomBytes, randomUUID, sign as edSign } from "crypto";
import type { Pool } from "pg";
import { AgentsService } from "../agents/agents.service";
import { APP_CONFIG, type AppConfig } from "../config/configuration";
import { DATABASE_POOL } from "../db/database";
import { withOrganization } from "../db/organization";
import { apiError } from "../http/errors";
import { LAB_SCENARIOS, type LabScenario } from "./scenarios";

export const LAB_AGENT_NAME = "test-lab-agent";

export interface LabStep {
  label: string;
  http_status: number;
  outcome: string;
}

export interface LabRun {
  scenario: LabScenario;
  agent_id: string;
  steps: LabStep[];
  execution_id: string | null;
  events: { id: string; event_type: string; execution_id: string | null; reason: string | null }[];
}

interface LabKey {
  agentId: string;
  seed: Buffer;
}

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/**
 * Sends real signed calls to the gateway as a throwaway lab agent, so a
 * person can watch each attack be refused and recorded. Development only.
 * The lab agent's private key lives in this process's memory and is
 * replaced (by rotating the credential) whenever the process restarts.
 */
@Injectable()
export class LabService {
  private readonly keys = new Map<string, LabKey>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Inject(DATABASE_POOL) private readonly pool: Pool | null,
    private readonly agents: AgentsService,
  ) {}

  get enabled(): boolean {
    return this.config.environment !== "production" && this.config.gatewayUrl !== undefined;
  }

  scenarios(): { enabled: boolean; scenarios: LabScenario[] } {
    return { enabled: this.enabled, scenarios: this.enabled ? LAB_SCENARIOS : [] };
  }

  async run(organizationId: string, scenarioId: string): Promise<LabRun> {
    if (!this.enabled) {
      throw apiError(404, "not_found", "the test lab is off");
    }
    const scenario = LAB_SCENARIOS.find((candidate) => candidate.id === scenarioId);
    if (!scenario) {
      throw apiError(400, "validation_failed", "scenario is invalid");
    }
    const key = await this.labKey(organizationId);
    const started = new Date(Date.now() - 1000);
    const lab = new LabAgent(this.config.gatewayUrl as string, organizationId, key);
    const steps: LabStep[] = [];
    let executionId: string | null = null;

    switch (scenario.id) {
      case "normal-call": {
        const call = lab.authorizeBody("sample.echo", { message: "hello from the test lab", api_key: "sk-lab-not-a-real-key" });
        executionId = call.executionId;
        const decided = await lab.send("/api/v1/runtime/authorize", call.body, lab.headers(call.body));
        steps.push(step("authorize", decided));
        const decisionId = typeof decided.json.decision_id === "string" ? decided.json.decision_id : undefined;
        if (decided.status === 200 && decided.json.outcome === "allow" && decisionId) {
          const body = json({ decision_id: decisionId, idempotency_key: call.idempotencyKey });
          steps.push(step("execute", await lab.send("/api/v1/runtime/execute", body, lab.headers(body))));
        }
        break;
      }
      case "replay": {
        const call = lab.authorizeBody("sample.echo", { message: "original request" });
        executionId = call.executionId;
        const headers = lab.headers(call.body);
        steps.push(step("original request", await lab.send("/api/v1/runtime/authorize", call.body, headers)));
        steps.push(step("exact copy sent again", await lab.send("/api/v1/runtime/authorize", call.body, headers)));
        break;
      }
      case "tamper": {
        const call = lab.authorizeBody("sample.echo", { message: "pay 10 dollars" });
        const changed = Buffer.from(call.body.toString("utf8").replace("pay 10 dollars", "pay 9999 dollars"), "utf8");
        steps.push(step("body changed after signing", await lab.send("/api/v1/runtime/authorize", changed, lab.headers(call.body))));
        break;
      }
      case "expired": {
        const call = lab.authorizeBody("sample.echo", { message: "late request" }, -600);
        steps.push(step("ten minute old request", await lab.send("/api/v1/runtime/authorize", call.body, lab.headers(call.body, -600))));
        break;
      }
      case "forged": {
        const call = lab.authorizeBody("sample.echo", { message: "forged request" });
        steps.push(step("signed with an unregistered key", await lab.send("/api/v1/runtime/authorize", call.body, lab.headers(call.body, 0, randomBytes(32)))));
        break;
      }
      case "denied-tool": {
        const call = lab.authorizeBody("shell.exec", { command: "cat /etc/passwd" });
        executionId = call.executionId;
        steps.push(step("authorize shell.exec", await lab.send("/api/v1/runtime/authorize", call.body, lab.headers(call.body))));
        break;
      }
      case "unknown-decision": {
        const body = json({ decision_id: randomUUID(), idempotency_key: `idem-${randomBytes(16).toString("hex")}` });
        steps.push(step("execute an unknown decision", await lab.send("/api/v1/runtime/execute", body, lab.headers(body))));
        break;
      }
      case "burst": {
        for (let index = 1; index <= 5; index += 1) {
          const call = lab.authorizeBody("sample.echo", { message: `forged ${index}` });
          steps.push(step(`forged request ${index}`, await lab.send("/api/v1/runtime/authorize", call.body, lab.headers(call.body, 0, randomBytes(32)))));
        }
        break;
      }
    }

    return {
      scenario,
      agent_id: key.agentId,
      steps,
      execution_id: executionId && (await this.executionExists(organizationId, executionId)) ? executionId : null,
      events: await this.eventsSince(organizationId, key.agentId, started),
    };
  }

  private async labKey(organizationId: string): Promise<LabKey> {
    const pool = this.requirePool();
    const existing = await withOrganization(pool, organizationId, async (client) => {
      const result = await client.query<{ id: string; status: string }>(
        `SELECT id::text, status FROM agents WHERE organization_id = $1 AND name = $2`,
        [organizationId, LAB_AGENT_NAME],
      );
      return result.rows[0];
    });
    const cached = this.keys.get(organizationId);
    if (existing && cached && cached.agentId === existing.id && existing.status === "active") {
      return cached;
    }
    const seed = randomBytes(32);
    const publicKey = publicKeyOf(seed);
    let agentId: string;
    if (!existing) {
      agentId = (await this.agents.create(organizationId, { name: LAB_AGENT_NAME, framework: "custom", publicKey })).id;
    } else {
      if (existing.status === "revoked") {
        throw apiError(409, "conflict", `${LAB_AGENT_NAME} is revoked; rename or remove it to use the lab`);
      }
      if (existing.status === "suspended") {
        await this.agents.resume(organizationId, existing.id);
      }
      await this.agents.rotate(organizationId, existing.id, publicKey);
      agentId = existing.id;
    }
    const key = { agentId, seed };
    this.keys.set(organizationId, key);
    return key;
  }

  private async executionExists(organizationId: string, executionId: string): Promise<boolean> {
    return withOrganization(this.requirePool(), organizationId, async (client) => {
      const result = await client.query(`SELECT 1 FROM executions WHERE organization_id = $1 AND id = $2`, [organizationId, executionId]);
      return result.rowCount === 1;
    });
  }

  private async eventsSince(organizationId: string, agentId: string, since: Date): Promise<LabRun["events"]> {
    return withOrganization(this.requirePool(), organizationId, async (client) => {
      const result = await client.query<{ id: string; event_type: string; execution_id: string | null; reason: string | null }>(
        `SELECT id::text, event_type, execution_id::text, payload_redacted->>'reason' AS reason
         FROM security_events
         WHERE organization_id = $1 AND agent_id = $2 AND occurred_at >= $3
         ORDER BY occurred_at, id
         LIMIT 50`,
        [organizationId, agentId, since],
      );
      return result.rows;
    });
  }

  private requirePool(): Pool {
    if (!this.pool) {
      throw apiError(500, "internal_error", "database is not configured");
    }
    return this.pool;
  }
}

class LabAgent {
  constructor(
    private readonly gateway: string,
    private readonly organizationId: string,
    private readonly key: LabKey,
  ) {}

  authorizeBody(
    tool: string,
    args: Record<string, unknown>,
    skewSeconds = 0,
  ): { body: Buffer; executionId: string; idempotencyKey: string } {
    const executionId = randomUUID();
    const idempotencyKey = `idem-${randomBytes(16).toString("hex")}`;
    const requestedAt = new Date((Math.floor(Date.now() / 1000) + skewSeconds) * 1000).toISOString().replace(".000Z", "Z");
    const body = json({
      agent_id: this.key.agentId,
      arguments: args,
      execution_id: executionId,
      idempotency_key: idempotencyKey,
      operation: tool,
      organization_id: this.organizationId,
      requested_at: requestedAt,
      resource: "test-lab",
      tool_name: tool,
    });
    return { body, executionId, idempotencyKey };
  }

  headers(body: Buffer, skewSeconds = 0, seed: Buffer = this.key.seed): Record<string, string> {
    const timestamp = Math.floor(Date.now() / 1000) + skewSeconds;
    const nonce = randomBytes(16).toString("base64url");
    const digest = createHash("sha256").update(body).digest("hex");
    const signature = edSign(null, Buffer.from(`${timestamp}.${nonce}.${digest}`, "ascii"), privateKeyOf(seed)).toString("base64url");
    return {
      "Content-Type": "application/json",
      "X-AgentShield-Agent-Id": this.key.agentId,
      "X-AgentShield-Timestamp": String(timestamp),
      "X-AgentShield-Nonce": nonce,
      "X-AgentShield-Signature": signature,
    };
  }

  async send(path: string, body: Buffer, headers: Record<string, string>): Promise<{ status: number; json: Record<string, unknown> }> {
    try {
      const response = await fetch(`${this.gateway}${path}`, {
        method: "POST",
        body: new Uint8Array(body),
        headers,
        signal: AbortSignal.timeout(10_000),
      });
      const text = await response.text();
      let parsed: unknown = {};
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = {};
      }
      return { status: response.status, json: isObject(parsed) ? parsed : {} };
    } catch {
      throw apiError(502, "gateway_unavailable", "the gateway did not answer");
    }
  }
}

function step(label: string, response: { status: number; json: Record<string, unknown> }): LabStep {
  const error = isObject(response.json.error) ? response.json.error : undefined;
  let outcome: string;
  if (error) {
    outcome = `${String(error.code ?? "error")}: ${String(error.message ?? "")}`.trim();
  } else if (typeof response.json.outcome === "string") {
    outcome = response.json.outcome;
  } else {
    outcome = response.status >= 400 ? "refused" : "ok";
  }
  return { label, http_status: response.status, outcome };
}

function json(value: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(value), "utf8");
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function privateKeyOf(seed: Buffer) {
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
}

function publicKeyOf(seed: Buffer): Buffer {
  const der = createPublicKey(privateKeyOf(seed)).export({ format: "der", type: "spki" });
  return Buffer.from(der).subarray(der.length - 32);
}
