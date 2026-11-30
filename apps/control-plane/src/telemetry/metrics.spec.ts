import { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import request from "supertest";
import { AppModule } from "../app.module";
import { applicationOptions, configureApp } from "../http/configure-app";
import { registry, startMetricsServer } from "./metrics";

describe("control plane metrics", () => {
  let app: INestApplication;

  beforeAll(async () => {
    process.env.AGENTSHIELD_ENV = "test";
    delete process.env.DATABASE_URL;
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
    app = moduleRef.createNestApplication(applicationOptions);
    configureApp(app);
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  it("labels requests by route pattern, never by the id a caller sent", async () => {
    const server = app.getHttpServer();
    await request(server).get("/health/live");
    await request(server).get("/api/v1/agents/11111111-1111-4111-8111-111111111111");
    await request(server).get("/api/v1/no-such-route/secret-value");
    const body = await registry.metrics();
    expect(body).toContain('agentshield_control_plane_http_requests_total{method="GET",route="/health/live",code="200"} 1');
    expect(body).toContain('route="/api/v1/agents/:agentId"');
    expect(body).toContain('route="unmatched",code="404"');
    expect(body).not.toContain("11111111-1111");
    expect(body).not.toContain("secret-value");
    expect(body).toContain("agentshield_control_plane_process_cpu_seconds_total");
  });

  it("serves metrics on its own port and refuses a bad address", async () => {
    expect(startMetricsServer("off")).toBeUndefined();
    expect(() => startMetricsServer("9080")).toThrow(/host:port/);
    const server = startMetricsServer("127.0.0.1:0")!;
    await new Promise((resolve) => server.once("listening", resolve));
    const address = server.address() as { port: number };
    const metrics = await fetch(`http://127.0.0.1:${address.port}/metrics`);
    expect(metrics.status).toBe(200);
    expect(await metrics.text()).toContain("agentshield_control_plane_http_requests_total");
    expect((await fetch(`http://127.0.0.1:${address.port}/api/v1/agents`)).status).toBe(404);
    await new Promise((resolve) => server.close(resolve));
  });
});
