import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { loadConfig } from "./config/configuration";
import { applicationOptions, configureApp } from "./http/configure-app";
import { startMetricsServer } from "./telemetry/metrics";

async function bootstrap(): Promise<void> {
  const config = loadConfig(process.env);
  const app = await NestFactory.create(AppModule, applicationOptions);
  configureApp(app);
  // Metrics have their own address, never the API port. "off" disables them.
  const metricsAddress = process.env.CONTROL_PLANE_METRICS_ADDR || "127.0.0.1:9080";
  if (metricsAddress !== "off" && metricsAddress.endsWith(`:${config.port}`)) {
    throw new Error("CONTROL_PLANE_METRICS_ADDR must differ from the API port");
  }
  const metrics = startMetricsServer(metricsAddress);
  await app.listen(config.port, config.host);
  app.getHttpServer().on("close", () => metrics?.close());
  process.stdout.write(
    `${JSON.stringify({
      level: "info",
      msg: "listening",
      service: "control-plane",
      host: config.host,
      port: config.port,
      metrics: metricsAddress,
    })}\n`,
  );
}

void bootstrap().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "startup failed";
  process.stderr.write(`${JSON.stringify({ level: "error", msg: "startup failed", error: message })}\n`);
  process.exit(1);
});
