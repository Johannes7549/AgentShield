import { z } from "zod";
import type { MinioSettings } from "../evidence/minio-reader";
import { parseSmtpUrl, type SmtpSettings } from "../mail/mailer";

const portSchema = z.preprocess(
  (value) => (value === undefined || value === "" ? "8080" : value),
  z.coerce.number().int().min(1).max(65535),
);

const hostSchema = z.preprocess(
  (value) => (value === undefined || value === "" ? "127.0.0.1" : value),
  z.string().min(1),
);

const environmentSchema = z.preprocess(
  (value) => (value === undefined || value === "" ? "development" : value),
  z.enum(["development", "test", "production"]),
);

const databaseUrlSchema = z
  .string()
  .optional()
  .transform((value) => (value && value.length > 0 ? value : undefined))
  .refine((value) => value === undefined || isPostgresUrl(value), {
    message: "DATABASE_URL must be a postgres URL",
  });

const optionalText = z
  .string()
  .optional()
  .transform((value) => (value && value.trim().length > 0 ? value.trim() : undefined));

const envSchema = z.object({
  AGENTSHIELD_ENV: environmentSchema,
  CONTROL_PLANE_HOST: hostSchema,
  CONTROL_PLANE_PORT: portSchema,
  DATABASE_URL: databaseUrlSchema,
  SMTP_URL: optionalText,
  MAIL_FROM: optionalText,
  DASHBOARD_URL: optionalText,
  MINIO_ENDPOINT: optionalText,
  MINIO_ACCESS_KEY: optionalText,
  MINIO_SECRET_KEY: optionalText,
  MINIO_ROOT_USER: optionalText,
  MINIO_ROOT_PASSWORD: optionalText,
  MINIO_USE_SSL: optionalText,
  GATEWAY_URL: optionalText,
});

export interface AppConfig {
  environment: "development" | "test" | "production";
  host: string;
  port: number;
  databaseUrl?: string;
  enforceOrganizationIsolation: boolean;
  /** Set when invitations can be emailed. */
  smtp?: SmtpSettings;
  /** Origin of the console, used to build invitation links. */
  dashboardUrl: string;
  /** Set when evidence bundles can be read from object storage. */
  minio?: MinioSettings;
  /** Gateway origin for the test lab. The lab is off in production and when this is unset. */
  gatewayUrl?: string;
}

export const APP_CONFIG = Symbol("APP_CONFIG");

export function loadConfig(env: NodeJS.ProcessEnv): AppConfig {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const fields = parsed.error.issues.map((issue) => issue.path.join(".") || "configuration").join(", ");
    throw new Error(`invalid control plane configuration: ${fields}`);
  }
  const databaseUrl = parsed.data.DATABASE_URL;
  const appRole = isAppRoleUrl(databaseUrl);
  if (parsed.data.AGENTSHIELD_ENV === "production" && !appRole) {
    throw new Error(
      "production mode requires DATABASE_URL to use the agentshield_app role with row level security",
    );
  }
  const production = parsed.data.AGENTSHIELD_ENV === "production";
  const dashboardUrl = (parsed.data.DASHBOARD_URL ?? "http://127.0.0.1:3000").replace(/\/$/, "");
  let dashboard: URL;
  try {
    dashboard = new URL(dashboardUrl);
  } catch {
    throw new Error("invalid control plane configuration: DASHBOARD_URL");
  }
  if (production && parsed.data.SMTP_URL && dashboard.protocol !== "https:") {
    throw new Error("production mode requires DASHBOARD_URL to use https when SMTP_URL is set");
  }
  const smtp = parsed.data.SMTP_URL
    ? parseSmtpUrl(parsed.data.SMTP_URL, parsed.data.MAIL_FROM ?? "AgentShield <no-reply@agentshield.local>", production)
    : undefined;
  const minio = parsed.data.MINIO_ENDPOINT ? parseMinio(parsed.data, production) : undefined;
  let gatewayUrl: string | undefined;
  if (parsed.data.GATEWAY_URL) {
    try {
      const gateway = new URL(parsed.data.GATEWAY_URL);
      if (gateway.protocol !== "http:" && gateway.protocol !== "https:") {
        throw new Error("protocol");
      }
      gatewayUrl = gateway.origin;
    } catch {
      throw new Error("invalid control plane configuration: GATEWAY_URL");
    }
  }
  return {
    environment: parsed.data.AGENTSHIELD_ENV,
    host: parsed.data.CONTROL_PLANE_HOST,
    port: parsed.data.CONTROL_PLANE_PORT,
    databaseUrl,
    enforceOrganizationIsolation: appRole,
    smtp,
    dashboardUrl,
    minio,
    gatewayUrl,
  };
}

function parseMinio(env: z.infer<typeof envSchema>, production: boolean): MinioSettings {
  const raw = env.MINIO_ENDPOINT ?? "";
  if (raw.includes("://") || raw.includes("/")) {
    throw new Error("invalid control plane configuration: MINIO_ENDPOINT must be host:port");
  }
  const [host, portText] = raw.split(":");
  const port = portText === undefined ? undefined : Number(portText);
  if (!host || (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535))) {
    throw new Error("invalid control plane configuration: MINIO_ENDPOINT");
  }
  const accessKey = env.MINIO_ACCESS_KEY ?? env.MINIO_ROOT_USER;
  const secretKey = env.MINIO_SECRET_KEY ?? env.MINIO_ROOT_PASSWORD;
  if (!accessKey || !secretKey) {
    throw new Error("invalid control plane configuration: MINIO_ACCESS_KEY and MINIO_SECRET_KEY are required with MINIO_ENDPOINT");
  }
  const useSSL = env.MINIO_USE_SSL === "true";
  const loopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  if (production && !useSSL && !loopback) {
    throw new Error("production mode requires MINIO_USE_SSL=true for a non-loopback MINIO_ENDPOINT");
  }
  return { endpoint: host, port, useSSL, accessKey, secretKey };
}

export function isAppRoleUrl(value: string | undefined): boolean {
  if (!value) {
    return false;
  }
  try {
    return new URL(value).username === "agentshield_app";
  } catch {
    return false;
  }
}

function isPostgresUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === "postgres:" || url.protocol === "postgresql:") && url.hostname.length > 0;
  } catch {
    return false;
  }
}
