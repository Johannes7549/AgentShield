export const SERVICE_VERSION = "0.2.0";

export function liveHealth() {
  return {
    status: "ok" as const,
    service: "dashboard" as const,
    version: SERVICE_VERSION,
    mode: "operations_console" as const,
  };
}
