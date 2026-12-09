import type { AppConfig } from "../config/configuration";
import { LabService } from "./lab.service";
import { LAB_SCENARIOS } from "./scenarios";

function lab(environment: AppConfig["environment"], gatewayUrl?: string): LabService {
  const config = { environment, gatewayUrl } as AppConfig;
  return new LabService(config, null, {} as never);
}

describe("test lab", () => {
  it("is off in production even with a gateway", () => {
    expect(lab("production", "http://gateway:8081").enabled).toBe(false);
    expect(lab("production", "http://gateway:8081").scenarios().scenarios).toEqual([]);
  });

  it("is off without a gateway", () => {
    expect(lab("development").enabled).toBe(false);
  });

  it("is on in development with a gateway", () => {
    expect(lab("development", "http://gateway:8081").enabled).toBe(true);
    expect(lab("development", "http://gateway:8081").scenarios().scenarios).toBe(LAB_SCENARIOS);
  });

  it("refuses to run when off", async () => {
    await expect(lab("production", "http://gateway:8081").run("org", "replay")).rejects.toMatchObject({ status: 404 });
  });

  it("has unique scenario ids", () => {
    expect(new Set(LAB_SCENARIOS.map((scenario) => scenario.id)).size).toBe(LAB_SCENARIOS.length);
  });
});
