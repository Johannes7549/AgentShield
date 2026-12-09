import { Body, Controller, Get, HttpCode, Post, Req, UseGuards } from "@nestjs/common";
import { z } from "zod";
import { HumanSessionGuard, Roles, RolesGuard, type RequestWithPrincipal } from "../auth/guards";
import { apiError } from "../http/errors";
import { LabService, type LabRun } from "./lab.service";
import type { LabScenario } from "./scenarios";

const runSchema = z.object({ scenario: z.string().min(1).max(64) }).strict();

/** Development-only test lab. Every route answers 404 in production. */
@Controller("v1/lab")
@UseGuards(HumanSessionGuard, RolesGuard)
export class LabController {
  constructor(private readonly lab: LabService) {}

  @Get()
  @Roles("owner", "admin")
  list(): { enabled: boolean; scenarios: LabScenario[] } {
    if (!this.lab.enabled) {
      throw apiError(404, "not_found", "the test lab is off");
    }
    return this.lab.scenarios();
  }

  @Post("runs")
  @HttpCode(200)
  @Roles("owner", "admin")
  run(@Req() request: RequestWithPrincipal, @Body() body: unknown): Promise<LabRun> {
    if (!request.principal) {
      throw apiError(401, "unauthenticated", "authentication failed");
    }
    const parsed = runSchema.safeParse(body);
    if (!parsed.success) {
      throw apiError(400, "validation_failed", "scenario is invalid");
    }
    return this.lab.run(request.principal.organizationId, parsed.data.scenario);
  }
}
