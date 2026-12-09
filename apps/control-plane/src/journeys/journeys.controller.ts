import { Controller, Get, Param, Req, UseGuards } from "@nestjs/common";
import { HumanSessionGuard, Roles, RolesGuard, type RequestWithPrincipal } from "../auth/guards";
import { apiError } from "../http/errors";
import { JourneysService, type Journey } from "./journeys.service";

@Controller("v1/journeys")
@UseGuards(HumanSessionGuard, RolesGuard)
export class JourneysController {
  constructor(private readonly journeys: JourneysService) {}

  @Get(":executionId")
  @Roles("owner", "admin", "auditor", "operator")
  get(@Req() request: RequestWithPrincipal, @Param("executionId") executionId: string): Promise<Journey> {
    if (!request.principal) {
      throw apiError(401, "unauthenticated", "authentication failed");
    }
    return this.journeys.get(request.principal.organizationId, executionId);
  }
}
