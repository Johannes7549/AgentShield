import { Controller, Get, Param, Query, Req, UseGuards } from "@nestjs/common";
import { HumanSessionGuard, Roles, RolesGuard, type RequestWithPrincipal } from "../auth/guards";
import { apiError } from "../http/errors";
import { EvidenceService, type EvidenceRecord } from "./evidence.service";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

@Controller("v1/evidence")
@UseGuards(HumanSessionGuard, RolesGuard)
export class EvidenceController {
  constructor(private readonly evidence: EvidenceService) {}

  @Get()
  @Roles("owner", "admin", "auditor")
  list(@Req() request: RequestWithPrincipal, @Query("execution_id") executionId?: string): Promise<{ items: EvidenceRecord[] }> {
    if (executionId !== undefined && !UUID.test(executionId)) {
      throw apiError(400, "validation_failed", "execution_id is invalid");
    }
    return this.evidence.list(principal(request).organizationId, executionId);
  }

  @Get(":evidenceId")
  @Roles("owner", "admin", "auditor")
  read(@Req() request: RequestWithPrincipal, @Param("evidenceId") evidenceId: string): Promise<{ record: EvidenceRecord; bundle: unknown }> {
    if (!UUID.test(evidenceId)) {
      throw apiError(400, "validation_failed", "evidence id is invalid");
    }
    return this.evidence.read(principal(request), evidenceId);
  }
}

function principal(request: RequestWithPrincipal): NonNullable<RequestWithPrincipal["principal"]> {
  if (!request.principal) {
    throw apiError(401, "unauthenticated", "authentication failed");
  }
  return request.principal;
}
