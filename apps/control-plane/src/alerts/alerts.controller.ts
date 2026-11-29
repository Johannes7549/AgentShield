import { Body, Controller, Get, Param, Patch, Query, Req, UseGuards } from "@nestjs/common";
import { z } from "zod";
import { HumanSessionGuard, Roles, RolesGuard, type RequestWithPrincipal } from "../auth/guards";
import { apiError } from "../http/errors";
import { AlertsService, type AlertRecord, type AlertStatus } from "./alerts.service";

const statuses = ["open", "acknowledged", "resolved"] as const;
const changeSchema = z.object({ status: z.enum(["acknowledged", "resolved"]) }).strict();

/**
 * Alerts from content analysis. They are advice about a call that already
 * ran under its policy decision. Changing an alert changes no decision.
 */
@Controller("v1/alerts")
@UseGuards(HumanSessionGuard, RolesGuard)
export class AlertsController {
  constructor(private readonly alerts: AlertsService) {}

  @Get()
  @Roles("owner", "admin", "auditor")
  list(@Req() request: RequestWithPrincipal, @Query("status") status?: string): Promise<{ items: AlertRecord[] }> {
    if (status !== undefined && !(statuses as readonly string[]).includes(status)) {
      throw apiError(400, "validation_failed", "status must be open, acknowledged, or resolved");
    }
    return this.alerts.list(principal(request).organizationId, status as AlertStatus | undefined);
  }

  @Patch(":alertId")
  @Roles("owner", "admin")
  change(@Req() request: RequestWithPrincipal, @Param("alertId") alertId: string, @Body() body: unknown): Promise<AlertRecord> {
    if (!/^[0-9a-f-]{36}$/i.test(alertId)) {
      throw apiError(400, "validation_failed", "alert id is invalid");
    }
    const parsed = changeSchema.safeParse(body);
    if (!parsed.success) {
      throw apiError(400, "validation_failed", "status must be acknowledged or resolved");
    }
    return this.alerts.change(principal(request), alertId, parsed.data.status);
  }
}

function principal(request: RequestWithPrincipal): NonNullable<RequestWithPrincipal["principal"]> {
  if (!request.principal) {
    throw apiError(401, "unauthenticated", "authentication failed");
  }
  return request.principal;
}
