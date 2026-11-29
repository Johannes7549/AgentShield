import { Body, Controller, Delete, Get, HttpCode, Post, Req, UseGuards } from "@nestjs/common";
import { z } from "zod";
import { AllowPendingPasswordChange, HumanSessionGuard, type RequestWithPrincipal } from "../auth/guards";
import { apiError } from "../http/errors";
import { SessionsService, type CurrentSession } from "./sessions.service";

const passwordSchema = z
  .object({
    current_password: z.string().min(1).max(128),
    new_password: z.string().min(12).max(128),
  })
  .strict();

const bodySchema = z
  .object({
    email: z.string().trim().email().max(320),
    password: z.string().min(12).max(128),
  })
  .strict();

@Controller("v1/sessions")
export class SessionsController {
  constructor(private readonly sessions: SessionsService) {}

  @Post()
  @HttpCode(201)
  async create(@Body() body: unknown): Promise<{
    token: string;
    token_type: "bearer";
    expires_at: string;
    organization_id: string;
    password_change_required: boolean;
  }> {
    const parsed = bodySchema.safeParse(body);
    if (!parsed.success) {
      throw apiError(400, "validation_failed", "request validation failed", issues(parsed.error.issues));
    }
    return this.sessions.create(parsed.data.email, parsed.data.password);
  }

  @Get("current")
  @UseGuards(HumanSessionGuard)
  @AllowPendingPasswordChange()
  current(@Req() request: RequestWithPrincipal): Promise<CurrentSession> {
    return this.sessions.current(principal(request));
  }

  @Delete("current")
  @HttpCode(204)
  @UseGuards(HumanSessionGuard)
  @AllowPendingPasswordChange()
  async revoke(@Req() request: RequestWithPrincipal): Promise<void> {
    await this.sessions.revokeCurrent(principal(request));
  }

  @Post("current/password")
  @HttpCode(204)
  @UseGuards(HumanSessionGuard)
  @AllowPendingPasswordChange()
  async changePassword(@Req() request: RequestWithPrincipal, @Body() body: unknown): Promise<void> {
    const parsed = passwordSchema.safeParse(body);
    if (!parsed.success) {
      throw apiError(400, "validation_failed", "new password must be 12 to 128 characters", issues(parsed.error.issues));
    }
    await this.sessions.changePassword(principal(request), parsed.data.current_password, parsed.data.new_password);
  }
}

function principal(request: RequestWithPrincipal): NonNullable<RequestWithPrincipal["principal"]> {
  if (!request.principal?.sessionTokenHash) {
    throw apiError(401, "unauthenticated", "authentication failed");
  }
  return request.principal;
}

function issues(values: { path: PropertyKey[]; code: string }[]): { field: string; issue: string }[] {
  return values.map((issue) => ({
    field: issue.path.map(String).join(".") || "body",
    issue: issue.code,
  }));
}
