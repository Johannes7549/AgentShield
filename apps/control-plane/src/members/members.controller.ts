import { Body, Controller, Get, HttpCode, Param, Patch, Post, Req, UseGuards } from "@nestjs/common";
import { z } from "zod";
import { HumanSessionGuard, Roles, RolesGuard, type RequestWithPrincipal } from "../auth/guards";
import { apiError } from "../http/errors";
import { MembersService, type Delivery, type MemberRecord } from "./members.service";
import { ROLES } from "./rules";

const role = z.enum(ROLES as unknown as [string, ...string[]]);

const addSchema = z
  .object({
    email: z.string().trim().toLowerCase().email().max(320),
    display_name: z.string().trim().min(1).max(128),
    role,
  })
  .strict();

const changeSchema = z
  .object({
    role: role.optional(),
    status: z.enum(["active", "disabled"]).optional(),
  })
  .strict()
  .refine((value) => value.role !== undefined || value.status !== undefined, "role or status is required");

@Controller("v1/members")
@UseGuards(HumanSessionGuard, RolesGuard)
export class MembersController {
  constructor(private readonly members: MembersService) {}

  @Get()
  @Roles("owner", "admin")
  list(@Req() request: RequestWithPrincipal): Promise<{ items: MemberRecord[] }> {
    return this.members.list(principal(request).organizationId);
  }

  @Post()
  @HttpCode(201)
  @Roles("owner", "admin")
  add(@Req() request: RequestWithPrincipal, @Body() body: unknown): Promise<MemberRecord & Delivery> {
    const parsed = addSchema.safeParse(body);
    if (!parsed.success) {
      throw apiError(400, "validation_failed", "request validation failed");
    }
    return this.members.add(principal(request), {
      email: parsed.data.email,
      displayName: parsed.data.display_name,
      role: parsed.data.role as MemberRecord["role"],
    });
  }

  @Post(":userId/invitation")
  @HttpCode(201)
  @Roles("owner", "admin")
  resend(@Req() request: RequestWithPrincipal, @Param("userId") userId: string): Promise<MemberRecord> {
    if (!/^[0-9a-f-]{36}$/i.test(userId)) {
      throw apiError(400, "validation_failed", "user id is invalid");
    }
    return this.members.resendInvitation(principal(request), userId);
  }

  @Patch(":userId")
  @Roles("owner", "admin")
  change(
    @Req() request: RequestWithPrincipal,
    @Param("userId") userId: string,
    @Body() body: unknown,
  ): Promise<MemberRecord> {
    if (!/^[0-9a-f-]{36}$/i.test(userId)) {
      throw apiError(400, "validation_failed", "user id is invalid");
    }
    const parsed = changeSchema.safeParse(body);
    if (!parsed.success) {
      throw apiError(400, "validation_failed", "request validation failed");
    }
    return this.members.change(principal(request), userId, {
      role: parsed.data.role as MemberRecord["role"] | undefined,
      status: parsed.data.status,
    });
  }
}

function principal(request: RequestWithPrincipal): NonNullable<RequestWithPrincipal["principal"]> {
  if (!request.principal) {
    throw apiError(401, "unauthenticated", "authentication failed");
  }
  return request.principal;
}
