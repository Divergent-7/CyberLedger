import { CreateOrganizationSchema, type UserOrganization } from "@cyberledger/contracts";
import { serializeSetCookie } from "@neon/auth/server";
import { All, Body, Controller, Delete, Get, Header, Logger, Post, Req, Res } from "@nestjs/common";
import type { FastifyReply, FastifyRequest } from "fastify";

import { appendSetCookie, NeonAuthProxyService } from "./neon-auth-proxy.service.js";
import { OrgMembershipService } from "./org-membership.service.js";

interface NeonAuthPluginExtensions {
  token: () => Promise<{ data: { token?: string } | null; error: { message?: string } | null }>;
  organization: {
    create: (input: { name: string; slug: string }) => Promise<{
      data: { id: string; name: string; slug: string } | null;
      error: { message?: string } | null;
    }>;
    setActive: (input: { organizationId: string }) => Promise<{
      data: unknown;
      error: { message?: string } | null;
    }>;
  };
}

function readHeaderValue(value: string | string[] | undefined): string | null {
  if (Array.isArray(value)) {
    return value[0] ?? null;
  }
  return value ?? null;
}

function slugifyOrgName(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36);
  const suffix = Math.random().toString(36).slice(2, 8);
  return `${base || "workspace"}-${suffix}`;
}

/**
 * Sessions, organizations, and account deletion for the web apps. These routes
 * authenticate with Neon Auth session cookies (not Bearer JWTs), so they are
 * deliberately not guarded by NeonAuthGuard.
 */
@Controller()
export class AuthBffController {
  private readonly logger = new Logger(AuthBffController.name);

  constructor(
    private readonly neonAuthProxy: NeonAuthProxyService,
    private readonly orgMembership: OrgMembershipService,
  ) {}

  @All("api/auth/*")
  async proxyAuth(@Req() req: FastifyRequest, @Res() reply: FastifyReply): Promise<void> {
    const pathname = req.url.split("?")[0] ?? "";
    const subpath = pathname.replace(/^\/api\/auth\//, "");
    await this.neonAuthProxy.proxyRequest(req, reply, subpath);
  }

  @Get("api/me")
  @Header("Cache-Control", "no-store")
  getMe(@Req() req: FastifyRequest, @Res({ passthrough: true }) reply: FastifyReply) {
    return this.neonAuthProxy.runWithContext(req, reply, async () => {
      const auth = this.neonAuthProxy.getServer();
      const { data: session, error } = await auth.getSession();
      if (error || !session?.user) {
        reply.status(401);
        return { error: "Unauthorized" };
      }

      // A failure here must not look like "no workspaces" or "no token": the dashboard would
      // offer to create a duplicate workspace, or load with every query disabled.
      let token: string | null;
      let organizations: UserOrganization[];
      try {
        [token, organizations] = await Promise.all([
          this.fetchSessionJwt(),
          this.orgMembership.listUserOrganizations(session.user.id),
        ]);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        this.logger.warn(`Failed to load user organizations: ${message}`);
        reply.status(503);
        return { error: "Unable to load your workspaces" };
      }
      if (!token) {
        reply.status(503);
        return { error: "Unable to issue a session token" };
      }

      const sessionActiveOrgId =
        "activeOrganizationId" in session.session &&
        typeof session.session.activeOrganizationId === "string"
          ? session.session.activeOrganizationId
          : null;

      const activeOrganizationId =
        (sessionActiveOrgId && organizations.some((org) => org.id === sessionActiveOrgId)
          ? sessionActiveOrgId
          : organizations[0]?.id) ?? null;

      return {
        user: {
          id: session.user.id,
          email: session.user.email,
          name: session.user.name,
          emailVerified: session.user.emailVerified,
          createdAt: session.user.createdAt ?? null,
        },
        token,
        organizations,
        activeOrganizationId,
      };
    });
  }

  @Post("api/me")
  @Header("Cache-Control", "no-store")
  createOrganization(
    @Req() req: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
    @Body() body: unknown,
  ) {
    return this.neonAuthProxy.runWithContext(req, reply, async () => {
      const auth = this.neonAuthProxy.getServer();
      const { data: session, error } = await auth.getSession();
      if (error || !session?.user) {
        reply.status(401);
        return { error: "Unauthorized" };
      }

      const parsedBody = CreateOrganizationSchema.safeParse(body);
      if (!parsedBody.success) {
        reply.status(400);
        return {
          error:
            parsedBody.error.issues[0]?.message ??
            "Organization name must be between 2 and 80 characters",
        };
      }

      const authPlugins = auth as unknown as NeonAuthPluginExtensions;
      const created = await authPlugins.organization.create({
        name: parsedBody.data.name,
        slug: slugifyOrgName(parsedBody.data.name),
      });
      if (created.error || !created.data) {
        reply.status(500);
        return { error: created.error?.message ?? "Failed to create organization" };
      }

      await authPlugins.organization
        .setActive({ organizationId: created.data.id })
        .catch(() => null);

      const [token, organizations] = await Promise.all([
        this.fetchSessionJwt(),
        this.listUserOrganizations(session.user.id),
      ]);

      reply.status(201);
      return {
        organization: {
          id: created.data.id,
          name: created.data.name,
          slug: created.data.slug,
          role: "owner",
        },
        token,
        organizations,
        activeOrganizationId: created.data.id,
      };
    });
  }

  @Delete("api/me")
  @Header("Cache-Control", "no-store")
  signOut(@Req() req: FastifyRequest, @Res({ passthrough: true }) reply: FastifyReply) {
    return this.neonAuthProxy.runWithContext(req, reply, async () => {
      await this.neonAuthProxy.getServer().signOut();
      return { success: true };
    });
  }

  @Delete("api/account")
  @Header("Cache-Control", "no-store")
  deleteAccount(@Req() req: FastifyRequest, @Res({ passthrough: true }) reply: FastifyReply) {
    if (readHeaderValue(req.headers["sec-fetch-site"]) === "cross-site") {
      reply.status(403);
      return { error: "Forbidden origin" };
    }

    return this.neonAuthProxy.runWithContext(req, reply, async () => {
      const auth = this.neonAuthProxy.getServer();
      const { data: session, error } = await auth.getSession();
      if (error || !session?.user?.id) {
        reply.status(401);
        return { error: "Unauthorized" };
      }

      await this.orgMembership.deleteUser(session.user.id);
      await auth.signOut().catch(() => undefined);

      const isHttps =
        readHeaderValue(req.headers["x-forwarded-proto"]) === "https" || req.protocol === "https";
      for (const part of String(req.headers.cookie ?? "").split(";")) {
        const name = part.split("=")[0]?.trim();
        if (!name || (!name.includes("neon-auth") && !name.includes("better-auth"))) continue;

        appendSetCookie(
          reply,
          serializeSetCookie({
            name,
            value: "",
            path: "/",
            maxAge: 0,
            httpOnly: true,
            sameSite: this.neonAuthProxy.sameSite,
            secure: name.startsWith("__Secure-") || isHttps,
          }),
        );
      }

      return { success: true };
    });
  }

  private async fetchSessionJwt(): Promise<string | null> {
    try {
      const authPlugins = this.neonAuthProxy.getServer() as unknown as NeonAuthPluginExtensions;
      const { data, error } = await authPlugins.token();
      if (error || !data?.token) {
        return null;
      }
      return data.token;
    } catch {
      return null;
    }
  }

  private async listUserOrganizations(userId: string): Promise<UserOrganization[]> {
    try {
      return await this.orgMembership.listUserOrganizations(userId);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.warn(`Failed to load user organizations: ${message}`);
      return [];
    }
  }
}
