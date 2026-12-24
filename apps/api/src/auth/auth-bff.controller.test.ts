import { describe, expect, it } from "bun:test";

import type { FastifyReply, FastifyRequest } from "fastify";

import type { DatabaseService } from "../database/database.service.js";
import { AuthBffController } from "./auth-bff.controller.js";
import type { NeonAuthProxyService } from "./neon-auth-proxy.service.js";
import { OrgMembershipService } from "./org-membership.service.js";

const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_ID = "22222222-2222-4222-8222-222222222222";

interface FakeSession {
  user: {
    id: string;
    email: string;
    name: string;
    emailVerified: boolean;
    createdAt: Date;
  };
  session: { activeOrganizationId?: string };
}

class FakeReply {
  statusCode = 200;
  private readonly headers = new Map<string, string | string[]>();
  sentBody: unknown = undefined;

  status(code: number): this {
    this.statusCode = code;
    return this;
  }

  code(code: number): this {
    this.statusCode = code;
    return this;
  }

  header(name: string, value: string | string[]): this {
    this.headers.set(name.toLowerCase(), value);
    return this;
  }

  getHeader(name: string): string | string[] | undefined {
    return this.headers.get(name.toLowerCase());
  }

  send(body?: unknown): this {
    this.sentBody = body;
    return this;
  }

  setCookies(): string[] {
    const value = this.headers.get("set-cookie");
    if (value === undefined) return [];
    return Array.isArray(value) ? value : [value];
  }
}

function createRequest(overrides: Partial<FastifyRequest> = {}): FastifyRequest {
  return {
    method: "GET",
    url: "/api/me",
    protocol: "http",
    headers: {},
    body: undefined,
    ...overrides,
  } as unknown as FastifyRequest;
}

function createAuth(session: FakeSession | null, { tokenFails = false } = {}) {
  return {
    getSession: () => Promise.resolve({ data: session, error: null }),
    signOut: () => Promise.resolve({ data: null, error: null }),
    token: () =>
      Promise.resolve(
        tokenFails
          ? { data: null, error: { message: "jwks unavailable" } }
          : { data: { token: "session-jwt" }, error: null },
      ),
    organization: {
      create: (input: { name: string; slug: string }) =>
        Promise.resolve({
          data: { id: ORG_ID, name: input.name, slug: input.slug },
          error: null,
        }),
      setActive: () => Promise.resolve({ data: null, error: null }),
    },
  };
}

function createController(
  auth: ReturnType<typeof createAuth>,
  executed: unknown[] = [],
  { databaseFails = false } = {},
) {
  const proxy = {
    runWithContext: <T>(_req: FastifyRequest, _reply: FastifyReply, fn: () => Promise<T>) => fn(),
    getServer: () => auth,
    sameSite: "lax" as const,
  } as unknown as NeonAuthProxyService;

  const database = {
    db: {
      execute: (query: unknown) => {
        executed.push(query);
        if (databaseFails) return Promise.reject(new Error("connection terminated"));
        return Promise.resolve([{ id: ORG_ID, name: "Acme", slug: "acme", role: "owner" }]);
      },
    },
  } as unknown as DatabaseService;

  const orgMembership = new OrgMembershipService(database);
  return new AuthBffController(proxy, orgMembership);
}

const SESSION: FakeSession = {
  user: {
    id: USER_ID,
    email: "alice@example.com",
    name: "Alice",
    emailVerified: true,
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
  },
  session: { activeOrganizationId: ORG_ID },
};

describe("AuthBffController", () => {
  describe("GET /api/me", () => {
    it("returns 401 when unauthenticated", async () => {
      const controller = createController(createAuth(null));
      const reply = new FakeReply();

      const result = await controller.getMe(createRequest(), reply as unknown as FastifyReply);

      expect(reply.statusCode).toBe(401);
      expect(result).toEqual({ error: "Unauthorized" });
    });

    it("returns the session user, token, and organizations when authenticated", async () => {
      const controller = createController(createAuth(SESSION));
      const reply = new FakeReply();

      const result = await controller.getMe(createRequest(), reply as unknown as FastifyReply);

      expect(result).toEqual({
        user: {
          id: USER_ID,
          email: "alice@example.com",
          name: "Alice",
          emailVerified: true,
          createdAt: SESSION.user.createdAt,
        },
        token: "session-jwt",
        organizations: [{ id: ORG_ID, name: "Acme", slug: "acme", role: "owner" }],
        activeOrganizationId: ORG_ID,
      });
    });

    it("returns 503 instead of an empty workspace list when organizations can't be loaded", async () => {
      const controller = createController(createAuth(SESSION), [], { databaseFails: true });
      const reply = new FakeReply();

      const result = await controller.getMe(createRequest(), reply as unknown as FastifyReply);

      expect(reply.statusCode).toBe(503);
      expect(result).not.toHaveProperty("organizations");
    });

    it("returns 503 instead of a null token when the session JWT can't be minted", async () => {
      const controller = createController(createAuth(SESSION, { tokenFails: true }));
      const reply = new FakeReply();

      const result = await controller.getMe(createRequest(), reply as unknown as FastifyReply);

      expect(reply.statusCode).toBe(503);
      expect(result).not.toHaveProperty("token");
    });
  });

  describe("POST /api/me", () => {
    it("rejects an invalid organization name with 400", async () => {
      const controller = createController(createAuth(SESSION));
      const reply = new FakeReply();

      const result = await controller.createOrganization(
        createRequest({ method: "POST", body: { name: "a" } }),
        reply as unknown as FastifyReply,
        { name: "a" },
      );

      expect(reply.statusCode).toBe(400);
      expect(result).toEqual({ error: "Organization name must be between 2 and 80 characters" });
    });

    it("creates an organization on a valid name", async () => {
      const controller = createController(createAuth(SESSION));
      const reply = new FakeReply();

      const result = await controller.createOrganization(
        createRequest({ method: "POST", body: { name: "Acme" } }),
        reply as unknown as FastifyReply,
        { name: "Acme" },
      );

      expect(reply.statusCode).toBe(201);
      expect(result).toMatchObject({
        organization: { id: ORG_ID, name: "Acme", role: "owner" },
        token: "session-jwt",
        activeOrganizationId: ORG_ID,
      });
    });
  });

  describe("DELETE /api/account", () => {
    it("rejects cross-site requests with 403 without touching the database", async () => {
      const executed: unknown[] = [];
      const controller = createController(createAuth(SESSION), executed);
      const reply = new FakeReply();

      const result = await controller.deleteAccount(
        createRequest({
          method: "DELETE",
          url: "/api/account",
          headers: { "sec-fetch-site": "cross-site" },
        }),
        reply as unknown as FastifyReply,
      );

      expect(reply.statusCode).toBe(403);
      expect(result).toEqual({ error: "Forbidden origin" });
      expect(executed).toHaveLength(0);
    });

    it("deletes the user and clears auth cookies when authenticated", async () => {
      const executed: unknown[] = [];
      const controller = createController(createAuth(SESSION), executed);
      const reply = new FakeReply();

      const result = await controller.deleteAccount(
        createRequest({
          method: "DELETE",
          url: "/api/account",
          headers: {
            cookie: `__Secure-neon-auth.session_token=token-value; theme=dark`,
            "sec-fetch-site": "same-site",
          },
        }),
        reply as unknown as FastifyReply,
      );

      expect(result).toEqual({ success: true });
      expect(executed).toHaveLength(1);

      const cookies = reply.setCookies();
      expect(cookies).toHaveLength(1);
      expect(cookies[0]).toContain("__Secure-neon-auth.session_token=");
      expect(cookies[0]).toContain("Max-Age=0");
      expect(cookies[0]).toContain("Secure");
    });
  });
});
