import { AsyncLocalStorage } from "node:async_hooks";

import {
  createAuthServer,
  extractNeonAuthCookies,
  handleAuthProxyRequest,
  type NeonAuthServer,
  type RequestContext,
  serializeSetCookie,
  type SessionCookieSameSite,
} from "@neon/auth/server";
import { Injectable, ServiceUnavailableException } from "@nestjs/common";
import type { FastifyReply, FastifyRequest } from "fastify";

interface NeonAuthRequestStore {
  readonly req: FastifyRequest;
  readonly reply: FastifyReply;
}

interface ResolvedProxyConfig {
  readonly baseUrl: string;
  readonly cookieSecret: string;
  readonly sameSite: SessionCookieSameSite;
}

function readHeaderValue(value: string | string[] | undefined): string | null {
  if (Array.isArray(value)) {
    return value[0] ?? null;
  }
  return value ?? null;
}

/** Appends one Set-Cookie header without dropping cookies already queued on the reply. */
export function appendSetCookie(reply: FastifyReply, cookie: string): void {
  const existing = reply.getHeader("set-cookie");
  if (existing === undefined) {
    reply.header("set-cookie", cookie);
    return;
  }

  const cookies = Array.isArray(existing) ? existing.map(String) : [String(existing)];
  reply.header("set-cookie", [...cookies, cookie]);
}

/**
 * Bridges Neon Auth's Fetch-based toolkit to Fastify. The toolkit calls the
 * RequestContext factory lazily during server method invocations, so every
 * request runs inside an AsyncLocalStorage scope that carries the Fastify
 * request/reply pair.
 */
@Injectable()
export class NeonAuthProxyService {
  private readonly storage = new AsyncLocalStorage<NeonAuthRequestStore>();
  private config: ResolvedProxyConfig | null = null;
  private server: NeonAuthServer | null = null;

  /** Runs `fn` with the current Fastify request bound to Neon Auth's context factory. */
  runWithContext<T>(req: FastifyRequest, reply: FastifyReply, fn: () => Promise<T>): Promise<T> {
    return this.storage.run({ req, reply }, fn);
  }

  /** SameSite policy applied to cookies set by the BFF. */
  get sameSite(): SessionCookieSameSite {
    return this.resolveConfig().sameSite;
  }

  /** Returns the lazily created Neon Auth server proxy. */
  getServer(): NeonAuthServer {
    if (!this.server) {
      const config = this.resolveConfig();
      this.server = createAuthServer({
        baseUrl: config.baseUrl,
        cookieSecret: config.cookieSecret,
        sameSite: config.sameSite,
        context: () => this.createRequestContext(),
      });
    }
    return this.server;
  }

  /** Proxies a `/api/auth/*` request through Neon Auth's framework-agnostic handler. */
  async proxyRequest(req: FastifyRequest, reply: FastifyReply, subpath: string): Promise<void> {
    const config = this.resolveConfig();
    const response = await handleAuthProxyRequest({
      request: this.toFetchRequest(req),
      path: subpath,
      baseUrl: config.baseUrl,
      cookieSecret: config.cookieSecret,
      sameSite: config.sameSite,
    });

    reply.code(response.status);
    response.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (
        lower === "set-cookie" ||
        lower === "content-encoding" ||
        lower === "content-length" ||
        lower === "transfer-encoding"
      ) {
        return;
      }
      reply.header(key, value);
    });
    for (const cookie of response.headers.getSetCookie()) {
      appendSetCookie(reply, cookie);
    }

    const body = Buffer.from(await response.arrayBuffer());
    reply.send(body);
  }

  private resolveConfig(): ResolvedProxyConfig {
    if (this.config) {
      return this.config;
    }

    const baseUrl = process.env.NEON_AUTH_BASE_URL?.trim();
    const cookieSecret = process.env.NEON_AUTH_COOKIE_SECRET;
    if (!baseUrl || !cookieSecret || cookieSecret.length < 32) {
      throw new ServiceUnavailableException("Neon Auth is not configured");
    }

    this.config = {
      baseUrl,
      cookieSecret,
      sameSite:
        (process.env.NEON_AUTH_COOKIE_SAMESITE as SessionCookieSameSite | undefined) ?? "lax",
    };
    return this.config;
  }

  private createRequestContext(): RequestContext {
    const store = this.storage.getStore();
    if (!store) {
      throw new Error("Neon Auth: no request bound — call inside runWithContext()");
    }

    return {
      getCookies: () => extractNeonAuthCookies(String(store.req.headers.cookie ?? "")),
      setCookie: (name, value, options) => {
        appendSetCookie(store.reply, serializeSetCookie({ name, value, ...options }));
      },
      getHeader: (name) => readHeaderValue(store.req.headers[name.toLowerCase()]),
      getOrigin: () => {
        const origin = store.req.headers.origin;
        if (typeof origin === "string" && origin) return origin;

        const referer = store.req.headers.referer;
        if (typeof referer === "string" && referer) {
          return referer.split("/").slice(0, 3).join("/");
        }
        return "";
      },
      getFramework: () => "fastify",
    };
  }

  private toFetchRequest(req: FastifyRequest): Request {
    const proto = readHeaderValue(req.headers["x-forwarded-proto"]) ?? req.protocol ?? "http";
    const host =
      readHeaderValue(req.headers["x-forwarded-host"]) ??
      readHeaderValue(req.headers.host) ??
      "localhost";
    const method = req.method.toUpperCase();
    const hasBody = method !== "GET" && method !== "HEAD" && req.body != null;

    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
      if (value === undefined) continue;
      if (name === "host") continue;
      if (name === "content-length" && hasBody) continue;

      if (Array.isArray(value)) {
        for (const item of value) headers.append(name, item);
      } else {
        headers.set(name, value);
      }
    }

    const init: RequestInit & { duplex?: "half" } = { method, headers };
    if (hasBody) {
      const body: unknown = req.body;
      if (typeof body === "string") {
        init.body = body;
      } else if (body instanceof Uint8Array) {
        init.body = new Uint8Array(body);
      } else {
        init.body = JSON.stringify(body);
      }
      init.duplex = "half";
    }

    return new Request(new URL(req.url, `${proto}://${host}`), init);
  }
}
