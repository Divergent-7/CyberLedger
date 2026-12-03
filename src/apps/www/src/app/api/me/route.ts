import { auth } from "@/lib/auth/server";
import { DASHBOARD_URL } from "@/lib/config";
import { getDbPool } from "@/lib/db";

interface UserOrganization {
  id: string;
  name: string;
  slug: string;
  role: string;
}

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

const authPlugins = auth as unknown as NeonAuthPluginExtensions;

const STATIC_ALLOWED_ORIGINS = (() => {
  const allowed = new Set<string>([
    "https://app.cyberledger.dev",
    "https://cyber-ledger-dashboard-mohamedsayed0573s-projects.vercel.app",
  ]);

  if (URL.canParse(DASHBOARD_URL)) {
    allowed.add(new URL(DASHBOARD_URL).origin);
  }

  if (process.env.NODE_ENV !== "production") {
    allowed.add("http://localhost:5173");
    allowed.add("http://127.0.0.1:5173");
  }

  return allowed;
})();

function getAllowedOrigin(request: Request): string | null {
  const origin = request.headers.get("origin");
  if (!origin) return null;
  if (STATIC_ALLOWED_ORIGINS.has(origin)) return origin;

  try {
    return new URL(request.url).origin === origin ? origin : null;
  } catch {
    return null;
  }
}

function buildHeaders(allowedOrigin: string | null): Headers {
  const headers = new Headers({
    "Cache-Control": "no-store",
    Vary: "Origin",
  });
  if (allowedOrigin) {
    headers.set("Access-Control-Allow-Origin", allowedOrigin);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type");
  }
  return headers;
}

async function listUserOrganizations(userId: string): Promise<UserOrganization[]> {
  if (!process.env.DATABASE_URL) {
    return [];
  }

  try {
    const pool = getDbPool();
    const result = await pool.query<UserOrganization>(
      `SELECT o.id, o.name, o.slug, m.role
       FROM neon_auth.member m
       INNER JOIN neon_auth.organization o ON o.id = m."organizationId"
       WHERE m."userId" = $1
       ORDER BY o."createdAt" ASC`,
      [userId],
    );
    return result.rows;
  } catch (err) {
    console.warn("[/api/me] Failed to load user organizations:", err);
    return [];
  }
}

async function fetchSessionJwt(): Promise<string | null> {
  try {
    const { data, error } = await authPlugins.token();
    if (error || !data?.token) {
      return null;
    }
    return data.token;
  } catch {
    return null;
  }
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

export function OPTIONS(request: Request) {
  const origin = request.headers.get("origin");
  const allowedOrigin = getAllowedOrigin(request);
  const headers = buildHeaders(allowedOrigin);
  if (origin && !allowedOrigin) {
    return new Response(null, { status: 403, headers });
  }
  return new Response(null, { status: 204, headers });
}

export async function GET(request: Request) {
  const headers = buildHeaders(getAllowedOrigin(request));
  const { data: session, error } = await auth.getSession();

  if (error || !session?.user) {
    return Response.json({ error: "Unauthorized" }, { status: 401, headers });
  }

  const [token, organizations] = await Promise.all([
    fetchSessionJwt(),
    listUserOrganizations(session.user.id),
  ]);

  const sessionActiveOrgId =
    "activeOrganizationId" in session.session &&
    typeof session.session.activeOrganizationId === "string"
      ? session.session.activeOrganizationId
      : null;

  const activeOrganizationId =
    (sessionActiveOrgId && organizations.some((org) => org.id === sessionActiveOrgId)
      ? sessionActiveOrgId
      : organizations[0]?.id) ?? null;

  return Response.json(
    {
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
    },
    { headers },
  );
}

export async function POST(request: Request) {
  const origin = request.headers.get("origin");
  const allowedOrigin = getAllowedOrigin(request);
  const headers = buildHeaders(allowedOrigin);
  if (origin && !allowedOrigin) {
    return Response.json({ error: "Forbidden origin" }, { status: 403, headers });
  }

  const { data: session, error } = await auth.getSession();
  if (error || !session?.user) {
    return Response.json({ error: "Unauthorized" }, { status: 401, headers });
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON body" }, { status: 400, headers });
  }

  const rawName =
    rawBody && typeof rawBody === "object" && "name" in rawBody && typeof rawBody.name === "string"
      ? rawBody.name.trim()
      : "";
  if (rawName.length < 2 || rawName.length > 80) {
    return Response.json(
      { error: "Organization name must be between 2 and 80 characters" },
      { status: 400, headers },
    );
  }

  const created = await authPlugins.organization.create({
    name: rawName,
    slug: slugifyOrgName(rawName),
  });
  if (created.error || !created.data) {
    return Response.json(
      { error: created.error?.message ?? "Failed to create organization" },
      { status: 500, headers },
    );
  }

  await authPlugins.organization.setActive({ organizationId: created.data.id }).catch(() => null);

  const [token, organizations] = await Promise.all([
    fetchSessionJwt(),
    listUserOrganizations(session.user.id),
  ]);

  return Response.json(
    {
      organization: {
        id: created.data.id,
        name: created.data.name,
        slug: created.data.slug,
        role: "owner",
      },
      token,
      organizations,
      activeOrganizationId: created.data.id,
    },
    { status: 201, headers },
  );
}

export async function DELETE(request: Request) {
  const origin = request.headers.get("origin");
  const allowedOrigin = getAllowedOrigin(request);
  const headers = buildHeaders(allowedOrigin);
  if (origin && !allowedOrigin) {
    return Response.json({ error: "Forbidden origin" }, { status: 403, headers });
  }

  await auth.signOut();
  return Response.json({ success: true }, { headers });
}
