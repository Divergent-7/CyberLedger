import type { AuthUser } from "@/lib/auth/types";
import { API_URL } from "@/lib/config";

export const ME_QUERY_KEY = ["auth", "me"] as const;

interface MeResponse {
  user?: {
    id: string;
    email: string;
    name?: string | null;
    emailVerified?: boolean;
    createdAt?: string | null;
  };
}

export async function fetchMe(signal?: AbortSignal): Promise<AuthUser | null> {
  const res = await fetch(`${API_URL}/api/me`, {
    credentials: "include",
    cache: "no-store",
    signal,
  });

  if (res.status === 401 || res.status === 403) {
    return null;
  }

  if (!res.ok) {
    throw new Error(`Failed to fetch session (${res.status})`);
  }

  const data = (await res.json().catch(() => null)) as MeResponse | null;
  if (!data?.user) {
    return null;
  }

  return {
    id: data.user.id,
    email: data.user.email,
    name: data.user.name ?? null,
    emailVerified: Boolean(data.user.emailVerified),
    createdAt: data.user.createdAt ?? null,
  };
}
