"use client";

import { createAuthClient } from "@neon/auth";
import { BetterAuthReactAdapter } from "@neon/auth/react/adapters";

import { API_URL } from "@/lib/config";

export const authClient = createAuthClient(`${API_URL}/api/auth`, {
  adapter: BetterAuthReactAdapter({
    fetchOptions: { credentials: "include" },
  }),
});
