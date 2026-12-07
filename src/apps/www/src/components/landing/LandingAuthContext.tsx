"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useCallback, useContext, useMemo } from "react";

import { fetchMe, ME_QUERY_KEY } from "@/lib/auth/meQuery";
import type { AuthUser } from "@/lib/auth/types";

interface LandingAuthContextValue {
  user: AuthUser | null;
  setUser: (user: AuthUser | null) => void;
}

const LandingAuthContext = createContext<LandingAuthContextValue | null>(null);

export function LandingAuthProvider({
  initialUser,
  children,
}: {
  initialUser: AuthUser | null;
  children: ReactNode;
}) {
  const queryClient = useQueryClient();
  const { data: user = null } = useQuery<AuthUser | null>({
    queryKey: ME_QUERY_KEY,
    queryFn: ({ signal }) => fetchMe(signal),
    initialData: initialUser,
    refetchOnMount: false,
    refetchOnWindowFocus: "always",
  });

  const setUser = useCallback(
    (nextUser: AuthUser | null) => {
      queryClient.setQueryData<AuthUser | null>(ME_QUERY_KEY, nextUser);
    },
    [queryClient],
  );

  const value = useMemo(() => ({ user, setUser }), [user, setUser]);

  return <LandingAuthContext value={value}>{children}</LandingAuthContext>;
}

export function useLandingAuth(): LandingAuthContextValue {
  const ctx = useContext(LandingAuthContext);
  if (!ctx) {
    throw new Error("useLandingAuth must be used within a LandingAuthProvider");
  }
  return ctx;
}
