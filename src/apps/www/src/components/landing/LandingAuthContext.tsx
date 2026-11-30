"use client";

import { createContext, type ReactNode, useContext, useEffect, useMemo, useState } from "react";

import type { AuthUser } from "@/lib/auth/types";

interface LandingAuthContextValue {
  user: AuthUser | null;
  setUser: (user: AuthUser | null) => void;
}

const LandingAuthContext = createContext<LandingAuthContextValue | null>(null);

function isSameUser(a: AuthUser | null, b: AuthUser): boolean {
  return (
    a !== null &&
    a.id === b.id &&
    a.email === b.email &&
    a.name === b.name &&
    a.emailVerified === b.emailVerified &&
    a.createdAt === b.createdAt
  );
}

export function LandingAuthProvider({
  initialUser,
  children,
}: {
  initialUser: AuthUser | null;
  children: ReactNode;
}) {
  const [user, setUser] = useState<AuthUser | null>(initialUser);
  const [prevInitialUser, setPrevInitialUser] = useState<AuthUser | null>(initialUser);

  if (initialUser !== prevInitialUser) {
    setPrevInitialUser(initialUser);
    setUser(initialUser);
  }

  useEffect(() => {
    let active = true;

    const syncSession = async () => {
      const res = await fetch("/api/me", {
        credentials: "same-origin",
        cache: "no-store",
      }).catch(() => null);
      if (!res || !active) return;

      if (res.status === 401 || res.status === 403) {
        setUser((prev) => (prev === null ? prev : null));
        return;
      }
      if (!res.ok) return;

      const data = (await res.json().catch(() => null)) as {
        user?: {
          id: string;
          email: string;
          name?: string | null;
          emailVerified?: boolean;
          createdAt?: string | null;
        };
      } | null;

      if (!active) return;
      if (!data?.user) {
        setUser((prev) => (prev === null ? prev : null));
        return;
      }

      const nextUser = data.user;
      setUser((prev) => {
        const normalized: AuthUser = {
          id: nextUser.id,
          email: nextUser.email,
          name: nextUser.name ?? null,
          emailVerified: Boolean(nextUser.emailVerified),
          createdAt: nextUser.createdAt ?? (prev?.id === nextUser.id ? prev.createdAt : null),
        };
        return isSameUser(prev, normalized) ? prev : normalized;
      });
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void syncSession();
      }
    };

    const handlePageShow = (event: PageTransitionEvent) => {
      if (event.persisted) {
        void syncSession();
      }
    };

    document.addEventListener("visibilitychange", handleVisibilityChange);
    window.addEventListener("pageshow", handlePageShow);
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      window.removeEventListener("pageshow", handlePageShow);
    };
  }, []);

  const value = useMemo(() => ({ user, setUser }), [user]);

  return <LandingAuthContext value={value}>{children}</LandingAuthContext>;
}

export function useLandingAuth(): LandingAuthContextValue {
  const ctx = useContext(LandingAuthContext);
  if (!ctx) {
    throw new Error("useLandingAuth must be used within a LandingAuthProvider");
  }
  return ctx;
}
