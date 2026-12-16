import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  useNavigate,
  useRouterState,
} from "@tanstack/react-router";
import { useEffect } from "react";
import { z } from "zod";

import {
  type ConsoleSearchParams,
  ConsoleShell,
  type ConsoleShellProps,
} from "@/components/ConsoleShell";
import { CreateWorkspaceView } from "@/components/CreateWorkspaceView";
import { DevicePairingView } from "@/components/DevicePairingView";
import {
  consumePendingPairReturn,
  persistPendingPairReturn,
  useDashboardSession,
} from "@/hooks/useDashboardData";
import { WWW_URL } from "@/lib/api";
import { canManageOrg } from "@/lib/telemetry";
import type { TabId } from "@/lib/types";

const ConsoleSearchSchema = z.object({
  range: z.enum(["1h", "24h", "7d"]).catch("24h"),
  hostId: z.string().catch("all"),
  layer: z.enum(["all", "firewall", "nginx", "custom_app", "linux_auth"]).catch("all"),
  q: z.string().catch(""),
  incidentId: z.string().optional(),
});

const PairSearchSchema = z.object({
  code: z.string().optional(),
});

const TAB_TO_PATH: Record<TabId, string> = {
  overview: "/",
  incidents: "/incidents",
  feed: "/feed",
  blocked: "/blocked",
  servers: "/servers",
  "api-keys": "/api-keys",
  allowlists: "/allowlists",
  settings: "/settings",
};

function pathToTab(pathname: string): TabId {
  const clean = pathname.replace(/\/+$/, "") || "/";
  switch (clean) {
    case "/incidents":
      return "incidents";
    case "/feed":
      return "feed";
    case "/blocked":
      return "blocked";
    case "/servers":
      return "servers";
    case "/api-keys":
      return "api-keys";
    case "/allowlists":
      return "allowlists";
    case "/settings":
      return "settings";
    default:
      return "overview";
  }
}

function RootComponent() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const {
    sessionQuery,
    authUser,
    apiToken,
    organizations,
    activeOrg,
    activeOrgId,
    setActiveOrgId,
    apiClient,
    createOrgMutation,
    signOutMutation,
  } = useDashboardSession();

  useEffect(() => {
    if (!authUser) return;
    const pendingReturn = consumePendingPairReturn();
    if (pendingReturn) {
      const parsed = new URL(pendingReturn, window.location.origin);
      const code = parsed.searchParams.get("code")?.trim() || undefined;
      void navigate({ to: "/pair", search: code ? { code } : {}, replace: true });
    }
  }, [authUser, navigate]);

  if (sessionQuery.isError) {
    return (
      <div className="bg-canvas text-ink flex min-h-svh flex-col items-center justify-center gap-4 px-4 text-center">
        <div className="border-line bg-panel max-w-[380px] rounded-lg border p-6">
          <h1 className="text-[15px] font-semibold tracking-[-0.02em]">
            Unable to verify your session
          </h1>
          <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.5]">
            Could not reach the authentication service. Check your connection and try again.
          </p>
          <div className="mt-4 flex items-center justify-center gap-2">
            <button
              type="button"
              onClick={() => void sessionQuery.refetch()}
              className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90"
            >
              Retry
            </button>
            <a
              href={`${WWW_URL}/login`}
              onClick={() => persistPendingPairReturn()}
              className="border-line bg-surface text-ink hover:border-line-hover inline-flex h-8 items-center rounded-md border px-3 text-[12.5px] font-medium transition-colors"
            >
              Sign in
            </a>
          </div>
        </div>
      </div>
    );
  }

  if (sessionQuery.isLoading || !authUser) {
    return (
      <div className="bg-canvas text-ink-secondary flex min-h-svh items-center justify-center font-mono text-[12.5px]">
        Checking session...
      </div>
    );
  }

  if (organizations.length === 0) {
    return (
      <CreateWorkspaceView
        errorMessage={createOrgMutation.error?.message ?? null}
        creating={createOrgMutation.isPending}
        signingOut={signOutMutation.isPending}
        onCreate={async (name) => {
          await createOrgMutation.mutateAsync(name);
        }}
        onSignOut={() => signOutMutation.mutate()}
      />
    );
  }

  const normalizedPath = pathname.replace(/\/+$/, "") || "/";
  if (normalizedPath === "/pair") {
    return <Outlet />;
  }

  return (
    <ConsoleRouteView
      tab={pathToTab(pathname)}
      authUser={authUser}
      apiToken={apiToken}
      organizations={organizations}
      activeOrg={activeOrg}
      activeOrgId={activeOrgId}
      onSelectOrg={setActiveOrgId}
      apiClient={apiClient}
      signingOut={signOutMutation.isPending}
      onSignOut={() => signOutMutation.mutate()}
    />
  );
}

function ConsoleRouteView({
  tab,
  authUser,
  apiToken,
  organizations,
  activeOrg,
  activeOrgId,
  onSelectOrg,
  apiClient,
  signingOut,
  onSignOut,
}: Omit<ConsoleShellProps, "search" | "onNavigateTab" | "onUpdateSearch">) {
  const navigate = useNavigate();
  const rawSearch = useRouterState({
    select: (state) => state.location.search as Partial<ConsoleSearchParams>,
  });
  const search: ConsoleSearchParams = {
    range: rawSearch.range ?? "24h",
    hostId: rawSearch.hostId ?? "all",
    layer: rawSearch.layer ?? "all",
    q: rawSearch.q ?? "",
    incidentId: rawSearch.incidentId,
  };

  return (
    <ConsoleShell
      tab={tab}
      search={search}
      onNavigateTab={(nextTab) => {
        void navigate({
          to: TAB_TO_PATH[nextTab],
          search,
        });
      }}
      onUpdateSearch={(patch) => {
        void navigate({
          to: TAB_TO_PATH[tab],
          search: { ...search, ...patch },
          replace: true,
        });
      }}
      authUser={authUser}
      apiToken={apiToken}
      organizations={organizations}
      activeOrg={activeOrg}
      activeOrgId={activeOrgId}
      onSelectOrg={onSelectOrg}
      apiClient={apiClient}
      signingOut={signingOut}
      onSignOut={onSignOut}
    />
  );
}

function PairRouteComponent() {
  const navigate = useNavigate();
  const initialCode = useRouterState({
    select: (state) => {
      const search = state.location.search as { code?: unknown };
      return typeof search.code === "string" ? search.code : null;
    },
  });
  const { activeOrg, apiClient } = useDashboardSession();

  return (
    <DevicePairingView
      initialCode={initialCode}
      activeOrgName={activeOrg?.name ?? "Workspace"}
      canApprove={canManageOrg(activeOrg?.role)}
      apiClient={apiClient}
      onComplete={() => {
        void navigate({
          to: "/",
          search: { range: "24h", hostId: "all", layer: "all", q: "" },
        });
      }}
    />
  );
}

const rootRoute = createRootRoute({
  component: RootComponent,
});

const validateConsoleSearch = (search: Record<string, unknown>): ConsoleSearchParams =>
  ConsoleSearchSchema.parse(search);

const overviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const incidentsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/incidents",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const feedRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/feed",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const blockedRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/blocked",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const serversRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/servers",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const apiKeysRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/api-keys",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const allowlistsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/allowlists",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings",
  validateSearch: validateConsoleSearch,
  component: () => null,
});

const pairRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/pair",
  validateSearch: (search: Record<string, unknown>) => PairSearchSchema.parse(search),
  component: PairRouteComponent,
});

const routeTree = rootRoute.addChildren([
  overviewRoute,
  incidentsRoute,
  feedRoute,
  blockedRoute,
  serversRoute,
  apiKeysRoute,
  allowlistsRoute,
  settingsRoute,
  pairRoute,
]);

export const router = createRouter({
  routeTree,
  defaultNotFoundComponent: () => null,
});
