import { CyberLedgerMark } from "@cyberledger/ui";
import {
  startTransition,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import { AddServerModal } from "@/components/AddServerModal";
import { AllowlistsPanel } from "@/components/AllowlistsPanel";
import { ApiKeysPanel } from "@/components/ApiKeysPanel";
import { AttackVectorsCard } from "@/components/AttackVectorsCard";
import { DevicePairingView } from "@/components/DevicePairingView";
import { IncidentsPanel } from "@/components/IncidentsPanel";
import { LiveFeedCard } from "@/components/LiveFeedCard";
import { MitigationsPanel } from "@/components/MitigationsPanel";
import { ServersCard } from "@/components/ServersCard";
import { SettingsPanel } from "@/components/SettingsPanel";
import { TrafficChart } from "@/components/TrafficChart";
import { ApiRequestError, CyberLedgerApiClient, WWW_URL } from "@/lib/api";
import { connectDashboardSocket, type SocketConnectionState } from "@/lib/socket";
import {
  applyDeliveryUpdate,
  buildAttackVectors,
  buildTrafficSeries,
  canManageOrg,
  canMitigate,
  fmtCompact,
  fmtTime,
  getTimeRangeStartIso,
  isIpCurrentlyBlocked,
  logToFeedRow,
  TITLES,
  upsertIncidentList,
  upsertMitigationList,
} from "@/lib/telemetry";
import type {
  ApiAllowlist,
  ApiCreatedKey,
  ApiHost,
  ApiIncident,
  ApiIncidentDetail,
  ApiKeyMetadata,
  ApiMitigationWithDeliveries,
  ApiNormalizedLog,
  ApiOrganizationSettings,
  AuthUser,
  CustomFieldMappings,
  FeedRow,
  IncidentStatus,
  LogSourceLayer,
  NoiseFilterRules,
  SessionResponse,
  TabId,
  TimeRange,
  UserOrganization,
} from "@/lib/types";

const WHITESPACE_RE = /\s+/;
const TIME_RANGES: readonly TimeRange[] = ["1h", "24h", "7d"];
const PENDING_PAIR_STORAGE_KEY = "cyberledger.pendingPairReturn";

interface PairRouteState {
  active: boolean;
  code: string | null;
}

function parsePairRouteFromLocation(): PairRouteState {
  const normalizedPath = window.location.pathname.replace(/\/+$/, "") || "/";
  if (normalizedPath !== "/pair") {
    return { active: false, code: null };
  }
  const params = new URLSearchParams(window.location.search);
  const rawCode = params.get("code")?.trim() ?? "";
  return { active: true, code: rawCode || null };
}

function persistPendingPairReturn(): void {
  const current = parsePairRouteFromLocation();
  if (!current.active) return;
  try {
    const target = current.code ? `/pair?code=${encodeURIComponent(current.code)}` : "/pair";
    window.sessionStorage.setItem(PENDING_PAIR_STORAGE_KEY, target);
  } catch {
    // Ignore storage failures in restricted contexts.
  }
}

const CHEVRON_DOWN_ICON = (
  <svg
    width="13"
    height="13"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
  >
    <path d="m6 9 6 6 6-6" />
  </svg>
);

const SIGN_OUT_ICON = (
  <svg
    width="14"
    height="14"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" />
  </svg>
);

const MENU_ICON = (
  <svg
    width="16"
    height="16"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M4 7h16M4 12h16M4 17h16" />
  </svg>
);

const SEARCH_ICON = (
  <svg
    width="13"
    height="13"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
    className="text-ink-muted mr-2 shrink-0"
  >
    <circle cx="11" cy="11" r="7" />
    <path d="m20 20-3.5-3.5" />
  </svg>
);

const PLUS_ICON = (
  <svg
    width="13"
    height="13"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2.2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M12 5v14M5 12h14" />
  </svg>
);

const TOAST_CHECK_ICON = (
  <svg
    width="13"
    height="13"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2.2"
    strokeLinecap="round"
    strokeLinejoin="round"
  >
    <path d="m5 12 5 5L20 7" />
  </svg>
);

const WORKSPACE_NAV_ITEMS = [
  {
    id: "overview" as const,
    label: "Overview",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <rect x="3" y="3" width="7" height="7" rx="1" />
        <rect x="14" y="3" width="7" height="7" rx="1" />
        <rect x="3" y="14" width="7" height="7" rx="1" />
        <rect x="14" y="14" width="7" height="7" rx="1" />
      </svg>
    ),
  },
  {
    id: "incidents" as const,
    label: "Incidents",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M12 9v4M12 17h.01" />
        <path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />
      </svg>
    ),
  },
  {
    id: "feed" as const,
    label: "Live Feed",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M3 12h4l3-8 4 16 3-8h4" />
      </svg>
    ),
  },
  {
    id: "blocked" as const,
    label: "Mitigations",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
      </svg>
    ),
  },
  {
    id: "servers" as const,
    label: "Servers",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <rect x="3" y="4" width="18" height="6" rx="1.5" />
        <rect x="3" y="14" width="18" height="6" rx="1.5" />
        <path d="M7 7h.01M7 17h.01" />
      </svg>
    ),
  },
] as const;

const ADMIN_NAV_ITEMS = [
  {
    id: "api-keys" as const,
    label: "API Keys",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="7.5" cy="15.5" r="4.5" />
        <path d="m21 2-9.6 9.6M15.5 7.5 19 11" />
      </svg>
    ),
  },
  {
    id: "allowlists" as const,
    label: "Allowlists",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M9 12l2 2 4-4" />
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
      </svg>
    ),
  },
  {
    id: "settings" as const,
    label: "Settings",
    icon: (
      <svg
        width="15"
        height="15"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09c-.66 0-1.25.4-1.51 1Z" />
      </svg>
    ),
  },
] as const;

function getInitials(name?: string | null, email?: string): string {
  const source = (name?.trim() || email?.split("@")[0] || "CL").trim();
  const parts = source.split(WHITESPACE_RE).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

function formatError(err: unknown, fallback: string): string {
  if (err instanceof ApiRequestError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function App() {
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authState, setAuthState] = useState<"loading" | "authenticated" | "error">("loading");
  const [apiToken, setApiToken] = useState<string | null>(null);
  const [organizations, setOrganizations] = useState<UserOrganization[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(null);
  const [newOrgName, setNewOrgName] = useState("");
  const [creatingOrg, setCreatingOrg] = useState(false);
  const [orgCreateError, setOrgCreateError] = useState<string | null>(null);
  const [signingOut, setSigningOut] = useState(false);
  const [pairRoute, setPairRoute] = useState<PairRouteState>(() => parsePairRouteFromLocation());

  const [tab, setTab] = useState<TabId>("overview");
  const [range, setRange] = useState<TimeRange>("24h");
  const [hostId, setHostId] = useState<string>("all");
  const [layerFilter, setLayerFilter] = useState<LogSourceLayer | "all">("all");
  const [query, setQuery] = useState<string>("");
  const deferredQuery = useDeferredValue(query);
  const [feedPaused, setFeedPaused] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  const [socketState, setSocketState] = useState<SocketConnectionState>("disconnected");
  const [apiError, setApiError] = useState<string | null>(null);
  const [initialLoading, setInitialLoading] = useState(false);
  const [logsLoading, setLogsLoading] = useState(false);

  const [incidents, setIncidents] = useState<ApiIncident[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ApiIncidentDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [hosts, setHosts] = useState<ApiHost[]>([]);
  const [mitigations, setMitigations] = useState<ApiMitigationWithDeliveries[]>([]);
  const [allowlists, setAllowlists] = useState<ApiAllowlist[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyMetadata[]>([]);
  const [settings, setSettings] = useState<ApiOrganizationSettings | null>(null);
  const [logs, setLogs] = useState<ApiNormalizedLog[]>([]);
  const [logsTotal, setLogsTotal] = useState(0);
  const [liveEvents, setLiveEvents] = useState<FeedRow[]>([]);

  const [busyIps, setBusyIps] = useState<Set<string>>(() => new Set());
  const [busyStatusId, setBusyStatusId] = useState<string | null>(null);
  const [savingAutoBlock, setSavingAutoBlock] = useState(false);

  const [toast, setToast] = useState<{ visible: boolean; message: string; tone: "ok" | "error" }>({
    visible: false,
    message: "",
    tone: "ok",
  });

  const tokenRef = useRef<string | null>(apiToken);
  tokenRef.current = apiToken;
  const activeOrgIdRef = useRef<string | null>(activeOrgId);
  activeOrgIdRef.current = activeOrgId;
  const feedPausedRef = useRef(feedPaused);
  feedPausedRef.current = feedPaused;
  const selectedIdRef = useRef<string | null>(selectedId);
  selectedIdRef.current = selectedId;

  const toastTimerRef = useRef<number | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const sessionAbortRef = useRef<AbortController | null>(null);

  const showToast = useCallback((message: string, tone: "ok" | "error" = "ok") => {
    setToast({ visible: true, message, tone });
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast((prev) => ({ ...prev, visible: false }));
    }, 3600);
  }, []);

  const refreshSessionToken = useCallback(async (): Promise<string | null> => {
    try {
      const res = await fetch(`${WWW_URL}/api/me`, { credentials: "include" });
      if (!res.ok) return null;
      const data = (await res.json()) as SessionResponse;
      if (data.token) {
        tokenRef.current = data.token;
        setApiToken(data.token);
        return data.token;
      }
      return null;
    } catch {
      return null;
    }
  }, []);

  const apiClient = useMemo(
    () =>
      new CyberLedgerApiClient({
        getToken: () => tokenRef.current,
        getOrganizationId: () => activeOrgIdRef.current,
        refreshToken: refreshSessionToken,
      }),
    [refreshSessionToken],
  );

  const checkSession = useCallback(async () => {
    sessionAbortRef.current?.abort();
    const controller = new AbortController();
    sessionAbortRef.current = controller;
    setAuthState("loading");

    try {
      const res = await fetch(`${WWW_URL}/api/me`, {
        credentials: "include",
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (res.status === 401 || res.status === 403) {
        persistPendingPairReturn();
        window.location.replace(`${WWW_URL}/login`);
        return;
      }
      if (!res.ok) {
        setAuthState("error");
        return;
      }
      const data = (await res.json()) as SessionResponse;
      if (controller.signal.aborted) return;
      if (!data?.user) {
        persistPendingPairReturn();
        window.location.replace(`${WWW_URL}/login`);
        return;
      }

      const currentPair = parsePairRouteFromLocation();
      if (currentPair.active) {
        try {
          window.sessionStorage.removeItem(PENDING_PAIR_STORAGE_KEY);
        } catch {
          // Ignore storage failures.
        }
        setPairRoute(currentPair);
      } else {
        try {
          const savedReturn = window.sessionStorage.getItem(PENDING_PAIR_STORAGE_KEY);
          if (savedReturn?.startsWith("/pair")) {
            window.sessionStorage.removeItem(PENDING_PAIR_STORAGE_KEY);
            window.history.replaceState({}, "", savedReturn);
            setPairRoute(parsePairRouteFromLocation());
          }
        } catch {
          // Ignore storage failures.
        }
      }

      const orgs = data.organizations ?? [];
      setAuthUser(data.user);
      setApiToken(data.token ?? null);
      tokenRef.current = data.token ?? null;
      setOrganizations(orgs);
      const nextOrgId = data.activeOrganizationId ?? orgs[0]?.id ?? null;
      setActiveOrgId(nextOrgId);
      activeOrgIdRef.current = nextOrgId;
      setAuthState("authenticated");
    } catch {
      if (!controller.signal.aborted) {
        setAuthState("error");
      }
    }
  }, []);

  useEffect(() => {
    void checkSession();
    return () => {
      sessionAbortRef.current?.abort();
    };
  }, [checkSession]);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setPairRoute(parsePairRouteFromLocation());
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setModalOpen(false);
        setMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const loadWorkspaceData = useCallback(
    async (signal?: AbortSignal) => {
      if (!tokenRef.current || !activeOrgIdRef.current) return;
      setInitialLoading(true);
      setApiError(null);
      try {
        const [incList, hostList, mitigationList, allowlistRows, keyRows, orgSettings] =
          await Promise.all([
            apiClient.listIncidents({ limit: 100 }, signal),
            apiClient.listHosts(signal),
            apiClient.listMitigations({ limit: 100 }, signal),
            apiClient.listAllowlists(signal),
            apiClient.listApiKeys(signal),
            apiClient.getSettings(signal),
          ]);
        if (signal?.aborted) return;
        setIncidents(incList);
        setSelectedId((prev) =>
          prev && incList.some((item) => item.id === prev) ? prev : (incList[0]?.id ?? null),
        );
        setHosts(hostList);
        setMitigations(mitigationList);
        setAllowlists(allowlistRows);
        setApiKeys(keyRows);
        setSettings(orgSettings);
        setLiveEvents([]);
      } catch (err) {
        if (signal?.aborted) return;
        setApiError(formatError(err, "Unable to reach the CyberLedger API"));
      } finally {
        if (!signal?.aborted) {
          setInitialLoading(false);
        }
      }
    },
    [apiClient],
  );

  const loadLogs = useCallback(
    async (signal?: AbortSignal) => {
      if (!tokenRef.current || !activeOrgIdRef.current) return;
      setLogsLoading(true);
      try {
        const res = await apiClient.listLogs(
          {
            from: getTimeRangeStartIso(range),
            host_id: hostId !== "all" ? hostId : undefined,
            source_layer: layerFilter !== "all" ? layerFilter : undefined,
            search: deferredQuery.trim() || undefined,
            limit: 200,
          },
          signal,
        );
        if (signal?.aborted) return;
        setLogs(res.logs);
        setLogsTotal(res.total);
      } catch (err) {
        if (!signal?.aborted) {
          showToast(formatError(err, "Failed to load forensic logs"), "error");
        }
      } finally {
        if (!signal?.aborted) {
          setLogsLoading(false);
        }
      }
    },
    [apiClient, range, hostId, layerFilter, deferredQuery, showToast],
  );

  useEffect(() => {
    if (authState !== "authenticated" || !apiToken || !activeOrgId || pairRoute.active) return;
    const controller = new AbortController();
    void loadWorkspaceData(controller.signal);
    return () => controller.abort();
  }, [authState, apiToken, activeOrgId, pairRoute.active, loadWorkspaceData]);

  useEffect(() => {
    if (authState !== "authenticated" || !apiToken || !activeOrgId || pairRoute.active) return;
    const controller = new AbortController();
    void loadLogs(controller.signal);
    return () => controller.abort();
  }, [authState, apiToken, activeOrgId, pairRoute.active, loadLogs]);

  const loadIncidentDetail = useCallback(
    async (incidentId: string, signal?: AbortSignal) => {
      if (!tokenRef.current || !activeOrgIdRef.current) return;
      setDetailLoading(true);
      try {
        const detail = await apiClient.getIncidentDetail(incidentId, signal);
        if (!signal?.aborted) {
          setSelectedDetail(detail);
        }
      } catch {
        // Detail panel falls back gracefully to list incident summary.
      } finally {
        if (!signal?.aborted) {
          setDetailLoading(false);
        }
      }
    },
    [apiClient],
  );

  useEffect(() => {
    if (!selectedId || authState !== "authenticated" || !apiToken || !activeOrgId) {
      setSelectedDetail(null);
      return;
    }
    const controller = new AbortController();
    void loadIncidentDetail(selectedId, controller.signal);
    return () => controller.abort();
  }, [selectedId, authState, apiToken, activeOrgId, loadIncidentDetail]);

  const appendLiveEvent = useCallback((row: FeedRow) => {
    if (feedPausedRef.current) return;
    startTransition(() => {
      setLiveEvents((prev) => [row, ...prev.slice(0, 29).map((r) => ({ ...r, isNew: false }))]);
    });
  }, []);

  useEffect(() => {
    if (authState !== "authenticated" || !apiToken || !activeOrgId || pairRoute.active) {
      setSocketState("disconnected");
      return;
    }

    return connectDashboardSocket(apiToken, activeOrgId, {
      onStatusChange: (status) => setSocketState(status),
      onIncidentUpserted: ({ created, incident }) => {
        setIncidents((prev) => upsertIncidentList(prev, incident));
        setSelectedId((prev) => prev ?? incident.id);
        if (selectedIdRef.current === incident.id) {
          void loadIncidentDetail(incident.id);
        }
        appendLiveEvent({
          id: `rt-inc-${incident.id}-${Date.now()}`,
          ts: fmtTime(incident.lastSeenAt),
          cls: incident.riskScore >= 90 ? "bad" : "warn",
          ip: incident.attackerIp,
          msg: `${created ? "New incident" : "Incident updated"}: ${incident.title}`,
          tag: `risk ${incident.riskScore}`,
          isNew: true,
        });
      },
      onMitigationCreated: ({ mitigation, deliveries }) => {
        setMitigations((prev) => upsertMitigationList(prev, { mitigation, deliveries }));
        appendLiveEvent({
          id: `rt-mit-${mitigation.id}`,
          ts: fmtTime(mitigation.createdAt),
          cls: mitigation.action === "block" ? "block" : "ok",
          ip: mitigation.targetIp,
          msg: `SOAR ${mitigation.action} (${mitigation.triggerSource}) across ${deliveries.length} host(s)`,
          tag: mitigation.action === "block" ? "blocked" : "unblocked",
          isNew: true,
        });
      },
      onMitigationDeliveryUpdated: (delivery) => {
        setMitigations((prev) => applyDeliveryUpdate(prev, delivery));
      },
      onHostStatus: (payload) => {
        setHosts((prev) => {
          const exists = prev.some((h) => h.id === payload.hostId);
          if (exists) {
            return prev.map((h) =>
              h.id === payload.hostId
                ? {
                    ...h,
                    hostname: payload.hostname,
                    status: payload.status,
                    lastSeenAt: payload.lastSeenAt,
                  }
                : h,
            );
          }
          return [
            {
              id: payload.hostId,
              organizationId: activeOrgId,
              hostKey: payload.hostKey,
              hostname: payload.hostname,
              ipAddress: null,
              osInfo: null,
              agentVersion: null,
              status: payload.status,
              lastLogAt: null,
              lastSeenAt: payload.lastSeenAt,
              createdAt: payload.lastSeenAt,
            },
            ...prev,
          ];
        });
      },
      onLogsIngested: ({ logs: incoming }) => {
        if (feedPausedRef.current || incoming.length === 0) return;
        setLogs((prev) => {
          const existingIds = new Set(prev.map((row) => row.id));
          const fresh = incoming.filter((row) => !existingIds.has(row.id));
          if (fresh.length === 0) return prev;
          return [...fresh, ...prev].slice(0, 200);
        });
        setLogsTotal((prev) => prev + incoming.length);
      },
    });
  }, [authState, apiToken, activeOrgId, pairRoute.active, appendLiveEvent, loadIncidentDetail]);

  const activeOrg = useMemo(
    () => organizations.find((o) => o.id === activeOrgId) ?? organizations[0] ?? null,
    [organizations, activeOrgId],
  );
  const userCanManageOrg = canManageOrg(activeOrg?.role);
  const userCanMitigate = canMitigate(activeOrg?.role);

  const hostsById = useMemo(() => {
    const map = new Map<string, ApiHost>();
    for (const h of hosts) {
      map.set(h.id, h);
    }
    return map;
  }, [hosts]);

  const activeQueryLower = deferredQuery.trim().toLowerCase();

  const visibleIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (
        tab === "blocked" &&
        !isIpCurrentlyBlocked(inc.attackerIp, mitigations) &&
        inc.status !== "mitigated"
      ) {
        return false;
      }
      if (!activeQueryLower) return true;
      const haystack = [
        inc.attackerIp,
        inc.title,
        ...inc.mitreTechniques,
        ...inc.mitreTactics,
        ...inc.layersTouched,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(activeQueryLower);
    });
  }, [incidents, mitigations, tab, activeQueryLower]);

  const selectedIncident = useMemo(
    () => visibleIncidents.find((i) => i.id === selectedId) ?? visibleIncidents[0],
    [visibleIncidents, selectedId],
  );

  const trafficSeries = useMemo(() => buildTrafficSeries(logs, range), [logs, range]);
  const vectorStats = useMemo(() => buildAttackVectors(incidents), [incidents]);

  const feedRows = useMemo(() => {
    const dbRows = logs.slice(0, 80).map((log) => logToFeedRow(log, hostsById, false));
    return [...liveEvents, ...dbRows].slice(0, 100);
  }, [liveEvents, logs, hostsById]);

  const kpiStats = useMemo(() => {
    let openCount = 0;
    let activeIncidentCount = 0;
    for (const inc of incidents) {
      if (inc.status === "open") {
        openCount += 1;
        activeIncidentCount += 1;
      } else if (inc.status === "mitigated") {
        activeIncidentCount += 1;
      }
    }

    const seenIps = new Set<string>();
    let activeBlockedIps = 0;
    let autoBlocks = 0;
    let manualBlocks = 0;
    const nowMs = Date.now();
    for (const entry of mitigations) {
      const ip = entry.mitigation.targetIp;
      if (seenIps.has(ip)) continue;
      seenIps.add(ip);
      if (entry.mitigation.action === "block") {
        const exp = entry.mitigation.expiresAt ? Date.parse(entry.mitigation.expiresAt) : null;
        if (exp === null || Number.isNaN(exp) || exp > nowMs) {
          activeBlockedIps += 1;
          if (entry.mitigation.triggerSource === "auto_soar") autoBlocks += 1;
          else manualBlocks += 1;
        }
      }
    }

    const onlineHosts = hosts.filter((h) => h.status === "online").length;
    return {
      openCount,
      activeIncidentCount,
      activeBlockedIps,
      autoBlocks,
      manualBlocks,
      onlineHosts,
    };
  }, [incidents, mitigations, hosts]);

  const withBusyIp = useCallback(async (ip: string, fn: () => Promise<void>) => {
    setBusyIps((prev) => {
      const next = new Set(prev);
      next.add(ip);
      return next;
    });
    try {
      await fn();
    } finally {
      setBusyIps((prev) => {
        const next = new Set(prev);
        next.delete(ip);
        return next;
      });
    }
  }, []);

  const handleBlockIp = useCallback(
    async (targetIp: string, incidentId?: string | null, durationMinutes?: number | null) => {
      await withBusyIp(targetIp, async () => {
        try {
          const result = await apiClient.blockIp({
            target_ip: targetIp,
            incident_id: incidentId ?? null,
            duration_minutes: durationMinutes,
          });
          setMitigations((prev) => upsertMitigationList(prev, result));
          if (incidentId) {
            setIncidents((prev) =>
              prev.map((inc) => (inc.id === incidentId ? { ...inc, status: "mitigated" } : inc)),
            );
          }
          showToast(
            `Blocked ${targetIp} across ${result.deliveries.length} host(s)${
              result.mitigation.durationMinutes
                ? ` (${result.mitigation.durationMinutes}m TTL)`
                : " (permanent)"
            }`,
          );
        } catch (err) {
          showToast(formatError(err, `Failed to block ${targetIp}`), "error");
        }
      });
    },
    [apiClient, withBusyIp, showToast],
  );

  const handleUnblockIp = useCallback(
    async (targetIp: string, incidentId?: string | null) => {
      await withBusyIp(targetIp, async () => {
        try {
          const result = await apiClient.unblockIp({
            target_ip: targetIp,
            incident_id: incidentId ?? null,
          });
          setMitigations((prev) => upsertMitigationList(prev, result));
          showToast(`Queued unblock for ${targetIp} across ${result.deliveries.length} host(s)`);
        } catch (err) {
          showToast(formatError(err, `Failed to unblock ${targetIp}`), "error");
        }
      });
    },
    [apiClient, withBusyIp, showToast],
  );

  const handleUpdateIncidentStatus = useCallback(
    async (incidentId: string, status: IncidentStatus) => {
      setBusyStatusId(incidentId);
      try {
        const updated = await apiClient.updateIncidentStatus(incidentId, status);
        setIncidents((prev) => upsertIncidentList(prev, updated));
        setSelectedDetail((prev) =>
          prev && prev.incident.id === updated.id ? { ...prev, incident: updated } : prev,
        );
        showToast(`Incident status updated to ${status.replace("_", " ")}`);
      } catch (err) {
        showToast(formatError(err, "Failed to update incident status"), "error");
      } finally {
        setBusyStatusId(null);
      }
    },
    [apiClient, showToast],
  );

  const handleCreateAllowlist = useCallback(
    async (cidr: string, label: string): Promise<boolean> => {
      try {
        const created = await apiClient.createAllowlist({ cidr, label });
        setAllowlists((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
        showToast(`Allowlisted ${created.cidr} (${created.label})`);
        return true;
      } catch (err) {
        showToast(formatError(err, `Failed to allowlist ${cidr}`), "error");
        return false;
      }
    },
    [apiClient, showToast],
  );

  const handleDeleteAllowlist = useCallback(
    async (id: string) => {
      try {
        const removed = await apiClient.deleteAllowlist(id);
        setAllowlists((prev) => prev.filter((item) => item.id !== id));
        showToast(`Removed ${removed.cidr} from allowlist`);
      } catch (err) {
        showToast(formatError(err, "Failed to remove allowlist entry"), "error");
      }
    },
    [apiClient, showToast],
  );

  const handleCreateApiKey = useCallback(
    async (name: string): Promise<ApiCreatedKey | null> => {
      try {
        const created = await apiClient.createApiKey(name);
        setApiKeys((prev) => [created, ...prev]);
        showToast(`API key "${created.name}" created`);
        return created;
      } catch (err) {
        showToast(formatError(err, "Failed to create API key"), "error");
        return null;
      }
    },
    [apiClient, showToast],
  );

  const handleRevokeApiKey = useCallback(
    async (id: string) => {
      try {
        const revoked = await apiClient.revokeApiKey(id);
        setApiKeys((prev) => prev.map((item) => (item.id === id ? revoked : item)));
        showToast(`Revoked API key "${revoked.name}"`);
      } catch (err) {
        showToast(formatError(err, "Failed to revoke API key"), "error");
      }
    },
    [apiClient, showToast],
  );

  const handleResetTelemetry = useCallback(async () => {
    try {
      const res = await apiClient.resetTelemetry();
      setLogs([]);
      setLogsTotal(0);
      setLiveEvents([]);
      setIncidents([]);
      setMitigations([]);
      setSelectedId(null);
      setSelectedDetail(null);
      showToast(
        `Cleared ${res.logsDeleted} log(s), ${res.incidentsDeleted} incident(s), and ${res.mitigationsDeleted} mitigation(s)`,
        "ok",
      );
      return true;
    } catch (err) {
      showToast(formatError(err, "Failed to reset workspace telemetry"), "error");
      return false;
    }
  }, [apiClient, showToast]);

  const handleSaveSettings = useCallback(
    async (patch: {
      auto_block_enabled?: boolean;
      auto_block_threshold?: number;
      default_block_duration_min?: number;
      noise_filter_enabled?: boolean;
      noise_filter_rules?: NoiseFilterRules;
      custom_field_mappings?: CustomFieldMappings;
    }): Promise<boolean> => {
      try {
        const updated = await apiClient.updateSettings(patch);
        setSettings(updated);
        showToast("Organization settings saved");
        return true;
      } catch (err) {
        showToast(formatError(err, "Failed to save settings"), "error");
        return false;
      }
    },
    [apiClient, showToast],
  );

  const handleToggleAutoBlock = useCallback(async () => {
    if (!userCanManageOrg || savingAutoBlock) return;
    const current = settings?.autoBlockEnabled ?? true;
    const next = !current;
    setSavingAutoBlock(true);
    try {
      const updated = await apiClient.updateSettings({ auto_block_enabled: next });
      setSettings(updated);
      showToast(
        next
          ? `Auto-Block enabled for risk scores >= ${updated.autoBlockThreshold}`
          : "Auto-Block paused; manual operator confirmation required",
      );
    } catch (err) {
      showToast(formatError(err, "Failed to toggle Auto-Block"), "error");
    } finally {
      setSavingAutoBlock(false);
    }
  }, [apiClient, settings, userCanManageOrg, savingAutoBlock, showToast]);

  const handleCreateOrganization = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newOrgName.trim();
    if (trimmed.length < 2 || creatingOrg) return;
    setCreatingOrg(true);
    setOrgCreateError(null);
    try {
      const res = await fetch(`${WWW_URL}/api/me`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: trimmed }),
      });
      const data = (await res.json()) as SessionResponse & { error?: string };
      if (!res.ok) {
        setOrgCreateError(data.error ?? "Failed to create workspace");
        return;
      }
      const nextOrgs = data.organizations ?? [];
      setOrganizations(nextOrgs);
      if (data.token) {
        tokenRef.current = data.token;
        setApiToken(data.token);
      }
      const nextId = data.activeOrganizationId ?? nextOrgs[0]?.id ?? null;
      activeOrgIdRef.current = nextId;
      setActiveOrgId(nextId);
      setNewOrgName("");
    } catch {
      setOrgCreateError("Could not reach the authentication service");
    } finally {
      setCreatingOrg(false);
    }
  };

  const handleSignOut = async () => {
    if (signingOut) return;
    setSigningOut(true);
    await fetch(`${WWW_URL}/api/me`, {
      method: "DELETE",
      credentials: "include",
    }).catch(() => null);
    window.location.replace(`${WWW_URL}/login`);
  };

  const handleToggleVectorFilter = useCallback((mitre: string) => {
    setQuery((prev) => (prev.trim().toLowerCase() === mitre.toLowerCase() ? "" : mitre));
  }, []);

  const handleSelectHost = useCallback((nextHostId: string) => {
    setHostId((prev) => (prev === nextHostId ? "all" : nextHostId));
  }, []);

  if (authState === "error") {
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
              onClick={() => void checkSession()}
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

  if (authState !== "authenticated" || !authUser) {
    return (
      <div className="bg-canvas text-ink-secondary flex min-h-svh items-center justify-center font-mono text-[12.5px]">
        Checking session...
      </div>
    );
  }

  if (organizations.length === 0) {
    return (
      <div className="bg-canvas text-ink flex min-h-svh flex-col items-center justify-center px-4">
        <div className="border-line bg-panel w-full max-w-[420px] rounded-lg border p-6">
          <div className="mb-4">
            <CyberLedgerMark size={20} />
          </div>
          <h1 className="text-[16px] font-semibold tracking-[-0.02em]">
            Create your security workspace
          </h1>
          <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
            Your account isn&apos;t linked to an organization yet. Create a workspace to provision
            API keys, ingest telemetry, and manage SOAR policies.
          </p>

          <form
            onSubmit={(e) => void handleCreateOrganization(e)}
            className="mt-4 flex flex-col gap-3"
          >
            <div>
              <label
                htmlFor="orgNameInput"
                className="text-ink-secondary block text-[12px] font-medium"
              >
                Workspace name
              </label>
              <input
                id="orgNameInput"
                type="text"
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                placeholder="Acme Security Ops"
                minLength={2}
                maxLength={80}
                required
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-9 w-full rounded-md border px-3 text-[13px] focus:outline-none"
              />
            </div>
            {orgCreateError ? <p className="text-danger text-[12px]">{orgCreateError}</p> : null}
            <div className="flex items-center justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="border-line bg-surface text-ink-secondary hover:text-ink h-8 cursor-pointer rounded-md border px-3 text-[12px] font-medium"
              >
                Sign out
              </button>
              <button
                type="submit"
                disabled={creatingOrg || newOrgName.trim().length < 2}
                className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-4 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                {creatingOrg ? "Creating..." : "Create workspace"}
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  if (pairRoute.active) {
    return (
      <DevicePairingView
        initialCode={pairRoute.code}
        activeOrgName={activeOrg?.name ?? "Workspace"}
        canApprove={userCanManageOrg}
        apiClient={apiClient}
        onComplete={() => {
          window.history.pushState({}, "", "/");
          setPairRoute({ active: false, code: null });
        }}
      />
    );
  }

  const autoBlockEnabled = settings?.autoBlockEnabled ?? true;
  const autoBlockThreshold = settings?.autoBlockThreshold ?? 90;
  const defaultDurationMin = settings?.defaultBlockDurationMin ?? 60;
  const selectedHostLabel =
    hostId === "all" ? "All hosts" : (hostsById.get(hostId)?.hostname ?? "Selected host");

  const navBadges: Partial<Record<TabId, { text: string; tone: "alert" | "live" | "neutral" }>> = {
    incidents: {
      text: String(incidents.length),
      tone: kpiStats.openCount > 0 ? "alert" : "neutral",
    },
    feed: {
      text: feedPaused ? "Paused" : socketState === "connected" ? "Live" : "Sync",
      tone: feedPaused ? "neutral" : socketState === "connected" ? "live" : "neutral",
    },
    blocked: { text: String(kpiStats.activeBlockedIps), tone: "neutral" },
    servers: { text: `${kpiStats.onlineHosts}/${hosts.length}`, tone: "neutral" },
    "api-keys": { text: String(apiKeys.filter((k) => !k.revokedAt).length), tone: "neutral" },
    allowlists: { text: String(allowlists.length), tone: "neutral" },
  };

  const showCharts = tab === "overview" || tab === "incidents";
  const showIncidents = tab === "overview" || tab === "incidents";
  const showMitigations = tab === "blocked";
  const showFeed = tab === "overview" || tab === "feed";
  const showServers = tab === "overview" || tab === "servers";
  const showRightRail = showFeed || showServers;
  const showAdminTab = tab === "api-keys" || tab === "allowlists" || tab === "settings";

  return (
    <div className="bg-canvas text-ink flex min-h-svh text-[13.5px]">
      <aside
        aria-label="Primary navigation"
        className={`border-line bg-canvas fixed inset-y-0 left-0 z-40 flex w-[240px] shrink-0 flex-col border-r transition-transform duration-150 lg:sticky lg:top-0 lg:h-svh lg:translate-x-0 ${
          menuOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="border-line flex h-14 items-center justify-between border-b px-4">
          <a href={WWW_URL} aria-label="cyberLedger home" className="rounded">
            <CyberLedgerMark size={20} />
          </a>
          {activeOrg ? (
            <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase">
              {activeOrg.role}
            </span>
          ) : null}
        </div>

        <div className="flex flex-col gap-2 p-3">
          {organizations.length > 1 ? (
            <div className="border-line bg-panel hover:border-line-hover relative flex h-8 items-center rounded-md border px-2.5 transition-colors">
              <select
                value={activeOrgId ?? ""}
                onChange={(e) => {
                  const next = e.target.value;
                  activeOrgIdRef.current = next;
                  setActiveOrgId(next);
                  setHostId("all");
                }}
                aria-label="Switch organization"
                className="text-ink w-full cursor-pointer appearance-none bg-transparent pr-5 text-[12px] font-medium focus:outline-none"
              >
                {organizations.map((org) => (
                  <option key={org.id} value={org.id} className="bg-panel text-ink">
                    {org.name}
                  </option>
                ))}
              </select>
              <span
                className="text-ink-muted pointer-events-none absolute right-2.5"
                aria-hidden="true"
              >
                {CHEVRON_DOWN_ICON}
              </span>
            </div>
          ) : activeOrg ? (
            <div className="text-ink-secondary truncate px-1 text-[12px] font-medium">
              {activeOrg.name}
            </div>
          ) : null}

          <div className="border-line bg-panel hover:border-line-hover relative flex h-9 items-center rounded-md border px-2.5 transition-colors">
            <span
              className={`mr-2 h-2 w-2 shrink-0 rounded-full ${
                kpiStats.onlineHosts > 0 ? "bg-safe" : "bg-ink-muted"
              }`}
              aria-hidden="true"
            />
            <select
              value={hostId}
              onChange={(e) => setHostId(e.target.value)}
              aria-label="Filter by server"
              className="text-ink w-full cursor-pointer appearance-none bg-transparent pr-5 font-mono text-[12px] focus:outline-none"
            >
              <option value="all" className="bg-panel text-ink">
                All servers ({hosts.length})
              </option>
              {hosts.map((h) => (
                <option key={h.id} value={h.id} className="bg-panel text-ink">
                  {h.hostname} ({h.status})
                </option>
              ))}
            </select>
            <span
              className="text-ink-muted pointer-events-none absolute right-2.5"
              aria-hidden="true"
            >
              {CHEVRON_DOWN_ICON}
            </span>
          </div>
        </div>

        <div className="flex flex-1 flex-col overflow-y-auto px-2.5">
          <div className="text-ink-muted px-1.5 pt-1 pb-1.5 font-mono text-[10.5px] tracking-[0.06em] uppercase">
            Workspace
          </div>
          <nav className="flex flex-col gap-0.5" aria-label="Console views">
            {WORKSPACE_NAV_ITEMS.map((item) => {
              const active = tab === item.id;
              const badge = navBadges[item.id];
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setTab(item.id);
                    setMenuOpen(false);
                  }}
                  className={`flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors ${
                    active
                      ? "bg-surface text-ink"
                      : "text-ink-secondary hover:bg-panel hover:text-ink"
                  }`}
                >
                  <span className={active ? "text-ink" : "text-ink-muted"}>{item.icon}</span>
                  <span className="flex-1 truncate">{item.label}</span>
                  {badge ? (
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] leading-none ${
                        badge.tone === "alert"
                          ? "bg-danger/15 text-danger"
                          : badge.tone === "live"
                            ? "bg-safe/15 text-safe"
                            : "bg-well text-ink-muted border-line border"
                      }`}
                    >
                      {badge.text}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </nav>

          <div className="text-ink-muted mt-4 px-1.5 pt-1 pb-1.5 font-mono text-[10.5px] tracking-[0.06em] uppercase">
            Administration
          </div>
          <nav className="flex flex-col gap-0.5" aria-label="Administration views">
            {ADMIN_NAV_ITEMS.map((item) => {
              const active = tab === item.id;
              const badge = navBadges[item.id];
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setTab(item.id);
                    setMenuOpen(false);
                  }}
                  className={`flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors ${
                    active
                      ? "bg-surface text-ink"
                      : "text-ink-secondary hover:bg-panel hover:text-ink"
                  }`}
                >
                  <span className={active ? "text-ink" : "text-ink-muted"}>{item.icon}</span>
                  <span className="flex-1 truncate">{item.label}</span>
                  {badge ? (
                    <span className="bg-well text-ink-muted border-line rounded border px-1.5 py-0.5 font-mono text-[10.5px] leading-none">
                      {badge.text}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="border-line flex flex-col gap-3 border-t p-3">
          <div className="border-line bg-panel flex items-center justify-between gap-2 rounded-md border px-3 py-2.5">
            <div className="min-w-0">
              <div className="text-ink text-[12.5px] font-medium">Auto-Block</div>
              <div className="text-ink-muted font-mono text-[11px]">
                {autoBlockEnabled ? `Risk >= ${autoBlockThreshold} active` : "Manual review only"}
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoBlockEnabled}
              disabled={!userCanManageOrg || savingAutoBlock}
              title={
                userCanManageOrg
                  ? "Toggle autonomous SOAR blocking"
                  : "Only organization owners and admins can change Auto-Block"
              }
              aria-label={`Toggle automatic blocking for risk ${autoBlockThreshold} and above`}
              onClick={() => void handleToggleAutoBlock()}
              className={`relative h-5 w-9 shrink-0 cursor-pointer rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                autoBlockEnabled ? "border-accent bg-accent" : "border-line-hover bg-well"
              }`}
            >
              <span
                className={`bg-ink block h-3.5 w-3.5 rounded-full transition-transform ${
                  autoBlockEnabled ? "translate-x-[17px]" : "translate-x-[2px]"
                }`}
              />
            </button>
          </div>

          <div className="flex items-center gap-2.5 px-1">
            <div
              aria-hidden="true"
              className="border-line bg-surface text-ink-soft flex h-8 w-8 shrink-0 items-center justify-center rounded-md border font-mono text-[11px] font-medium"
            >
              {getInitials(authUser.name, authUser.email)}
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-ink truncate text-[12.5px] font-medium">
                {authUser.name || authUser.email.split("@")[0]}
              </div>
              <div className="text-ink-muted truncate font-mono text-[11px]">{authUser.email}</div>
            </div>
            <button
              type="button"
              onClick={() => void handleSignOut()}
              disabled={signingOut}
              title="Sign out"
              aria-label="Sign out"
              className="text-ink-muted hover:bg-surface hover:text-ink flex h-7 w-7 cursor-pointer items-center justify-center rounded-md transition-colors disabled:opacity-50"
            >
              {SIGN_OUT_ICON}
            </button>
          </div>
        </div>
      </aside>

      {menuOpen ? (
        <div
          onClick={() => setMenuOpen(false)}
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
        />
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="border-line bg-canvas/95 sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4 backdrop-blur-xs sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-label="Toggle navigation menu"
              aria-expanded={menuOpen}
              className="border-line bg-panel text-ink-secondary hover:text-ink flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md border lg:hidden"
            >
              {MENU_ICON}
            </button>
            <h1 className="text-ink truncate text-[15px] font-semibold tracking-[-0.02em]">
              {TITLES[tab]}
            </h1>
            <span className="border-line bg-panel text-ink-secondary hidden items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] sm:inline-flex">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  socketState === "connected"
                    ? "bg-safe"
                    : socketState === "connecting"
                      ? "bg-warn animate-pulse"
                      : "bg-danger"
                }`}
                aria-hidden="true"
              />
              <span>
                {socketState === "connected"
                  ? "Realtime connected"
                  : socketState === "connecting"
                    ? "Connecting..."
                    : "Stream offline"}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-2">
            <div className="border-line bg-well focus-within:border-line-strong relative hidden h-8 w-[210px] items-center rounded-md border px-2.5 md:flex lg:w-[240px]">
              {SEARCH_ICON}
              <input
                ref={searchInputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search IP, MITRE, log..."
                aria-label="Filter incidents and logs by IP, MITRE technique, or message"
                className="text-ink placeholder:text-ink-muted w-full bg-transparent text-[12.5px] focus:outline-none"
              />
              {query.length > 0 ? (
                <button
                  type="button"
                  onClick={() => {
                    setQuery("");
                    searchInputRef.current?.focus();
                  }}
                  aria-label="Clear search"
                  className="text-ink-muted hover:text-ink ml-1 cursor-pointer text-[14px] leading-none"
                >
                  &times;
                </button>
              ) : null}
            </div>

            <div
              role="group"
              aria-label="Time range"
              className="border-line bg-well hidden items-center rounded-md border p-0.5 sm:flex"
            >
              {TIME_RANGES.map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRange(r)}
                  className={`h-6 cursor-pointer rounded px-2 font-mono text-[11.5px] transition-colors ${
                    range === r ? "bg-surface text-ink" : "text-ink-muted hover:text-ink-secondary"
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="bg-ink text-canvas inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md px-3 text-[12.5px] font-medium transition-opacity hover:opacity-90"
            >
              {PLUS_ICON}
              <span>Add server</span>
            </button>
          </div>
        </header>

        <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-4 p-4 sm:p-6">
          {apiError ? (
            <div className="border-danger/40 bg-danger/10 text-danger flex flex-wrap items-center justify-between gap-2 rounded-lg border px-4 py-2.5 text-[12.5px]">
              <span>API sync issue: {apiError}</span>
              <button
                type="button"
                onClick={() => {
                  void loadWorkspaceData();
                  void loadLogs();
                }}
                className="border-danger/40 bg-panel text-ink hover:bg-surface h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium"
              >
                Retry sync
              </button>
            </div>
          ) : null}

          {!showAdminTab ? (
            <section
              aria-label="Key telemetry metrics"
              className="border-line bg-line grid grid-cols-1 gap-px overflow-hidden rounded-lg border sm:grid-cols-2 xl:grid-cols-4"
            >
              <div className="bg-panel p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-ink-secondary text-[12px] font-medium">
                    Logs ingested ({range})
                  </span>
                  <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                    {selectedHostLabel}
                  </span>
                </div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                    {fmtCompact(logsTotal)}
                  </span>
                </div>
                <div className="text-ink-muted mt-2 text-[11.5px]">
                  {logs.length} loaded in window
                </div>
              </div>

              <div className="bg-panel p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-ink-secondary text-[12px] font-medium">
                    Active incidents
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
                      kpiStats.openCount > 0 ? "bg-warn/12 text-warn" : "bg-safe/12 text-safe"
                    }`}
                  >
                    {kpiStats.openCount > 0 ? `${kpiStats.openCount} open` : "all contained"}
                  </span>
                </div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                    {kpiStats.activeIncidentCount}
                  </span>
                  <span className="text-ink-muted font-mono text-[12px]">
                    {incidents.length} total
                  </span>
                </div>
                <div className="text-ink-muted mt-2 text-[11.5px]">Deduplicated by source IP</div>
              </div>

              <div className="bg-panel p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-ink-secondary text-[12px] font-medium">
                    Active IP blocks
                  </span>
                  <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                    {defaultDurationMin}m TTL
                  </span>
                </div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                    {kpiStats.activeBlockedIps}
                  </span>
                </div>
                <div className="text-ink-muted mt-2 text-[11.5px]">
                  {kpiStats.autoBlocks} automatic, {kpiStats.manualBlocks} manual
                </div>
              </div>

              <div className="bg-panel p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-ink-secondary text-[12px] font-medium">
                    Connected agents
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
                      socketState === "connected"
                        ? "bg-safe/12 text-safe"
                        : "bg-well text-ink-muted border-line border"
                    }`}
                  >
                    {socketState === "connected" ? "/dashboard live" : socketState}
                  </span>
                </div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                    {kpiStats.onlineHosts}/{hosts.length}
                  </span>
                </div>
                <div className="text-ink-muted mt-2 text-[11.5px]">
                  {initialLoading ? "Syncing workspace..." : `${allowlists.length} allowlist rules`}
                </div>
              </div>
            </section>
          ) : null}

          {showCharts ? (
            <section
              aria-label="Traffic and attack vector analytics"
              className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]"
            >
              <div className="border-line bg-panel rounded-lg border p-4 sm:p-5">
                <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
                      Traffic and threat velocity
                    </h2>
                    <p className="text-ink-muted mt-0.5 text-[12px]">
                      Live normalized events vs. denied, failed, or correlated threat activity
                    </p>
                  </div>
                  <div className="text-ink-secondary flex items-center gap-3.5 text-[11.5px]">
                    <span className="inline-flex items-center gap-1.5">
                      <i className="bg-baseline inline-block h-1.5 w-1.5 rounded-full" />
                      All events
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <i className="bg-danger inline-block h-1.5 w-1.5 rounded-full" />
                      Threats
                    </span>
                  </div>
                </div>
                <TrafficChart data={trafficSeries} />
              </div>

              <AttackVectorsCard
                vectors={vectorStats.vectors}
                maxCount={vectorStats.maxCount}
                totalHits={vectorStats.totalHits}
                activeQueryLower={activeQueryLower}
                onToggleFilter={handleToggleVectorFilter}
              />
            </section>
          ) : null}

          {showIncidents || showRightRail ? (
            <section
              aria-label="Incidents, live stream, and servers"
              className={`grid grid-cols-1 gap-4 ${
                showIncidents && showRightRail
                  ? "xl:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]"
                  : ""
              }`}
            >
              {showIncidents ? (
                <IncidentsPanel
                  tab={tab}
                  incidents={visibleIncidents}
                  mitigations={mitigations}
                  hostsById={hostsById}
                  selectedIncident={selectedIncident}
                  selectedDetail={selectedDetail}
                  detailLoading={detailLoading}
                  canMitigate={userCanMitigate}
                  canManageOrg={userCanManageOrg}
                  busyIps={busyIps}
                  busyStatusId={busyStatusId}
                  onSelectIncident={setSelectedId}
                  onBlockIp={(inc) => void handleBlockIp(inc.attackerIp, inc.id)}
                  onUnblockIp={(inc) => void handleUnblockIp(inc.attackerIp, inc.id)}
                  onUpdateStatus={(id, status) => void handleUpdateIncidentStatus(id, status)}
                  onSafelist={(ip) => void handleCreateAllowlist(ip, `Allowlisted from incident`)}
                />
              ) : null}

              {showRightRail ? (
                <div className="flex min-w-0 flex-col gap-4">
                  {showFeed ? (
                    <LiveFeedCard
                      tab={tab}
                      hostLabel={selectedHostLabel}
                      layerFilter={layerFilter}
                      onLayerFilterChange={setLayerFilter}
                      feedPaused={feedPaused}
                      feedRows={feedRows}
                      totalLogs={logsTotal}
                      loading={logsLoading}
                      onTogglePause={() => setFeedPaused((prev) => !prev)}
                      onRefresh={() => void loadLogs()}
                    />
                  ) : null}

                  {showServers ? (
                    <ServersCard
                      hosts={hosts}
                      activeHostId={hostId}
                      onSelectHost={handleSelectHost}
                      onAddServer={() => setModalOpen(true)}
                    />
                  ) : null}
                </div>
              ) : null}
            </section>
          ) : null}

          {showMitigations ? (
            <MitigationsPanel
              mitigations={mitigations}
              hostsById={hostsById}
              defaultDurationMin={defaultDurationMin}
              canMitigate={userCanMitigate}
              busyIps={busyIps}
              onBlockManual={(ip, duration) => handleBlockIp(ip, null, duration)}
              onUnblockManual={(ip) => handleUnblockIp(ip, null)}
            />
          ) : null}

          {tab === "api-keys" ? (
            <ApiKeysPanel
              apiKeys={apiKeys}
              canManageOrg={userCanManageOrg}
              onCreateKey={handleCreateApiKey}
              onRevokeKey={handleRevokeApiKey}
            />
          ) : null}

          {tab === "allowlists" ? (
            <AllowlistsPanel
              allowlists={allowlists}
              canManageOrg={userCanManageOrg}
              onCreateAllowlist={handleCreateAllowlist}
              onDeleteAllowlist={handleDeleteAllowlist}
            />
          ) : null}

          {tab === "settings" ? (
            <SettingsPanel
              settings={settings}
              canManageOrg={userCanManageOrg}
              onSaveSettings={handleSaveSettings}
              onResetTelemetry={handleResetTelemetry}
            />
          ) : null}
        </main>
      </div>

      <AddServerModal
        open={modalOpen}
        canCreateKey={userCanManageOrg}
        onCreateKey={handleCreateApiKey}
        onClose={() => setModalOpen(false)}
        onDone={() => {
          setModalOpen(false);
          void loadWorkspaceData();
          showToast("Refreshed connected hosts");
        }}
      />

      <div
        role="status"
        aria-live="polite"
        className={`border-line-strong bg-surface fixed right-5 bottom-5 z-50 flex items-center gap-2 rounded-md border px-3.5 py-2.5 text-[12.5px] shadow-2xl transition-all duration-200 ${
          toast.tone === "error" ? "border-danger/50 text-danger" : "text-ink"
        } ${
          toast.visible
            ? "translate-y-0 opacity-100"
            : "pointer-events-none translate-y-2 opacity-0"
        }`}
      >
        <span className={toast.tone === "error" ? "text-danger" : "text-safe"} aria-hidden="true">
          {TOAST_CHECK_ICON}
        </span>
        <span>{toast.message}</span>
      </div>
    </div>
  );
}
