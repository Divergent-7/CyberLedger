import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { startTransition, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";

import { API_URL, ApiRequestError, CyberLedgerApiClient, WWW_URL } from "@/lib/api";
import { connectDashboardSocket, type SocketConnectionState } from "@/lib/socket";
import {
  applyDeliveryUpdate,
  fmtTime,
  getTimeRangeStartIso,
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
  ApiLogsResponse,
  ApiMitigationWithDeliveries,
  ApiOrganizationSettings,
  CustomFieldMappings,
  FeedRow,
  IncidentStatus,
  LogSourceLayer,
  NoiseFilterRules,
  SessionResponse,
  TimeRange,
  UserOrganization,
} from "@/lib/types";

const EMPTY_ORGANIZATIONS: UserOrganization[] = [];

export const PENDING_PAIR_STORAGE_KEY = "cyberledger.pendingPairReturn";

export function persistPendingPairReturn(): void {
  const normalizedPath = window.location.pathname.replace(/\/+$/, "") || "/";
  if (normalizedPath !== "/pair") return;
  try {
    const params = new URLSearchParams(window.location.search);
    const rawCode = params.get("code")?.trim() ?? "";
    const target = rawCode ? `/pair?code=${encodeURIComponent(rawCode)}` : "/pair";
    window.sessionStorage.setItem(PENDING_PAIR_STORAGE_KEY, target);
  } catch {
    // Ignore storage failures in restricted contexts.
  }
}

export function consumePendingPairReturn(): string | null {
  try {
    const normalizedPath = window.location.pathname.replace(/\/+$/, "") || "/";
    if (normalizedPath === "/pair") {
      window.sessionStorage.removeItem(PENDING_PAIR_STORAGE_KEY);
      return null;
    }
    const savedReturn = window.sessionStorage.getItem(PENDING_PAIR_STORAGE_KEY);
    if (savedReturn?.startsWith("/pair")) {
      window.sessionStorage.removeItem(PENDING_PAIR_STORAGE_KEY);
      return savedReturn;
    }
  } catch {
    // Ignore storage failures.
  }
  return null;
}

export function formatError(err: unknown, fallback: string): string {
  if (err instanceof ApiRequestError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export interface LogsQueryFilter {
  range: TimeRange;
  hostId: string;
  layerFilter: LogSourceLayer | "all";
  query: string;
}

export const dashboardKeys = {
  session: ["session"] as const,
  workspace: (orgId: string) => ["workspace", orgId] as const,
  incidents: (orgId: string) => ["workspace", orgId, "incidents"] as const,
  incidentDetail: (orgId: string, incidentId: string) =>
    ["workspace", orgId, "incident-detail", incidentId] as const,
  hosts: (orgId: string) => ["workspace", orgId, "hosts"] as const,
  mitigations: (orgId: string) => ["workspace", orgId, "mitigations"] as const,
  allowlists: (orgId: string) => ["workspace", orgId, "allowlists"] as const,
  apiKeys: (orgId: string) => ["workspace", orgId, "api-keys"] as const,
  settings: (orgId: string) => ["workspace", orgId, "settings"] as const,
  logsAll: (orgId: string) => ["workspace", orgId, "logs"] as const,
  logs: (orgId: string, filter: LogsQueryFilter) => ["workspace", orgId, "logs", filter] as const,
};

export function useDashboardSession() {
  const queryClient = useQueryClient();
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);

  const sessionQuery = useQuery<SessionResponse | null>({
    queryKey: dashboardKeys.session,
    queryFn: async ({ signal }) => {
      const res = await fetch(`${API_URL}/api/me`, {
        credentials: "include",
        signal,
      });
      if (res.status === 401 || res.status === 403) {
        persistPendingPairReturn();
        window.location.replace(`${WWW_URL}/login`);
        return null;
      }
      if (!res.ok) {
        throw new Error(`Session check failed (HTTP ${res.status})`);
      }
      const data = (await res.json()) as SessionResponse;
      if (!data?.user) {
        persistPendingPairReturn();
        window.location.replace(`${WWW_URL}/login`);
        return null;
      }
      return data;
    },
    staleTime: 60_000,
    retry: false,
    refetchOnWindowFocus: false,
  });

  const session = sessionQuery.data ?? null;
  const organizations = session?.organizations ?? EMPTY_ORGANIZATIONS;
  const activeOrgId = useMemo(() => {
    if (selectedOrgId && organizations.some((org) => org.id === selectedOrgId)) {
      return selectedOrgId;
    }
    return session?.activeOrganizationId ?? organizations[0]?.id ?? null;
  }, [selectedOrgId, organizations, session?.activeOrganizationId]);

  const tokenRef = useRef<string | null>(session?.token ?? null);
  tokenRef.current = session?.token ?? null;
  const activeOrgIdRef = useRef<string | null>(activeOrgId);
  activeOrgIdRef.current = activeOrgId;

  const refreshSessionToken = useCallback(async (): Promise<string | null> => {
    try {
      const res = await fetch(`${API_URL}/api/me`, { credentials: "include" });
      if (!res.ok) return null;
      const data = (await res.json()) as SessionResponse;
      if (data.token) {
        tokenRef.current = data.token;
        queryClient.setQueryData<SessionResponse | null>(dashboardKeys.session, (prev) =>
          prev ? { ...prev, ...data } : data,
        );
        return data.token;
      }
      return null;
    } catch {
      return null;
    }
  }, [queryClient]);

  const apiClient = useMemo(
    () =>
      new CyberLedgerApiClient({
        getToken: () => tokenRef.current,
        getOrganizationId: () => activeOrgIdRef.current,
        refreshToken: refreshSessionToken,
      }),
    [refreshSessionToken],
  );

  const createOrgMutation = useMutation({
    mutationFn: async (name: string) => {
      const res = await fetch(`${API_URL}/api/me`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name }),
      });
      const data = (await res.json()) as SessionResponse & { error?: string };
      if (!res.ok) {
        throw new Error(data.error ?? "Failed to create workspace");
      }
      return data;
    },
    onSuccess: (data) => {
      queryClient.setQueryData<SessionResponse | null>(dashboardKeys.session, (prev) => ({
        ...prev,
        ...data,
        user: data.user ?? prev?.user,
      }));
      const nextId = data.activeOrganizationId ?? data.organizations?.[0]?.id ?? null;
      if (nextId) {
        setSelectedOrgId(nextId);
      }
    },
  });

  const signOutMutation = useMutation({
    mutationFn: async () => {
      await fetch(`${API_URL}/api/me`, {
        method: "DELETE",
        credentials: "include",
      }).catch(() => null);
      window.location.replace(`${WWW_URL}/login`);
    },
  });

  return {
    sessionQuery,
    session,
    authUser: session?.user ?? null,
    apiToken: session?.token ?? null,
    organizations,
    activeOrgId,
    activeOrg: organizations.find((org) => org.id === activeOrgId) ?? organizations[0] ?? null,
    setActiveOrgId: setSelectedOrgId,
    apiClient,
    createOrgMutation,
    signOutMutation,
  };
}

export function useWorkspaceQueries(
  apiClient: CyberLedgerApiClient,
  orgId: string | null,
  enabled: boolean,
  logsFilter: LogsQueryFilter,
) {
  const ready = enabled && Boolean(orgId);
  const safeOrgId = orgId ?? "";

  const incidentsQuery = useQuery({
    queryKey: dashboardKeys.incidents(safeOrgId),
    queryFn: ({ signal }) => apiClient.listIncidents({ limit: 100 }, signal),
    enabled: ready,
    staleTime: 15_000,
  });

  const hostsQuery = useQuery({
    queryKey: dashboardKeys.hosts(safeOrgId),
    queryFn: ({ signal }) => apiClient.listHosts(signal),
    enabled: ready,
    staleTime: 15_000,
  });

  const mitigationsQuery = useQuery({
    queryKey: dashboardKeys.mitigations(safeOrgId),
    queryFn: ({ signal }) => apiClient.listMitigations({ limit: 100 }, signal),
    enabled: ready,
    staleTime: 15_000,
  });

  const allowlistsQuery = useQuery({
    queryKey: dashboardKeys.allowlists(safeOrgId),
    queryFn: ({ signal }) => apiClient.listAllowlists(signal),
    enabled: ready,
    staleTime: 30_000,
  });

  const apiKeysQuery = useQuery({
    queryKey: dashboardKeys.apiKeys(safeOrgId),
    queryFn: ({ signal }) => apiClient.listApiKeys(signal),
    enabled: ready,
    staleTime: 30_000,
  });

  const settingsQuery = useQuery({
    queryKey: dashboardKeys.settings(safeOrgId),
    queryFn: ({ signal }) => apiClient.getSettings(signal),
    enabled: ready,
    staleTime: 30_000,
  });

  const logsQuery = useQuery({
    queryKey: dashboardKeys.logs(safeOrgId, logsFilter),
    queryFn: ({ signal }) =>
      apiClient.listLogs(
        {
          from: getTimeRangeStartIso(logsFilter.range),
          host_id: logsFilter.hostId !== "all" ? logsFilter.hostId : undefined,
          source_layer: logsFilter.layerFilter !== "all" ? logsFilter.layerFilter : undefined,
          search: logsFilter.query.trim() || undefined,
          limit: 200,
        },
        signal,
      ),
    enabled: ready,
    staleTime: 10_000,
    placeholderData: (previousData) => previousData,
  });

  const workspaceQueries = [
    incidentsQuery,
    hostsQuery,
    mitigationsQuery,
    allowlistsQuery,
    apiKeysQuery,
    settingsQuery,
  ];
  const firstError = workspaceQueries.find((q) => q.error)?.error ?? null;

  return {
    incidentsQuery,
    hostsQuery,
    mitigationsQuery,
    allowlistsQuery,
    apiKeysQuery,
    settingsQuery,
    logsQuery,
    initialLoading: workspaceQueries.some((q) => q.isLoading),
    apiError: firstError ? formatError(firstError, "Unable to reach the CyberLedger API") : null,
  };
}

export function useIncidentDetailQuery(
  apiClient: CyberLedgerApiClient,
  orgId: string | null,
  enabled: boolean,
  incidentId: string | null,
) {
  return useQuery({
    queryKey: dashboardKeys.incidentDetail(orgId ?? "", incidentId ?? ""),
    queryFn: ({ signal }) => apiClient.getIncidentDetail(incidentId as string, signal),
    enabled: enabled && Boolean(orgId) && Boolean(incidentId),
    staleTime: 10_000,
  });
}

export function useDashboardRealtimeSync(options: {
  enabled: boolean;
  apiToken: string | null;
  orgId: string | null;
  feedPaused: boolean;
  logsFilter: LogsQueryFilter;
  selectedIncidentId: string | null;
}) {
  const { enabled, apiToken, orgId, feedPaused, logsFilter, selectedIncidentId } = options;
  const queryClient = useQueryClient();
  const [socketState, setSocketState] = useState<SocketConnectionState>("disconnected");
  const [liveEvents, setLiveEvents] = useState<FeedRow[]>([]);

  const feedPausedRef = useRef(feedPaused);
  feedPausedRef.current = feedPaused;
  const selectedIdRef = useRef(selectedIncidentId);
  selectedIdRef.current = selectedIncidentId;
  const logsFilterRef = useRef(logsFilter);
  logsFilterRef.current = logsFilter;

  const clearLiveEvents = useCallback(() => {
    setLiveEvents([]);
  }, []);

  const appendLiveEvent = useCallback((row: FeedRow) => {
    if (feedPausedRef.current) return;
    startTransition(() => {
      setLiveEvents((prev) => [row, ...prev.slice(0, 29).map((r) => ({ ...r, isNew: false }))]);
    });
  }, []);

  useEffect(() => {
    setLiveEvents([]);
  }, [orgId]);

  // socket.io does not replay events missed while disconnected. Survives socket
  // re-creation (e.g. after a token refresh), so either kind of reconnect resyncs.
  const lostConnectionRef = useRef(false);

  useEffect(() => {
    if (!enabled || !apiToken || !orgId) {
      setSocketState("disconnected");
      return;
    }

    return connectDashboardSocket(apiToken, orgId, {
      onStatusChange: (status) => {
        setSocketState(status);
        if (status === "disconnected") {
          lostConnectionRef.current = true;
        } else if (status === "connected" && lostConnectionRef.current) {
          lostConnectionRef.current = false;
          void queryClient.invalidateQueries({ queryKey: dashboardKeys.workspace(orgId) });
        }
      },
      // Refetching the session mints a fresh token; the new apiToken re-runs this effect.
      onTokenExpired: () => {
        void queryClient.invalidateQueries({ queryKey: dashboardKeys.session });
      },
      onIncidentUpserted: ({ created, incident }) => {
        queryClient.setQueryData<ApiIncident[]>(dashboardKeys.incidents(orgId), (prev = []) =>
          upsertIncidentList(prev, incident),
        );
        if (selectedIdRef.current === incident.id) {
          void queryClient.invalidateQueries({
            queryKey: dashboardKeys.incidentDetail(orgId, incident.id),
          });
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
        queryClient.setQueryData<ApiMitigationWithDeliveries[]>(
          dashboardKeys.mitigations(orgId),
          (prev = []) => upsertMitigationList(prev, { mitigation, deliveries }),
        );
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
        queryClient.setQueryData<ApiMitigationWithDeliveries[]>(
          dashboardKeys.mitigations(orgId),
          (prev = []) => applyDeliveryUpdate(prev, delivery),
        );
      },
      onHostStatus: (payload) => {
        queryClient.setQueryData<ApiHost[]>(dashboardKeys.hosts(orgId), (prev = []) => {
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
              organizationId: orgId,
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
        queryClient.setQueryData<ApiLogsResponse>(
          dashboardKeys.logs(orgId, logsFilterRef.current),
          (prev) => {
            if (!prev) return prev;
            const existingIds = new Set(prev.logs.map((row) => row.id));
            const fresh = incoming.filter((row) => !existingIds.has(row.id));
            if (fresh.length === 0) return prev;
            return {
              ...prev,
              logs: [...fresh, ...prev.logs].slice(0, 200),
              total: prev.total + fresh.length,
            };
          },
        );
      },
    });
  }, [enabled, apiToken, orgId, queryClient, appendLiveEvent]);

  return { socketState, liveEvents, clearLiveEvents };
}

export function useDashboardMutations(
  apiClient: CyberLedgerApiClient,
  orgId: string | null,
  clearLiveEvents: () => void,
) {
  const queryClient = useQueryClient();
  const [busyIps, setBusyIps] = useState<Set<string>>(() => new Set());
  const [busyStatusId, setBusyStatusId] = useState<string | null>(null);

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

  const blockIp = useCallback(
    async (targetIp: string, incidentId?: string | null, durationMinutes?: number | null) => {
      if (!orgId) return;
      await withBusyIp(targetIp, async () => {
        try {
          const result = await apiClient.blockIp({
            target_ip: targetIp,
            incident_id: incidentId ?? null,
            duration_minutes: durationMinutes,
          });
          queryClient.setQueryData<ApiMitigationWithDeliveries[]>(
            dashboardKeys.mitigations(orgId),
            (prev = []) => upsertMitigationList(prev, result),
          );
          if (incidentId) {
            queryClient.setQueryData<ApiIncident[]>(dashboardKeys.incidents(orgId), (prev = []) =>
              prev.map((inc) => (inc.id === incidentId ? { ...inc, status: "mitigated" } : inc)),
            );
          }
          toast.success(
            `Blocked ${targetIp} across ${result.deliveries.length} host(s)${
              result.mitigation.durationMinutes
                ? ` (${result.mitigation.durationMinutes}m TTL)`
                : " (permanent)"
            }`,
          );
        } catch (err) {
          toast.error(formatError(err, `Failed to block ${targetIp}`));
        }
      });
    },
    [apiClient, orgId, queryClient, withBusyIp],
  );

  const unblockIp = useCallback(
    async (targetIp: string, incidentId?: string | null) => {
      if (!orgId) return;
      await withBusyIp(targetIp, async () => {
        try {
          const result = await apiClient.unblockIp({
            target_ip: targetIp,
            incident_id: incidentId ?? null,
          });
          queryClient.setQueryData<ApiMitigationWithDeliveries[]>(
            dashboardKeys.mitigations(orgId),
            (prev = []) => upsertMitigationList(prev, result),
          );
          toast.success(
            `Queued unblock for ${targetIp} across ${result.deliveries.length} host(s)`,
          );
        } catch (err) {
          toast.error(formatError(err, `Failed to unblock ${targetIp}`));
        }
      });
    },
    [apiClient, orgId, queryClient, withBusyIp],
  );

  const updateIncidentStatus = useCallback(
    async (incidentId: string, status: IncidentStatus) => {
      if (!orgId) return;
      setBusyStatusId(incidentId);
      try {
        const updated = await apiClient.updateIncidentStatus(incidentId, status);
        queryClient.setQueryData<ApiIncident[]>(dashboardKeys.incidents(orgId), (prev = []) =>
          upsertIncidentList(prev, updated),
        );
        queryClient.setQueryData<ApiIncidentDetail | undefined>(
          dashboardKeys.incidentDetail(orgId, incidentId),
          (prev) => (prev ? { ...prev, incident: updated } : prev),
        );
        toast.success(`Incident status updated to ${status.replace("_", " ")}`);
      } catch (err) {
        toast.error(formatError(err, "Failed to update incident status"));
      } finally {
        setBusyStatusId(null);
      }
    },
    [apiClient, orgId, queryClient],
  );

  const createAllowlist = useCallback(
    async (cidr: string, label: string): Promise<boolean> => {
      if (!orgId) return false;
      try {
        const created = await apiClient.createAllowlist({ cidr, label });
        queryClient.setQueryData<ApiAllowlist[]>(dashboardKeys.allowlists(orgId), (prev = []) => [
          created,
          ...prev.filter((item) => item.id !== created.id),
        ]);
        toast.success(`Allowlisted ${created.cidr} (${created.label})`);
        return true;
      } catch (err) {
        toast.error(formatError(err, `Failed to allowlist ${cidr}`));
        return false;
      }
    },
    [apiClient, orgId, queryClient],
  );

  const deleteHost = useCallback(
    async (id: string): Promise<boolean> => {
      if (!orgId) return false;
      try {
        const removed = await apiClient.deleteHost(id);
        queryClient.setQueryData<ApiHost[]>(dashboardKeys.hosts(orgId), (prev = []) =>
          prev.filter((item) => item.id !== id),
        );
        toast.success(`Removed host "${removed.hostname}"`);
        return true;
      } catch (err) {
        toast.error(formatError(err, "Failed to remove host"));
        return false;
      }
    },
    [apiClient, orgId, queryClient],
  );

  const deleteAllowlist = useCallback(
    async (id: string) => {
      if (!orgId) return;
      try {
        const removed = await apiClient.deleteAllowlist(id);
        queryClient.setQueryData<ApiAllowlist[]>(dashboardKeys.allowlists(orgId), (prev = []) =>
          prev.filter((item) => item.id !== id),
        );
        toast.success(`Removed ${removed.cidr} from allowlist`);
      } catch (err) {
        toast.error(formatError(err, "Failed to remove allowlist entry"));
      }
    },
    [apiClient, orgId, queryClient],
  );

  const createApiKey = useCallback(
    async (name: string): Promise<ApiCreatedKey | null> => {
      if (!orgId) return null;
      try {
        const created = await apiClient.createApiKey(name);
        queryClient.setQueryData<ApiKeyMetadata[]>(dashboardKeys.apiKeys(orgId), (prev = []) => [
          created,
          ...prev,
        ]);
        toast.success(`API key "${created.name}" created`);
        return created;
      } catch (err) {
        toast.error(formatError(err, "Failed to create API key"));
        return null;
      }
    },
    [apiClient, orgId, queryClient],
  );

  const revokeApiKey = useCallback(
    async (id: string) => {
      if (!orgId) return;
      try {
        const revoked = await apiClient.revokeApiKey(id);
        queryClient.setQueryData<ApiKeyMetadata[]>(dashboardKeys.apiKeys(orgId), (prev = []) =>
          prev.map((item) => (item.id === id ? revoked : item)),
        );
        toast.success(`Revoked API key "${revoked.name}"`);
      } catch (err) {
        toast.error(formatError(err, "Failed to revoke API key"));
      }
    },
    [apiClient, orgId, queryClient],
  );

  const saveSettings = useCallback(
    async (patch: {
      auto_block_enabled?: boolean;
      auto_block_threshold?: number;
      default_block_duration_min?: number;
      noise_filter_enabled?: boolean;
      noise_filter_rules?: NoiseFilterRules;
      custom_field_mappings?: CustomFieldMappings;
    }): Promise<boolean> => {
      if (!orgId) return false;
      try {
        const updated = await apiClient.updateSettings(patch);
        queryClient.setQueryData<ApiOrganizationSettings>(dashboardKeys.settings(orgId), updated);
        toast.success("Organization settings saved");
        return true;
      } catch (err) {
        toast.error(formatError(err, "Failed to save settings"));
        return false;
      }
    },
    [apiClient, orgId, queryClient],
  );

  const toggleAutoBlockMutation = useMutation({
    mutationFn: async (next: boolean) => apiClient.updateSettings({ auto_block_enabled: next }),
    onSuccess: (updated, next) => {
      if (orgId) {
        queryClient.setQueryData<ApiOrganizationSettings>(dashboardKeys.settings(orgId), updated);
      }
      toast.success(
        next
          ? `Auto-Block enabled for risk scores >= ${updated.autoBlockThreshold}`
          : "Auto-Block paused; manual operator confirmation required",
      );
    },
    onError: (err) => {
      toast.error(formatError(err, "Failed to toggle Auto-Block"));
    },
  });

  const resetTelemetry = useCallback(async (): Promise<boolean> => {
    if (!orgId) return false;
    try {
      const res = await apiClient.resetTelemetry();
      queryClient.setQueryData<ApiIncident[]>(dashboardKeys.incidents(orgId), []);
      queryClient.setQueryData<ApiMitigationWithDeliveries[]>(dashboardKeys.mitigations(orgId), []);
      void queryClient.invalidateQueries({ queryKey: dashboardKeys.logsAll(orgId) });
      clearLiveEvents();
      toast.success(
        `Cleared ${res.logsDeleted} log(s), ${res.incidentsDeleted} incident(s), and ${res.mitigationsDeleted} mitigation(s)`,
      );
      return true;
    } catch (err) {
      toast.error(formatError(err, "Failed to reset workspace telemetry"));
      return false;
    }
  }, [apiClient, orgId, queryClient, clearLiveEvents]);

  const refreshWorkspace = useCallback(() => {
    if (!orgId) return;
    void queryClient.invalidateQueries({ queryKey: dashboardKeys.workspace(orgId) });
  }, [orgId, queryClient]);

  return {
    busyIps,
    busyStatusId,
    savingAutoBlock: toggleAutoBlockMutation.isPending,
    blockIp,
    unblockIp,
    updateIncidentStatus,
    createAllowlist,
    deleteAllowlist,
    deleteHost,
    createApiKey,
    revokeApiKey,
    saveSettings,
    toggleAutoBlock: (next: boolean) => toggleAutoBlockMutation.mutate(next),
    resetTelemetry,
    refreshWorkspace,
  };
}
