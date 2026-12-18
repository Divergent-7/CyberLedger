import { getUserInitials } from "@cyberledger/contracts";
import { CyberLedgerMark } from "@cyberledger/ui";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  Key,
  LayoutGrid,
  LogOut,
  Menu,
  Plus,
  Search,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";
import { useCallback, useDeferredValue, useMemo, useRef, useState } from "react";
import { toast } from "sonner";

import { AddServerModal } from "@/components/AddServerModal";
import { AllowlistsPanel } from "@/components/AllowlistsPanel";
import { ApiKeysPanel } from "@/components/ApiKeysPanel";
import { AttackVectorsCard } from "@/components/AttackVectorsCard";
import { IncidentsPanel } from "@/components/IncidentsPanel";
import { LiveFeedCard } from "@/components/LiveFeedCard";
import { MitigationsPanel } from "@/components/MitigationsPanel";
import { PersonalTokensPanel } from "@/components/PersonalTokensPanel";
import { ServersCard } from "@/components/ServersCard";
import { SettingsPanel } from "@/components/SettingsPanel";
import { TrafficChart } from "@/components/TrafficChart";
import {
  useDashboardMutations,
  useDashboardRealtimeSync,
  useIncidentDetailQuery,
  useWorkspaceQueries,
} from "@/hooks/useDashboardData";
import { type CyberLedgerApiClient, WWW_URL } from "@/lib/api";
import {
  buildAttackVectors,
  buildTrafficSeries,
  canManageOrg,
  canMitigate,
  fmtCompact,
  isIpCurrentlyBlocked,
  logToFeedRow,
  TITLES,
} from "@/lib/telemetry";
import type {
  ApiAllowlist,
  ApiHost,
  ApiIncident,
  ApiKeyMetadata,
  ApiMitigationWithDeliveries,
  ApiNormalizedLog,
  AuthUser,
  LogSourceLayer,
  TabId,
  TimeRange,
  UserOrganization,
} from "@/lib/types";

const TIME_RANGES: readonly TimeRange[] = ["1h", "24h", "7d"];
const EMPTY_INCIDENTS: ApiIncident[] = [];
const EMPTY_HOSTS: ApiHost[] = [];
const EMPTY_MITIGATIONS: ApiMitigationWithDeliveries[] = [];
const EMPTY_ALLOWLISTS: ApiAllowlist[] = [];
const EMPTY_API_KEYS: ApiKeyMetadata[] = [];
const EMPTY_LOGS: ApiNormalizedLog[] = [];

const WORKSPACE_NAV_ITEMS = [
  { id: "overview" as const, label: "Overview", Icon: LayoutGrid },
  { id: "incidents" as const, label: "Incidents", Icon: AlertTriangle },
  { id: "feed" as const, label: "Live Feed", Icon: Activity },
  { id: "blocked" as const, label: "Mitigations", Icon: Shield },
  { id: "servers" as const, label: "Servers", Icon: Server },
] as const;

const ADMIN_NAV_ITEMS = [
  { id: "api-keys" as const, label: "API Keys", Icon: Key },
  { id: "allowlists" as const, label: "Allowlists", Icon: ShieldCheck },
  { id: "settings" as const, label: "Settings", Icon: Settings },
] as const;

export interface ConsoleSearchParams {
  range: TimeRange;
  hostId: string;
  layer: LogSourceLayer | "all";
  q: string;
  incidentId?: string;
}

export interface ConsoleShellProps {
  tab: TabId;
  search: ConsoleSearchParams;
  onNavigateTab: (tab: TabId) => void;
  onUpdateSearch: (patch: Partial<ConsoleSearchParams>) => void;
  authUser: AuthUser;
  apiToken: string | null;
  organizations: UserOrganization[];
  activeOrg: UserOrganization | null;
  activeOrgId: string | null;
  onSelectOrg: (orgId: string) => void;
  apiClient: CyberLedgerApiClient;
  signingOut: boolean;
  onSignOut: () => void;
}

export function ConsoleShell({
  tab,
  search,
  onNavigateTab,
  onUpdateSearch,
  authUser,
  apiToken,
  organizations,
  activeOrg,
  activeOrgId,
  onSelectOrg,
  apiClient,
  signingOut,
  onSignOut,
}: ConsoleShellProps) {
  const [feedPaused, setFeedPaused] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const deferredQuery = useDeferredValue(search.q);

  const logsFilter = useMemo(
    () => ({
      range: search.range,
      hostId: search.hostId,
      layerFilter: search.layer,
      query: deferredQuery,
    }),
    [search.range, search.hostId, search.layer, deferredQuery],
  );

  const {
    incidentsQuery,
    hostsQuery,
    mitigationsQuery,
    allowlistsQuery,
    apiKeysQuery,
    settingsQuery,
    logsQuery,
    initialLoading,
    apiError,
  } = useWorkspaceQueries(apiClient, activeOrgId, Boolean(apiToken && activeOrgId), logsFilter);

  const incidents = incidentsQuery.data ?? EMPTY_INCIDENTS;
  const hosts = hostsQuery.data ?? EMPTY_HOSTS;
  const mitigations = mitigationsQuery.data ?? EMPTY_MITIGATIONS;
  const allowlists = allowlistsQuery.data ?? EMPTY_ALLOWLISTS;
  const apiKeys = apiKeysQuery.data ?? EMPTY_API_KEYS;
  const settings = settingsQuery.data ?? null;
  const logs = logsQuery.data?.logs ?? EMPTY_LOGS;
  const logsTotal = logsQuery.data?.total ?? 0;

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
    () => visibleIncidents.find((i) => i.id === search.incidentId) ?? visibleIncidents[0],
    [visibleIncidents, search.incidentId],
  );
  const selectedIncidentId = selectedIncident?.id ?? null;
  const showIncidents = tab === "overview" || tab === "incidents";

  const incidentDetailQuery = useIncidentDetailQuery(
    apiClient,
    activeOrgId,
    Boolean(apiToken) && showIncidents,
    selectedIncidentId,
  );

  const { socketState, liveEvents, clearLiveEvents } = useDashboardRealtimeSync({
    enabled: Boolean(apiToken && activeOrgId),
    apiToken,
    orgId: activeOrgId,
    feedPaused,
    logsFilter,
    selectedIncidentId,
  });

  const mutations = useDashboardMutations(apiClient, activeOrgId, clearLiveEvents);

  const trafficSeries = useMemo(() => buildTrafficSeries(logs, search.range), [logs, search.range]);
  const vectorStats = useMemo(() => buildAttackVectors(incidents), [incidents]);

  const feedRows = useMemo(() => {
    const dbRows = logs.map((log) => logToFeedRow(log, hostsById, false));
    return [...liveEvents, ...dbRows].slice(0, 230);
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

  const handleToggleVectorFilter = useCallback(
    (mitre: string) => {
      onUpdateSearch({
        q: search.q.trim().toLowerCase() === mitre.toLowerCase() ? "" : mitre,
      });
    },
    [search.q, onUpdateSearch],
  );

  const handleSelectHost = useCallback(
    (nextHostId: string) => {
      onUpdateSearch({ hostId: search.hostId === nextHostId ? "all" : nextHostId });
    },
    [search.hostId, onUpdateSearch],
  );

  const autoBlockEnabled = settings?.autoBlockEnabled ?? true;
  const autoBlockThreshold = settings?.autoBlockThreshold ?? 90;
  const defaultDurationMin = settings?.defaultBlockDurationMin ?? 60;
  const selectedHostLabel =
    search.hostId === "all"
      ? "All hosts"
      : (hostsById.get(search.hostId)?.hostname ?? "Selected host");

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
                  onSelectOrg(e.target.value);
                  onUpdateSearch({ hostId: "all", incidentId: undefined });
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
              <ChevronDown
                className="text-ink-muted pointer-events-none absolute right-2.5 h-3.5 w-3.5"
                aria-hidden="true"
              />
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
              value={search.hostId}
              onChange={(e) => onUpdateSearch({ hostId: e.target.value })}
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
            <ChevronDown
              className="text-ink-muted pointer-events-none absolute right-2.5 h-3.5 w-3.5"
              aria-hidden="true"
            />
          </div>
        </div>

        <div className="flex flex-1 flex-col overflow-y-auto px-2.5">
          <div className="text-ink-muted px-1.5 pt-1 pb-1.5 font-mono text-[10.5px] tracking-[0.06em] uppercase">
            Workspace
          </div>
          <nav className="flex flex-col gap-0.5" aria-label="Console views">
            {WORKSPACE_NAV_ITEMS.map(({ id, label, Icon }) => {
              const active = tab === id;
              const badge = navBadges[id];
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    onNavigateTab(id);
                    setMenuOpen(false);
                  }}
                  className={`flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors ${
                    active
                      ? "bg-surface text-ink"
                      : "text-ink-secondary hover:bg-panel hover:text-ink"
                  }`}
                >
                  <Icon
                    className={`h-[15px] w-[15px] shrink-0 ${active ? "text-ink" : "text-ink-muted"}`}
                    aria-hidden="true"
                  />
                  <span className="flex-1 truncate">{label}</span>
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
            {ADMIN_NAV_ITEMS.map(({ id, label, Icon }) => {
              const active = tab === id;
              const badge = navBadges[id];
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    onNavigateTab(id);
                    setMenuOpen(false);
                  }}
                  className={`flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors ${
                    active
                      ? "bg-surface text-ink"
                      : "text-ink-secondary hover:bg-panel hover:text-ink"
                  }`}
                >
                  <Icon
                    className={`h-[15px] w-[15px] shrink-0 ${active ? "text-ink" : "text-ink-muted"}`}
                    aria-hidden="true"
                  />
                  <span className="flex-1 truncate">{label}</span>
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
              disabled={!userCanManageOrg || mutations.savingAutoBlock}
              title={
                userCanManageOrg
                  ? "Toggle autonomous SOAR blocking"
                  : "Only organization owners and admins can change Auto-Block"
              }
              aria-label={`Toggle automatic blocking for risk ${autoBlockThreshold} and above`}
              onClick={() => mutations.toggleAutoBlock(!autoBlockEnabled)}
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
              {getUserInitials(authUser.name, authUser.email)}
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-ink truncate text-[12.5px] font-medium">
                {authUser.name || authUser.email.split("@")[0]}
              </div>
              <div className="text-ink-muted truncate font-mono text-[11px]">{authUser.email}</div>
            </div>
            <button
              type="button"
              onClick={onSignOut}
              disabled={signingOut}
              title="Sign out"
              aria-label="Sign out"
              className="text-ink-muted hover:bg-surface hover:text-ink flex h-7 w-7 cursor-pointer items-center justify-center rounded-md transition-colors disabled:opacity-50"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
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
              <Menu className="h-4 w-4" aria-hidden="true" />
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
              <Search className="text-ink-muted mr-2 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <input
                ref={searchInputRef}
                type="text"
                value={search.q}
                onChange={(e) => onUpdateSearch({ q: e.target.value })}
                placeholder="Search IP, MITRE, log..."
                aria-label="Filter incidents and logs by IP, MITRE technique, or message"
                className="text-ink placeholder:text-ink-muted w-full bg-transparent text-[12.5px] focus:outline-none"
              />
              {search.q.length > 0 ? (
                <button
                  type="button"
                  onClick={() => {
                    onUpdateSearch({ q: "" });
                    searchInputRef.current?.focus();
                  }}
                  aria-label="Clear search"
                  className="text-ink-muted hover:text-ink ml-1 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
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
                  onClick={() => onUpdateSearch({ range: r })}
                  className={`h-6 cursor-pointer rounded px-2 font-mono text-[11.5px] transition-colors ${
                    search.range === r
                      ? "bg-surface text-ink"
                      : "text-ink-muted hover:text-ink-secondary"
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
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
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
                onClick={mutations.refreshWorkspace}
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
                    Logs ingested ({search.range})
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
                  selectedDetail={incidentDetailQuery.data ?? null}
                  detailLoading={incidentDetailQuery.isFetching}
                  canMitigate={userCanMitigate}
                  canManageOrg={userCanManageOrg}
                  busyIps={mutations.busyIps}
                  busyStatusId={mutations.busyStatusId}
                  onSelectIncident={(id) => onUpdateSearch({ incidentId: id })}
                  onBlockIp={(inc) => void mutations.blockIp(inc.attackerIp, inc.id)}
                  onUnblockIp={(inc) => void mutations.unblockIp(inc.attackerIp, inc.id)}
                  onUpdateStatus={(id, status) => void mutations.updateIncidentStatus(id, status)}
                  onSafelist={(ip) =>
                    void mutations.createAllowlist(ip, "Allowlisted from incident")
                  }
                />
              ) : null}

              {showRightRail ? (
                <div className="flex min-w-0 flex-col gap-4">
                  {showFeed ? (
                    <LiveFeedCard
                      tab={tab}
                      hostLabel={selectedHostLabel}
                      layerFilter={search.layer}
                      onLayerFilterChange={(layer) => onUpdateSearch({ layer })}
                      feedPaused={feedPaused}
                      feedRows={feedRows}
                      totalLogs={logsTotal}
                      loading={logsQuery.isFetching}
                      onTogglePause={() => setFeedPaused((prev) => !prev)}
                      onRefresh={() => void logsQuery.refetch()}
                    />
                  ) : null}

                  {showServers ? (
                    <ServersCard
                      hosts={hosts}
                      activeHostId={search.hostId}
                      canManageHosts={userCanManageOrg}
                      onSelectHost={handleSelectHost}
                      onDeleteHost={async (host) => {
                        const ok = await mutations.deleteHost(host.id);
                        if (ok && search.hostId === host.id) {
                          onUpdateSearch({ hostId: "all" });
                        }
                      }}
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
              busyIps={mutations.busyIps}
              onBlockManual={(ip, duration) => mutations.blockIp(ip, null, duration)}
              onUnblockManual={(ip) => mutations.unblockIp(ip, null)}
            />
          ) : null}

          {tab === "api-keys" ? (
            <>
              <ApiKeysPanel
                apiKeys={apiKeys}
                canManageOrg={userCanManageOrg}
                onCreateKey={mutations.createApiKey}
                onRevokeKey={mutations.revokeApiKey}
              />
              {activeOrgId ? (
                <PersonalTokensPanel apiClient={apiClient} orgId={activeOrgId} />
              ) : null}
            </>
          ) : null}

          {tab === "allowlists" ? (
            <AllowlistsPanel
              allowlists={allowlists}
              canManageOrg={userCanManageOrg}
              onCreateAllowlist={mutations.createAllowlist}
              onDeleteAllowlist={mutations.deleteAllowlist}
            />
          ) : null}

          {tab === "settings" ? (
            <SettingsPanel
              settings={settings}
              canManageOrg={userCanManageOrg}
              onSaveSettings={mutations.saveSettings}
              onResetTelemetry={mutations.resetTelemetry}
            />
          ) : null}
        </main>
      </div>

      <AddServerModal
        open={modalOpen}
        canCreateKey={userCanManageOrg}
        onCreateKey={mutations.createApiKey}
        onClose={() => setModalOpen(false)}
        onDone={() => {
          setModalOpen(false);
          mutations.refreshWorkspace();
          toast.success("Refreshed connected hosts");
        }}
      />
    </div>
  );
}
