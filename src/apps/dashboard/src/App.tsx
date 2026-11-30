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
import { AttackVectorsCard } from "@/components/AttackVectorsCard";
import { IncidentsPanel } from "@/components/IncidentsPanel";
import { LiveFeedCard } from "@/components/LiveFeedCard";
import { ServersCard } from "@/components/ServersCard";
import { TrafficChart } from "@/components/TrafficChart";
import {
  ATTACK_VECTORS,
  BASE_EVENTS_BY_RANGE,
  createInitialFeedRows,
  FEED_SCRIPT,
  type FeedRow,
  fmtCompact,
  fmtTime,
  HOST_MULT,
  type Incident,
  INITIAL_INCIDENTS,
  SERVERS,
  type TabId,
  type TimeRange,
  TITLES,
  TRAFFIC_BY_RANGE,
  WWW_URL,
} from "@/data/telemetry";

interface AuthUser {
  id: string;
  email: string;
  name?: string | null;
}

const WHITESPACE_RE = /\s+/;
const TIME_RANGES: readonly TimeRange[] = ["1h", "24h", "7d"];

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

const NAV_ITEMS = [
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
    label: "Blocked IPs",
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

function cloneInitialIncidents(): Incident[] {
  return INITIAL_INCIDENTS.map((item) => ({
    ...item,
    mitre: [...item.mitre],
    chain: item.chain.map((step) => ({ ...step })),
  }));
}

function getInitials(name?: string | null, email?: string): string {
  const source = (name?.trim() || email?.split("@")[0] || "CL").trim();
  const parts = source.split(WHITESPACE_RE).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export function App() {
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authState, setAuthState] = useState<"loading" | "authenticated" | "error">("loading");
  const [signingOut, setSigningOut] = useState<boolean>(false);

  const [tab, setTab] = useState<TabId>("overview");
  const [range, setRange] = useState<TimeRange>("24h");
  const [host, setHost] = useState<string>("all");
  const [query, setQuery] = useState<string>("");
  const deferredQuery = useDeferredValue(query);
  const [autoBlock, setAutoBlock] = useState<boolean>(true);
  const [incidents, setIncidents] = useState<Incident[]>(cloneInitialIncidents);
  const [selectedId, setSelectedId] = useState<string>(INITIAL_INCIDENTS[0].id);
  const [feedPaused, setFeedPaused] = useState<boolean>(false);
  const [feedRows, setFeedRows] = useState<FeedRow[]>(createInitialFeedRows);
  const [modalOpen, setModalOpen] = useState<boolean>(false);
  const [menuOpen, setMenuOpen] = useState<boolean>(false);
  const [toast, setToast] = useState<{ visible: boolean; message: string }>({
    visible: false,
    message: "",
  });

  const feedStepRef = useRef(7);
  const toastTimerRef = useRef<number | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const sessionAbortRef = useRef<AbortController | null>(null);
  const incidentsRef = useRef(incidents);
  incidentsRef.current = incidents;

  const showToast = useCallback((message: string) => {
    setToast({ visible: true, message });
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast((prev) => ({ ...prev, visible: false }));
    }, 3200);
  }, []);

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
        window.location.replace(`${WWW_URL}/login`);
        return;
      }
      if (!res.ok) {
        setAuthState("error");
        return;
      }
      const data = (await res.json()) as { user?: AuthUser };
      if (controller.signal.aborted) return;
      if (!data?.user) {
        window.location.replace(`${WWW_URL}/login`);
        return;
      }
      setAuthUser(data.user);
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
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setModalOpen(false);
        setMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (authState !== "authenticated" || feedPaused) return;
    const interval = window.setInterval(() => {
      const entry = FEED_SCRIPT[feedStepRef.current++ % FEED_SCRIPT.length];
      startTransition(() => {
        setFeedRows((prev) => [
          ...prev.slice(-9).map((r) => ({ ...r, isNew: false })),
          {
            id: `ev-${Date.now()}-${feedStepRef.current}`,
            ts: fmtTime(new Date()),
            cls: entry[0],
            ip: entry[1],
            msg: entry[2],
            tag: entry[3],
            isNew: true,
          },
        ]);
      });
    }, 2200);
    return () => window.clearInterval(interval);
  }, [authState, feedPaused]);

  const activeQueryLower = deferredQuery.trim().toLowerCase();

  const visibleIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (host !== "all" && inc.host !== host) return false;
      if (tab === "blocked" && inc.status !== "blocked") return false;
      if (!activeQueryLower) return true;
      const mitreStr = inc.mitre.join(" ").toLowerCase();
      return (
        inc.ip.toLowerCase().includes(activeQueryLower) ||
        inc.attack.toLowerCase().includes(activeQueryLower) ||
        mitreStr.includes(activeQueryLower) ||
        inc.host.toLowerCase().includes(activeQueryLower)
      );
    });
  }, [incidents, host, tab, activeQueryLower]);

  const selectedIncident = useMemo(
    () => visibleIncidents.find((i) => i.id === selectedId) ?? visibleIncidents[0] ?? incidents[0],
    [visibleIncidents, selectedId, incidents],
  );

  const mult = HOST_MULT[host] ?? 1;

  const trafficSeries = useMemo(
    () =>
      TRAFFIC_BY_RANGE[range].map((pt) => ({
        t: pt.t,
        events: Math.round(pt.events * mult),
        threats: Math.max(1, Math.round(pt.threats * mult)),
      })),
    [range, mult],
  );

  const vectorStats = useMemo(() => {
    let maxCount = 1;
    let totalHits = 0;
    const vectors = ATTACK_VECTORS.map((v) => {
      const count = Math.max(4, Math.round(v.count * mult));
      if (count > maxCount) maxCount = count;
      totalHits += count;
      return { ...v, count };
    });
    return { vectors, maxCount, totalHits };
  }, [mult]);

  const { openReviews, blockedCount } = useMemo(() => {
    let reviews = 0;
    let blocked = 17;
    for (const inc of incidents) {
      if (inc.status === "review") reviews += 1;
      else if (inc.status === "blocked") blocked += 1;
    }
    return { openReviews: reviews, blockedCount: blocked };
  }, [incidents]);

  const scaledEvents = Math.round(BASE_EVENTS_BY_RANGE[range] * mult);

  const toggleMitigation = useCallback(
    (id: string) => {
      const target = incidentsRef.current.find((item) => item.id === id);
      if (!target) return;
      const nextBlocked = target.status !== "blocked";

      setIncidents((prev) =>
        prev.map((inc) => {
          if (inc.id !== id) return inc;
          const nextChain = [...inc.chain];
          if (nextChain.length > 0) {
            nextChain[nextChain.length - 1] = nextBlocked
              ? { label: "Blocked by admin via iptables DROP", score: "60m TTL", tone: "safe" }
              : { label: "Firewall rule lifted by admin", score: "manual", tone: "" };
          }
          return {
            ...inc,
            status: nextBlocked ? "blocked" : "review",
            actor: nextBlocked ? "ADMIN" : null,
            updated: "just now",
            chain: nextChain,
          };
        }),
      );

      setFeedRows((prev) => [
        ...prev.slice(-9).map((r) => ({ ...r, isNew: false })),
        {
          id: `act-${Date.now()}`,
          ts: fmtTime(new Date()),
          cls: nextBlocked ? "block" : "warn",
          ip: target.ip,
          msg: nextBlocked
            ? `admin: iptables DROP applied on ${target.host}`
            : `admin: firewall block removed on ${target.host}`,
          tag: nextBlocked ? "blocked" : "unblocked",
          isNew: true,
        },
      ]);

      showToast(
        nextBlocked
          ? `Blocked ${target.ip} on ${target.host} (60m auto-unban queued)`
          : `Unblocked ${target.ip} on ${target.host}`,
      );
    },
    [showToast],
  );

  const handleToggleVectorFilter = useCallback((mitre: string) => {
    setQuery((prev) => (prev.trim().toLowerCase() === mitre.toLowerCase() ? "" : mitre));
  }, []);

  const handleSelectHost = useCallback((name: string) => {
    setHost((prev) => (prev === name ? "all" : name));
  }, []);

  const handleSafelist = useCallback(
    (ip: string) => {
      showToast(`Added ${ip} to safelist preview`);
    },
    [showToast],
  );

  const handleToggleFeedPause = useCallback(() => {
    setFeedPaused((prev) => !prev);
  }, []);

  const handleCloseModal = useCallback(() => {
    setModalOpen(false);
  }, []);

  const handleDoneModal = useCallback(() => {
    setModalOpen(false);
    showToast("Waiting for first agent heartbeat...");
  }, [showToast]);

  const showCharts = tab === "overview" || tab === "incidents";
  const showIncidents = tab === "overview" || tab === "incidents" || tab === "blocked";
  const showFeed = tab === "overview" || tab === "feed";
  const showServers = tab === "overview" || tab === "servers" || tab === "blocked";
  const showRightRail = showFeed || showServers;

  const handleSignOut = async () => {
    if (signingOut) return;
    setSigningOut(true);
    await fetch(`${WWW_URL}/api/me`, {
      method: "DELETE",
      credentials: "include",
    }).catch(() => null);
    window.location.replace(`${WWW_URL}/login`);
  };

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

  const navBadges: Partial<Record<TabId, { text: string; tone: "alert" | "live" | "neutral" }>> = {
    incidents: { text: String(incidents.length), tone: openReviews > 0 ? "alert" : "neutral" },
    feed: { text: feedPaused ? "Paused" : "Live", tone: feedPaused ? "neutral" : "live" },
    blocked: { text: String(blockedCount), tone: "neutral" },
    servers: { text: "4/4", tone: "neutral" },
  };

  return (
    <div className="bg-canvas text-ink flex min-h-svh text-[13.5px]">
      <aside
        aria-label="Primary navigation"
        className={`border-line bg-canvas fixed inset-y-0 left-0 z-40 flex w-[236px] shrink-0 flex-col border-r transition-transform duration-150 lg:sticky lg:top-0 lg:h-svh lg:translate-x-0 ${
          menuOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="border-line flex h-14 items-center border-b px-4">
          <a href={WWW_URL} aria-label="cyberLedger home" className="rounded">
            <CyberLedgerMark size={20} />
          </a>
        </div>

        <div className="p-3">
          <div className="border-line bg-panel hover:border-line-hover relative flex h-9 items-center rounded-md border px-2.5 transition-colors">
            <span className="bg-safe mr-2 h-2 w-2 shrink-0 rounded-full" aria-hidden="true" />
            <select
              value={host}
              onChange={(e) => setHost(e.target.value)}
              aria-label="Filter by server"
              className="text-ink w-full cursor-pointer appearance-none bg-transparent pr-5 font-mono text-[12px] focus:outline-none"
            >
              <option value="all" className="bg-panel text-ink">
                All servers (4)
              </option>
              {SERVERS.map((s) => (
                <option key={s.name} value={s.name} className="bg-panel text-ink">
                  {s.name}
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

        <div className="text-ink-muted px-4 pt-1 pb-1.5 font-mono text-[10.5px] tracking-[0.06em] uppercase">
          Workspace
        </div>

        <nav className="flex flex-1 flex-col gap-0.5 px-2.5" aria-label="Console views">
          {NAV_ITEMS.map((item) => {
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

        <div className="border-line flex flex-col gap-3 border-t p-3">
          <div className="border-line bg-panel flex items-center justify-between gap-2 rounded-md border px-3 py-2.5">
            <div className="min-w-0">
              <div className="text-ink text-[12.5px] font-medium">Auto-Block</div>
              <div className="text-ink-muted font-mono text-[11px]">
                {autoBlock ? "Risk >= 90 active" : "Manual review only"}
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoBlock}
              aria-label="Toggle automatic blocking for risk 90 and above"
              onClick={() => {
                const next = !autoBlock;
                setAutoBlock(next);
                showToast(
                  next
                    ? "Auto-Block enabled for risk scores 90 and above"
                    : "Auto-Block paused; manual confirmation required",
                );
              }}
              className={`relative h-5 w-9 shrink-0 cursor-pointer rounded-full border transition-colors ${
                autoBlock ? "border-accent bg-accent" : "border-line-hover bg-well"
              }`}
            >
              <span
                className={`bg-ink block h-3.5 w-3.5 rounded-full transition-transform ${
                  autoBlock ? "translate-x-[17px]" : "translate-x-[2px]"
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
              onClick={handleSignOut}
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
              <span className="bg-safe h-1.5 w-1.5 rounded-full" aria-hidden="true" />
              <span>{host === "all" ? "4 agents online" : host}</span>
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
                placeholder="Search IP, MITRE, host..."
                aria-label="Filter incidents by IP, attack, MITRE technique, or host"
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
          <section
            aria-label="Key telemetry metrics"
            className="border-line bg-line grid grid-cols-1 gap-px overflow-hidden rounded-lg border sm:grid-cols-2 xl:grid-cols-4"
          >
            <div className="bg-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-ink-secondary text-[12px] font-medium">
                  Events processed ({range})
                </span>
                <span className="bg-safe/12 text-safe rounded px-1.5 py-0.5 font-mono text-[10.5px]">
                  +12.4%
                </span>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                  {fmtCompact(scaledEvents)}
                </span>
              </div>
              <div className="text-ink-muted mt-2 text-[11.5px]">Average ingest 3.8 ms</div>
            </div>

            <div className="bg-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-ink-secondary text-[12px] font-medium">Active incidents</span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
                    openReviews > 0 ? "bg-warn/12 text-warn" : "bg-safe/12 text-safe"
                  }`}
                >
                  {openReviews ? `${openReviews} need review` : "all handled"}
                </span>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                  {incidents.length}
                </span>
                <span className="text-ink-muted font-mono text-[12px]">
                  {openReviews ? `${openReviews} open` : "all contained"}
                </span>
              </div>
              <div className="text-ink-muted mt-2 text-[11.5px]">Deduplicated by source IP</div>
            </div>

            <div className="bg-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-ink-secondary text-[12px] font-medium">IPs blocked</span>
                <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                  60m TTL
                </span>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                  {blockedCount}
                </span>
              </div>
              <div className="text-ink-muted mt-2 text-[11.5px]">
                14 automatic, {blockedCount - 14} manual
              </div>
            </div>

            <div className="bg-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-ink-secondary text-[12px] font-medium">
                  AI triage efficiency
                </span>
                <span className="bg-safe/12 text-safe rounded px-1.5 py-0.5 font-mono text-[10.5px]">
                  -92% LLM
                </span>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-ink font-mono text-[24px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
                  99.1%
                </span>
              </div>
              <div className="text-ink-muted mt-2 text-[11.5px]">Scored in under 20 ms</div>
            </div>
          </section>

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
                      Ingested log volume against flagged threats across{" "}
                      {host === "all" ? "all servers" : host}
                    </p>
                  </div>
                  <div className="text-ink-secondary flex items-center gap-3 text-[11.5px]">
                    <span className="inline-flex items-center gap-1.5">
                      <i className="bg-baseline inline-block h-2 w-2 rounded-xs" />
                      Events
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <i className="bg-danger inline-block h-2 w-2 rounded-xs" />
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

          <section
            className={`grid grid-cols-1 gap-4 ${
              showIncidents && showRightRail ? "xl:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]" : ""
            }`}
          >
            {showIncidents ? (
              <IncidentsPanel
                tab={tab}
                incidents={visibleIncidents}
                selectedIncident={selectedIncident}
                onSelectIncident={setSelectedId}
                onToggleMitigation={toggleMitigation}
                onSafelist={handleSafelist}
              />
            ) : null}

            {showRightRail ? (
              <div className="flex min-w-0 flex-col gap-4">
                {showFeed ? (
                  <LiveFeedCard
                    tab={tab}
                    host={host}
                    feedPaused={feedPaused}
                    feedRows={feedRows}
                    onTogglePause={handleToggleFeedPause}
                  />
                ) : null}

                {showServers ? (
                  <ServersCard activeHost={host} onSelectHost={handleSelectHost} />
                ) : null}
              </div>
            ) : null}
          </section>
        </main>
      </div>

      <AddServerModal open={modalOpen} onClose={handleCloseModal} onDone={handleDoneModal} />

      <div
        role="status"
        aria-live="polite"
        className={`border-line-strong bg-surface text-ink fixed right-5 bottom-5 z-50 flex items-center gap-2 rounded-md border px-3.5 py-2.5 text-[12.5px] shadow-xl transition-all duration-150 ${
          toast.visible
            ? "translate-y-0 opacity-100"
            : "pointer-events-none translate-y-2 opacity-0"
        }`}
      >
        <span
          aria-hidden="true"
          className="bg-safe/15 text-safe inline-flex h-5 w-5 items-center justify-center rounded-full"
        >
          {TOAST_CHECK_ICON}
        </span>
        <span>{toast.message}</span>
      </div>
    </div>
  );
}
