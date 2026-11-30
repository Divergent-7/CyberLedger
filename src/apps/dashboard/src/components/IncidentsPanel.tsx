import { memo } from "react";

import type { Incident, TabId, TraceTone } from "@/data/telemetry";

interface IncidentsPanelProps {
  tab: TabId;
  incidents: Incident[];
  selectedIncident: Incident | undefined;
  onSelectIncident: (id: string) => void;
  onToggleMitigation: (id: string) => void;
  onSafelist: (ip: string) => void;
}

const TRACE_DOT_CLASS: Record<TraceTone, string> = {
  bad: "bg-danger",
  warn: "bg-warn",
  safe: "bg-safe",
  "": "bg-ink-muted",
};

const TRACE_SCORE_CLASS: Record<TraceTone, string> = {
  bad: "text-danger",
  warn: "text-warn",
  safe: "text-safe",
  "": "text-ink-muted",
};

const BRIEFING_ICON = (
  <svg
    width="12"
    height="12"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
  >
    <path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1" />
    <circle cx="12" cy="12" r="3" />
  </svg>
);

export const IncidentsPanel = memo(function IncidentsPanel({
  tab,
  incidents,
  selectedIncident,
  onSelectIncident,
  onToggleMitigation,
  onSafelist,
}: IncidentsPanelProps) {
  return (
    <div className="border-line bg-panel flex min-w-0 flex-col rounded-lg border p-4 sm:p-5">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            {tab === "blocked" ? "Blocked attackers" : "Correlated incidents"}
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Select a row to inspect the AI diagnosis and attack trace
          </p>
        </div>
        <span className="text-ink-muted font-mono text-[11.5px]">{incidents.length} shown</span>
      </div>

      <div className="border-line overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-left text-[12.5px]">
          <thead>
            <tr className="border-line bg-well text-ink-muted border-b font-mono text-[10.5px] tracking-[0.04em] uppercase">
              <th className="px-3 py-2.5 font-medium">Source IP</th>
              <th className="px-3 py-2.5 font-medium">Threat</th>
              <th className="px-3 py-2.5 font-medium">Risk</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 text-right font-medium">Action</th>
            </tr>
          </thead>
          <tbody className="divide-line divide-y">
            {incidents.length === 0 ? (
              <tr>
                <td colSpan={5} className="text-ink-muted px-4 py-8 text-center text-[12.5px]">
                  No incidents match the active filter. Clear the search or switch hosts to inspect
                  all activity.
                </td>
              </tr>
            ) : (
              incidents.map((inc) => {
                const isSelected = selectedIncident?.id === inc.id;
                const isBlocked = inc.status === "blocked";
                const statusLabel = isBlocked
                  ? inc.actor === "AUTO"
                    ? "Auto-blocked"
                    : "Blocked"
                  : "Needs review";

                return (
                  <tr
                    key={inc.id}
                    tabIndex={0}
                    aria-selected={isSelected}
                    onClick={() => onSelectIncident(inc.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onSelectIncident(inc.id);
                      }
                    }}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? "bg-surface" : "hover:bg-surface/50"
                    }`}
                  >
                    <td className="px-3 py-2.5 align-top">
                      <div className="text-ink font-mono text-[12.5px] font-medium">{inc.ip}</div>
                      <div className="text-ink-muted mt-0.5 flex items-center gap-2 font-mono text-[11px]">
                        <span>{inc.host}</span>
                        <span>{inc.updated}</span>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <div className="text-ink font-medium">{inc.attack}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {inc.mitre.map((code) => (
                          <span
                            key={code}
                            className="border-line bg-well text-ink-secondary rounded border px-1.5 py-0.5 font-mono text-[10px]"
                          >
                            {code}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <span
                        className={`inline-flex rounded px-1.5 py-0.5 font-mono text-[11.5px] font-semibold tabular-nums ${
                          inc.risk >= 90
                            ? "bg-danger/15 text-danger border-danger/30 border"
                            : "bg-warn/15 text-warn border-warn/30 border"
                        }`}
                      >
                        {inc.risk}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${
                          isBlocked ? "bg-safe/12 text-safe" : "bg-warn/12 text-warn"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            isBlocked ? "bg-safe" : "bg-warn"
                          }`}
                          aria-hidden="true"
                        />
                        {statusLabel}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right align-top">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onToggleMitigation(inc.id);
                        }}
                        className={`h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium whitespace-nowrap transition-colors ${
                          isBlocked
                            ? "border-line bg-well text-ink-soft hover:border-line-hover hover:text-ink"
                            : "border-danger/35 bg-danger/12 text-danger hover:bg-danger/20"
                        }`}
                      >
                        {isBlocked ? "Unblock" : "Block IP"}
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {selectedIncident ? (
        <div
          aria-live="polite"
          className="border-line bg-well mt-4 overflow-hidden rounded-md border"
        >
          <div className="border-line bg-surface/60 flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <span
                aria-hidden="true"
                className="bg-accent/15 text-accent inline-flex h-5 w-5 items-center justify-center rounded"
              >
                {BRIEFING_ICON}
              </span>
              <span className="text-ink text-[12.5px] font-semibold">AI incident briefing</span>
              <span className="border-line bg-well text-ink-soft rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                {selectedIncident.ip}
              </span>
              <span className="border-line bg-well text-ink-secondary rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                {selectedIncident.host}
              </span>
              <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                {selectedIncident.events} events
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onSafelist(selectedIncident.ip)}
                className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors"
              >
                Safelist IP
              </button>
              <button
                type="button"
                onClick={() => onToggleMitigation(selectedIncident.id)}
                className={`h-7 cursor-pointer rounded px-2.5 text-[11.5px] font-medium transition-colors ${
                  selectedIncident.status === "blocked"
                    ? "border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink border"
                    : "bg-ink text-canvas hover:opacity-90"
                }`}
              >
                {selectedIncident.status === "blocked" ? "Unblock" : "Block IP"}
              </button>
            </div>
          </div>

          <div className="p-3.5">
            <p className="text-ink-soft text-[12.5px] leading-[1.6]">{selectedIncident.summary}</p>

            <div className="text-ink-muted mt-3.5 mb-2 font-mono text-[10.5px] tracking-[0.06em] uppercase">
              Attack chain trace
            </div>

            <ol className="flex flex-col gap-1.5">
              {selectedIncident.chain.map((step, idx) => (
                <li
                  key={step.label}
                  className="border-line/70 bg-panel/60 flex items-center justify-between gap-3 rounded border px-2.5 py-1.5 text-[12px]"
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${TRACE_DOT_CLASS[step.tone]}`}
                      aria-hidden="true"
                    />
                    <span className="text-ink-muted font-mono text-[11px]">{idx + 1}.</span>
                    <span className="text-ink truncate">{step.label}</span>
                  </span>
                  <span
                    className={`shrink-0 font-mono text-[11px] ${TRACE_SCORE_CLASS[step.tone]}`}
                  >
                    {step.score}
                  </span>
                </li>
              ))}
            </ol>
          </div>
        </div>
      ) : null}
    </div>
  );
});
