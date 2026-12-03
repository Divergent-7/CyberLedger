import { memo } from "react";

import {
  fmtRelativeTime,
  fmtTime,
  getLatestMitigationForIp,
  isIpCurrentlyBlocked,
  summarizeDeliveries,
} from "@/lib/telemetry";
import type {
  ApiHost,
  ApiIncident,
  ApiIncidentDetail,
  ApiMitigationWithDeliveries,
  IncidentStatus,
  TabId,
} from "@/lib/types";

interface IncidentsPanelProps {
  tab: TabId;
  incidents: ApiIncident[];
  mitigations: ApiMitigationWithDeliveries[];
  hostsById: ReadonlyMap<string, ApiHost>;
  selectedIncident: ApiIncident | undefined;
  selectedDetail: ApiIncidentDetail | null;
  detailLoading: boolean;
  canMitigate: boolean;
  canManageOrg: boolean;
  busyIps: ReadonlySet<string>;
  busyStatusId: string | null;
  onSelectIncident: (id: string) => void;
  onBlockIp: (incident: ApiIncident) => void;
  onUnblockIp: (incident: ApiIncident) => void;
  onUpdateStatus: (incidentId: string, status: IncidentStatus) => void;
  onSafelist: (ip: string) => void;
}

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

const STATUS_BADGE: Record<IncidentStatus, { label: string; className: string; dot: string }> = {
  open: { label: "Open", className: "bg-warn/12 text-warn", dot: "bg-warn" },
  mitigated: { label: "Mitigated", className: "bg-safe/12 text-safe", dot: "bg-safe" },
  resolved: {
    label: "Resolved",
    className: "bg-well text-ink-secondary border-line border",
    dot: "bg-ink-muted",
  },
  false_positive: {
    label: "False positive",
    className: "bg-well text-ink-muted border-line border",
    dot: "bg-ink-muted",
  },
};

export const IncidentsPanel = memo(function IncidentsPanel({
  tab,
  incidents,
  mitigations,
  hostsById,
  selectedIncident,
  selectedDetail,
  detailLoading,
  canMitigate,
  canManageOrg,
  busyIps,
  busyStatusId,
  onSelectIncident,
  onBlockIp,
  onUnblockIp,
  onUpdateStatus,
  onSafelist,
}: IncidentsPanelProps) {
  const selectedBlocked = selectedIncident
    ? isIpCurrentlyBlocked(selectedIncident.attackerIp, mitigations)
    : false;
  const selectedMitigation = selectedIncident
    ? getLatestMitigationForIp(selectedIncident.attackerIp, mitigations)
    : undefined;
  const selectedDeliveryStats = selectedMitigation
    ? summarizeDeliveries(selectedMitigation.deliveries)
    : null;

  const activeTimeline =
    selectedDetail && selectedDetail.incident.id === selectedIncident?.id
      ? selectedDetail.incident.timelineDigest
      : (selectedIncident?.timelineDigest ?? []);

  const activeProfile =
    selectedDetail && selectedDetail.incident.id === selectedIncident?.id
      ? selectedDetail.ipProfile
      : null;

  const activeRecentLogs =
    selectedDetail && selectedDetail.incident.id === selectedIncident?.id
      ? selectedDetail.recentLogs
      : [];

  return (
    <div className="border-line bg-panel flex min-w-0 flex-col rounded-lg border p-4 sm:p-5">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            {tab === "blocked" ? "Mitigated incidents" : "Correlated incidents"}
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Select an incident to inspect the AI storyline, MITRE chain, and linked telemetry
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
                  No incidents match the active filter. Ingested attacks crossing risk score 40 will
                  appear here live.
                </td>
              </tr>
            ) : (
              incidents.map((inc) => {
                const isSelected = selectedIncident?.id === inc.id;
                const isBlocked = isIpCurrentlyBlocked(inc.attackerIp, mitigations);
                const latestMitigation = getLatestMitigationForIp(inc.attackerIp, mitigations);
                const deliverySummary = latestMitigation
                  ? summarizeDeliveries(latestMitigation.deliveries)
                  : null;
                const badge = STATUS_BADGE[inc.status];
                const isBusy = busyIps.has(inc.attackerIp);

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
                      <div className="text-ink font-mono text-[12.5px] font-medium">
                        {inc.attackerIp}
                      </div>
                      <div className="text-ink-muted mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                        <span>{inc.layersTouched.join(", ") || "telemetry"}</span>
                        <span>·</span>
                        <span>{fmtRelativeTime(inc.lastSeenAt)}</span>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <div className="text-ink font-medium">{inc.title}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {inc.mitreTechniques.map((code) => (
                          <span
                            key={code}
                            className="border-line bg-well text-ink-secondary rounded border px-1.5 py-0.5 font-mono text-[10px]"
                          >
                            {code}
                          </span>
                        ))}
                        {inc.mitreTactics.map((tactic) => (
                          <span
                            key={tactic}
                            className="border-line/60 bg-canvas text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10px]"
                          >
                            {tactic}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <span
                        className={`inline-flex rounded px-1.5 py-0.5 font-mono text-[11.5px] font-semibold tabular-nums ${
                          inc.riskScore >= 90
                            ? "bg-danger/15 text-danger border-danger/30 border"
                            : inc.riskScore >= 70
                              ? "bg-warn/15 text-warn border-warn/30 border"
                              : "border-line bg-well text-ink-secondary border"
                        }`}
                      >
                        {inc.riskScore}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <div className="flex flex-col items-start gap-1">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11.5px] font-medium whitespace-nowrap ${badge.className}`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${badge.dot}`}
                            aria-hidden="true"
                          />
                          {isBlocked && inc.status === "mitigated" ? "Blocked" : badge.label}
                        </span>
                        {deliverySummary && deliverySummary.total > 0 ? (
                          <span className="text-ink-muted font-mono text-[10px]">
                            {deliverySummary.applied}/{deliverySummary.total} applied
                            {deliverySummary.pending > 0
                              ? ` · ${deliverySummary.pending} pending`
                              : ""}
                            {deliverySummary.failed > 0
                              ? ` · ${deliverySummary.failed} failed`
                              : ""}
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right align-top">
                      {canMitigate ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (isBlocked) {
                              onUnblockIp(inc);
                            } else {
                              onBlockIp(inc);
                            }
                          }}
                          className={`h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 ${
                            isBlocked
                              ? "border-line bg-well text-ink-soft hover:border-line-hover hover:text-ink"
                              : "border-danger/35 bg-danger/12 text-danger hover:bg-danger/20"
                          }`}
                        >
                          {isBusy ? "Working..." : isBlocked ? "Unblock" : "Block IP"}
                        </button>
                      ) : (
                        <span className="text-ink-muted font-mono text-[10.5px]">Read-only</span>
                      )}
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
                {selectedIncident.attackerIp}
              </span>
              <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
                {selectedIncident.eventCount} events
              </span>
              {selectedDeliveryStats && selectedDeliveryStats.total > 0 ? (
                <span className="bg-safe/12 text-safe rounded px-1.5 py-0.5 font-mono text-[10.5px]">
                  SOAR {selectedDeliveryStats.applied}/{selectedDeliveryStats.total} applied
                </span>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {canMitigate ? (
                <select
                  aria-label="Update incident status"
                  value={selectedIncident.status}
                  disabled={busyStatusId === selectedIncident.id}
                  onChange={(e) =>
                    onUpdateStatus(selectedIncident.id, e.target.value as IncidentStatus)
                  }
                  className="border-line bg-surface text-ink-soft focus:border-line-strong h-7 cursor-pointer rounded border px-2 font-mono text-[11px] focus:outline-none disabled:opacity-50"
                >
                  <option value="open">Status: Open</option>
                  <option value="mitigated">Status: Mitigated</option>
                  <option value="resolved">Status: Resolved</option>
                  <option value="false_positive">Status: False positive</option>
                </select>
              ) : null}
              {canManageOrg ? (
                <button
                  type="button"
                  onClick={() => onSafelist(selectedIncident.attackerIp)}
                  className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors"
                >
                  Allowlist IP
                </button>
              ) : null}
              {canMitigate ? (
                <button
                  type="button"
                  disabled={busyIps.has(selectedIncident.attackerIp)}
                  onClick={() => {
                    if (selectedBlocked) {
                      onUnblockIp(selectedIncident);
                    } else {
                      onBlockIp(selectedIncident);
                    }
                  }}
                  className={`h-7 cursor-pointer rounded px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50 ${
                    selectedBlocked
                      ? "border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink border"
                      : "bg-ink text-canvas hover:opacity-90"
                  }`}
                >
                  {busyIps.has(selectedIncident.attackerIp)
                    ? "Working..."
                    : selectedBlocked
                      ? "Unblock"
                      : "Block IP"}
                </button>
              ) : null}
            </div>
          </div>

          <div className="flex flex-col gap-3.5 p-3.5">
            <p className="text-ink-soft text-[12.5px] leading-[1.6]">
              {selectedIncident.aiStoryline ||
                `Correlated ${selectedIncident.eventCount} events across ${selectedIncident.layersTouched.join(", ") || "monitored layers"} with risk score ${selectedIncident.riskScore}.`}
            </p>

            {activeProfile ? (
              <div className="border-line bg-panel/60 grid grid-cols-2 gap-2 rounded border p-2.5 font-mono text-[11px] sm:grid-cols-5">
                <div>
                  <div className="text-ink-muted text-[10px]">Firewall blocks</div>
                  <div className="text-ink font-semibold">
                    {activeProfile.counters.firewallBlocks}
                  </div>
                </div>
                <div>
                  <div className="text-ink-muted text-[10px]">Auth failures</div>
                  <div className="text-warn font-semibold">
                    {activeProfile.counters.authFailures}
                  </div>
                </div>
                <div>
                  <div className="text-ink-muted text-[10px]">HTTP 4xx / 5xx</div>
                  <div className="text-ink font-semibold">
                    {activeProfile.counters.http4xx} / {activeProfile.counters.http5xx}
                  </div>
                </div>
                <div>
                  <div className="text-ink-muted text-[10px]">Ports probed</div>
                  <div className="text-ink truncate">
                    {activeProfile.targetedPorts.slice(0, 5).join(", ") || "none"}
                  </div>
                </div>
                <div>
                  <div className="text-ink-muted text-[10px]">Usernames</div>
                  <div className="text-ink truncate">
                    {activeProfile.targetedUsernames.slice(0, 4).join(", ") || "none"}
                  </div>
                </div>
              </div>
            ) : null}

            {selectedIncident.remediationSteps.length > 0 ? (
              <div>
                <div className="text-ink-muted mb-1.5 font-mono text-[10.5px] tracking-[0.06em] uppercase">
                  Recommended remediation
                </div>
                <ul className="text-ink-secondary flex list-disc flex-col gap-1 pl-4 text-[12px]">
                  {selectedIncident.remediationSteps.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            <div>
              <div className="text-ink-muted mb-1.5 flex items-center justify-between font-mono text-[10.5px] tracking-[0.06em] uppercase">
                <span>Attack chain trace</span>
                {detailLoading ? <span className="normal-case">Refreshing detail...</span> : null}
              </div>

              {activeTimeline.length === 0 ? (
                <div className="border-line/70 bg-panel/40 text-ink-muted rounded border px-3 py-2 text-[12px]">
                  No timeline digest entries recorded for this incident yet.
                </div>
              ) : (
                <ol className="flex flex-col gap-1.5">
                  {activeTimeline.slice(0, 8).map((step) => {
                    const isFail = step.outcome === "failure" || step.outcome === "denied";
                    const dotClass = isFail ? "bg-warn" : "bg-ink-muted";
                    return (
                      <li
                        key={`${step.timestamp}-${step.layer}-${step.action ?? ""}-${step.dstPort ?? ""}-${step.summary}`}
                        className="border-line/70 bg-panel/60 flex items-center justify-between gap-3 rounded border px-2.5 py-1.5 text-[12px]"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <span
                            className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`}
                            aria-hidden="true"
                          />
                          <span className="text-ink-muted font-mono text-[10.5px]">
                            {fmtTime(step.timestamp)}
                          </span>
                          <span className="border-line bg-well text-ink-muted py-0.2 rounded border px-1 font-mono text-[10px]">
                            {step.layer}
                          </span>
                          <span className="text-ink truncate">{step.summary}</span>
                        </span>
                        <span className="text-ink-muted shrink-0 font-mono text-[10.5px]">
                          {step.statusCode
                            ? `HTTP ${step.statusCode}`
                            : step.dstPort
                              ? `:${step.dstPort}`
                              : (step.outcome ?? "event")}
                        </span>
                      </li>
                    );
                  })}
                </ol>
              )}
            </div>

            {activeRecentLogs.length > 0 ? (
              <div>
                <div className="text-ink-muted mb-1.5 font-mono text-[10.5px] tracking-[0.06em] uppercase">
                  Linked forensic logs ({activeRecentLogs.length})
                </div>
                <div className="border-line bg-canvas flex max-h-[180px] flex-col gap-1 overflow-y-auto rounded border p-2 font-mono text-[11px]">
                  {activeRecentLogs.slice(0, 12).map((log) => (
                    <div
                      key={log.id}
                      className="grid grid-cols-[60px_80px_minmax(0,1fr)_auto] items-center gap-2 rounded px-1.5 py-1"
                    >
                      <span className="text-ink-muted">{fmtTime(log.timestamp)}</span>
                      <span className="text-ink-secondary truncate">
                        {log.hostId
                          ? (hostsById.get(log.hostId)?.hostname ?? log.sourceLayer)
                          : log.sourceLayer}
                      </span>
                      <span className="text-ink-soft truncate" title={log.rawMessage ?? ""}>
                        {log.rawMessage ??
                          `${log.httpMethod ?? ""} ${log.endpoint ?? log.action ?? ""}`}
                      </span>
                      <span className="text-ink-muted">{log.outcome ?? log.sourceLayer}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
});
