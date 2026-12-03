import { memo, useState } from "react";

import { fmtRelativeTime, summarizeDeliveries } from "@/lib/telemetry";
import type { ApiHost, ApiMitigationWithDeliveries } from "@/lib/types";

interface MitigationsPanelProps {
  mitigations: ApiMitigationWithDeliveries[];
  hostsById: ReadonlyMap<string, ApiHost>;
  defaultDurationMin: number;
  canMitigate: boolean;
  busyIps: ReadonlySet<string>;
  onBlockManual: (targetIp: string, durationMinutes: number | null) => Promise<void>;
  onUnblockManual: (targetIp: string) => Promise<void>;
}

const DELIVERY_PILL: Record<string, string> = {
  applied: "bg-safe/12 text-safe border-safe/30",
  pending: "bg-warn/12 text-warn border-warn/30",
  failed: "bg-danger/12 text-danger border-danger/30",
};

export const MitigationsPanel = memo(function MitigationsPanel({
  mitigations,
  hostsById,
  defaultDurationMin,
  canMitigate,
  busyIps,
  onBlockManual,
  onUnblockManual,
}: MitigationsPanelProps) {
  const [targetIp, setTargetIp] = useState("");
  const [duration, setDuration] = useState(String(defaultDurationMin));
  const [permanent, setPermanent] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = targetIp.trim();
    if (!trimmed) return;
    const parsedDuration = Number.parseInt(duration, 10);
    const resolvedDuration = permanent
      ? null
      : Number.isFinite(parsedDuration) && parsedDuration > 0
        ? parsedDuration
        : defaultDurationMin;
    await onBlockManual(trimmed, resolvedDuration);
    setTargetIp("");
  };

  return (
    <div className="border-line bg-panel flex min-w-0 flex-col gap-4 rounded-lg border p-4 sm:p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Firewall mitigations and delivery log
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Commands fan out to every registered host over <code className="font-mono">/agent</code>{" "}
            and replay automatically on reconnect.
          </p>
        </div>
        <span className="text-ink-muted font-mono text-[11.5px]">
          {mitigations.length} recorded
        </span>
      </div>

      {canMitigate ? (
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="border-line bg-well/60 flex flex-wrap items-end gap-2.5 rounded-md border p-3"
        >
          <div className="min-w-[180px] flex-1">
            <label
              htmlFor="manualBlockIp"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Target IP (IPv4 or IPv6)
            </label>
            <input
              id="manualBlockIp"
              type="text"
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
              placeholder="203.0.113.45"
              required
              className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none"
            />
          </div>

          <div className="w-[130px]">
            <label
              htmlFor="manualBlockDuration"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              TTL (minutes)
            </label>
            <input
              id="manualBlockDuration"
              type="number"
              min={1}
              max={43200}
              disabled={permanent}
              value={duration}
              onChange={(e) => setDuration(e.target.value)}
              className="border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-40"
            />
          </div>

          <label className="text-ink-secondary flex h-8 cursor-pointer items-center gap-1.5 text-[12px]">
            <input
              type="checkbox"
              checked={permanent}
              onChange={(e) => setPermanent(e.target.checked)}
              className="accent-accent"
            />
            Permanent
          </label>

          <button
            type="submit"
            disabled={!targetIp.trim() || busyIps.has(targetIp.trim())}
            className="border-danger/40 bg-danger/15 text-danger hover:bg-danger/25 h-8 cursor-pointer rounded border px-3 text-[12px] font-medium transition-colors disabled:opacity-50"
          >
            Block IP
          </button>
        </form>
      ) : null}

      <div className="border-line overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-left text-[12.5px]">
          <thead>
            <tr className="border-line bg-well text-ink-muted border-b font-mono text-[10.5px] tracking-[0.04em] uppercase">
              <th className="px-3 py-2.5 font-medium">Target IP</th>
              <th className="px-3 py-2.5 font-medium">Action &amp; trigger</th>
              <th className="px-3 py-2.5 font-medium">Expiry</th>
              <th className="px-3 py-2.5 font-medium">Host deliveries</th>
              <th className="px-3 py-2.5 text-right font-medium">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-line divide-y">
            {mitigations.length === 0 ? (
              <tr>
                <td colSpan={5} className="text-ink-muted px-4 py-8 text-center text-[12.5px]">
                  No SOAR mitigations have been issued yet.
                </td>
              </tr>
            ) : (
              mitigations.map(({ mitigation, deliveries }) => {
                const stats = summarizeDeliveries(deliveries);
                const isBusy = busyIps.has(mitigation.targetIp);
                return (
                  <tr key={mitigation.id} className="hover:bg-surface/40">
                    <td className="px-3 py-2.5 align-top">
                      <div className="text-ink font-mono text-[12.5px] font-medium">
                        {mitigation.targetIp}
                      </div>
                      <div className="text-ink-muted mt-0.5 font-mono text-[11px]">
                        {fmtRelativeTime(mitigation.createdAt)}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] font-medium uppercase ${
                            mitigation.action === "block"
                              ? "bg-danger/15 text-danger"
                              : "bg-safe/12 text-safe"
                          }`}
                        >
                          {mitigation.action}
                        </span>
                        <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10px]">
                          {mitigation.triggerSource}
                        </span>
                      </div>
                    </td>
                    <td className="text-ink-secondary px-3 py-2.5 align-top font-mono text-[11.5px]">
                      {mitigation.action === "unblock"
                        ? "—"
                        : mitigation.durationMinutes
                          ? `${mitigation.durationMinutes}m`
                          : "Permanent"}
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      {deliveries.length === 0 ? (
                        <span className="text-ink-muted font-mono text-[11px]">
                          No registered hosts
                        </span>
                      ) : (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-ink-secondary font-mono text-[11px]">
                            {stats.applied}/{stats.total} applied
                          </span>
                          {deliveries.map((delivery) => {
                            const hostName =
                              hostsById.get(delivery.hostId)?.hostname ??
                              delivery.hostId.slice(0, 8);
                            return (
                              <span
                                key={delivery.id}
                                title={delivery.errorMessage ?? `${hostName}: ${delivery.status}`}
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${DELIVERY_PILL[delivery.status] ?? "border-line bg-well text-ink-muted"}`}
                              >
                                {hostName}: {delivery.status}
                              </span>
                            );
                          })}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right align-top">
                      {canMitigate ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => {
                            if (mitigation.action === "block") {
                              void onUnblockManual(mitigation.targetIp);
                            } else {
                              void onBlockManual(mitigation.targetIp, defaultDurationMin);
                            }
                          }}
                          className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
                        >
                          {isBusy
                            ? "Working..."
                            : mitigation.action === "block"
                              ? "Unblock"
                              : "Block"}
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
    </div>
  );
});
