import { IpSchema } from "@cyberledger/contracts";
import { zodResolver } from "@hookform/resolvers/zod";
import type { ColumnDef } from "@tanstack/react-table";
import { memo, useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";

import { DataTable } from "@/components/DataTable";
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

const ManualBlockFormSchema = z.object({
  targetIp: IpSchema,
  duration: z.coerce.number().int().min(1, "Min 1 minute").max(43_200, "Max 43,200 minutes"),
  permanent: z.boolean(),
});

type ManualBlockFormInput = z.input<typeof ManualBlockFormSchema>;
type ManualBlockFormOutput = z.output<typeof ManualBlockFormSchema>;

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
  const {
    register,
    handleSubmit,
    watch,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<ManualBlockFormInput, unknown, ManualBlockFormOutput>({
    resolver: zodResolver(ManualBlockFormSchema),
    // `values` (not `defaultValues`) so the TTL follows the org default once settings load;
    // keepDirtyValues leaves anything the operator already typed alone.
    values: useMemo(
      () => ({ targetIp: "", duration: defaultDurationMin, permanent: false }),
      [defaultDurationMin],
    ),
    resetOptions: { keepDirtyValues: true },
  });

  const permanent = watch("permanent");
  const currentTargetIp = String(watch("targetIp") ?? "").trim();

  const onSubmit = handleSubmit(async (values) => {
    const resolvedDuration = values.permanent ? null : values.duration;
    await onBlockManual(values.targetIp, resolvedDuration);
    reset({ targetIp: "", duration: defaultDurationMin, permanent: values.permanent });
  });

  const columns = useMemo<ColumnDef<ApiMitigationWithDeliveries, unknown>[]>(
    () => [
      {
        id: "targetIp",
        accessorFn: (row) => row.mitigation.targetIp,
        header: "Target IP",
        cell: ({ row }) => {
          const { mitigation } = row.original;
          return (
            <>
              <div className="text-ink font-mono text-[12.5px] font-medium">
                {mitigation.targetIp}
              </div>
              <div className="text-ink-muted mt-0.5 font-mono text-[11px]">
                {fmtRelativeTime(mitigation.createdAt)}
              </div>
            </>
          );
        },
      },
      {
        id: "action",
        accessorFn: (row) => row.mitigation.action,
        header: "Action & trigger",
        cell: ({ row }) => {
          const { mitigation } = row.original;
          return (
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
          );
        },
      },
      {
        id: "expiry",
        accessorFn: (row) => row.mitigation.durationMinutes ?? -1,
        header: "Expiry",
        cell: ({ row }) => {
          const { mitigation } = row.original;
          return (
            <span className="text-ink-secondary font-mono text-[11.5px]">
              {mitigation.action === "unblock"
                ? "—"
                : mitigation.durationMinutes
                  ? `${mitigation.durationMinutes}m`
                  : "Permanent"}
            </span>
          );
        },
      },
      {
        id: "deliveries",
        header: "Host deliveries",
        enableSorting: false,
        cell: ({ row }) => {
          const { deliveries } = row.original;
          const stats = summarizeDeliveries(deliveries);
          if (deliveries.length === 0) {
            return (
              <span className="text-ink-muted font-mono text-[11px]">No registered hosts</span>
            );
          }
          const failedDeliveries = deliveries.filter(
            (delivery) => delivery.status === "failed" && delivery.errorMessage,
          );
          return (
            <div className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-ink-secondary font-mono text-[11px]">
                  {stats.applied}/{stats.total} applied
                </span>
                {deliveries.map((delivery) => {
                  const hostName =
                    hostsById.get(delivery.hostId)?.hostname ?? delivery.hostId.slice(0, 8);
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
              {failedDeliveries.length > 0 ? (
                <div className="flex flex-col gap-0.5">
                  {failedDeliveries.map((delivery) => {
                    const hostName =
                      hostsById.get(delivery.hostId)?.hostname ?? delivery.hostId.slice(0, 8);
                    return (
                      <p
                        key={`${delivery.id}-error`}
                        className="text-danger max-w-[360px] font-mono text-[10.5px] leading-snug break-words"
                      >
                        {hostName}: {delivery.errorMessage}
                      </p>
                    );
                  })}
                </div>
              ) : null}
            </div>
          );
        },
      },
      {
        id: "controls",
        header: "Controls",
        enableSorting: false,
        meta: { align: "right" },
        cell: ({ row }) => {
          const { mitigation } = row.original;
          const isBusy = busyIps.has(mitigation.targetIp);
          if (!canMitigate) {
            return <span className="text-ink-muted font-mono text-[10.5px]">Read-only</span>;
          }
          return (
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
              {isBusy ? "Working..." : mitigation.action === "block" ? "Unblock" : "Block"}
            </button>
          );
        },
      },
    ],
    [hostsById, busyIps, canMitigate, defaultDurationMin, onBlockManual, onUnblockManual],
  );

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
          onSubmit={(e) => void onSubmit(e)}
          className="border-line bg-well/60 flex flex-col gap-2 rounded-md border p-3"
        >
          <div className="flex flex-wrap items-end gap-2.5">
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
                placeholder="203.0.113.45"
                {...register("targetIp")}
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
                {...register("duration")}
                className="border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-40"
              />
            </div>

            <label className="text-ink-secondary flex h-8 cursor-pointer items-center gap-1.5 text-[12px]">
              <input type="checkbox" {...register("permanent")} className="accent-accent" />
              Permanent
            </label>

            <button
              type="submit"
              disabled={isSubmitting || !currentTargetIp || busyIps.has(currentTargetIp)}
              className="border-danger/40 bg-danger/15 text-danger hover:bg-danger/25 h-8 cursor-pointer rounded border px-3 text-[12px] font-medium transition-colors disabled:opacity-50"
            >
              Block IP
            </button>
          </div>
          {errors.targetIp ? (
            <p className="text-danger text-[11.5px]">{errors.targetIp.message}</p>
          ) : errors.duration ? (
            <p className="text-danger text-[11.5px]">{errors.duration.message}</p>
          ) : null}
        </form>
      ) : null}

      <DataTable
        data={mitigations}
        columns={columns}
        getRowId={(row) => row.mitigation.id}
        emptyMessage="No SOAR mitigations have been issued yet."
      />
    </div>
  );
});
