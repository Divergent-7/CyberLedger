import { CreateAllowlistSchema } from "@cyberledger/contracts";
import { zodResolver } from "@hookform/resolvers/zod";
import type { ColumnDef } from "@tanstack/react-table";
import { memo, useCallback, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";

import { DataTable } from "@/components/DataTable";
import { fmtRelativeTime } from "@/lib/telemetry";
import type { ApiAllowlist } from "@/lib/types";

interface AllowlistsPanelProps {
  allowlists: ApiAllowlist[];
  canManageOrg: boolean;
  onCreateAllowlist: (cidr: string, label: string) => Promise<boolean>;
  onDeleteAllowlist: (id: string) => Promise<void>;
}

type AllowlistFormInput = z.input<typeof CreateAllowlistSchema>;
type AllowlistFormOutput = z.output<typeof CreateAllowlistSchema>;

export const AllowlistsPanel = memo(function AllowlistsPanel({
  allowlists,
  canManageOrg,
  onCreateAllowlist,
  onDeleteAllowlist,
}: AllowlistsPanelProps) {
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    reset,
    watch,
    formState: { errors, isSubmitting },
  } = useForm<AllowlistFormInput, unknown, AllowlistFormOutput>({
    resolver: zodResolver(CreateAllowlistSchema),
    defaultValues: { cidr: "", label: "" },
  });

  const cidrVal = watch("cidr");
  const labelVal = watch("label");

  const onSubmit = handleSubmit(async (values) => {
    const ok = await onCreateAllowlist(values.cidr, values.label);
    if (ok) {
      reset({ cidr: "", label: "" });
    }
  });

  const handleDelete = useCallback(
    async (id: string) => {
      setDeletingId(id);
      try {
        await onDeleteAllowlist(id);
      } finally {
        setDeletingId(null);
      }
    },
    [onDeleteAllowlist],
  );

  const columns = useMemo<ColumnDef<ApiAllowlist, unknown>[]>(
    () => [
      {
        accessorKey: "cidr",
        header: "CIDR",
        cell: ({ row }) => (
          <span className="text-ink font-mono text-[12.5px] font-medium">{row.original.cidr}</span>
        ),
      },
      {
        accessorKey: "label",
        header: "Label",
        cell: ({ row }) => <span className="text-ink-secondary">{row.original.label}</span>,
      },
      {
        accessorKey: "createdAt",
        header: "Added",
        cell: ({ row }) => (
          <span className="text-ink-muted font-mono text-[11.5px]">
            {fmtRelativeTime(row.original.createdAt)}
          </span>
        ),
      },
      {
        id: "action",
        header: "Action",
        enableSorting: false,
        meta: { align: "right" },
        cell: ({ row }) => {
          const entry = row.original;
          if (!canManageOrg) {
            return <span className="text-ink-muted font-mono text-[11px]">—</span>;
          }
          return (
            <button
              type="button"
              disabled={deletingId === entry.id}
              onClick={() => void handleDelete(entry.id)}
              className="border-danger/35 bg-danger/12 text-danger hover:bg-danger/20 h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
            >
              {deletingId === entry.id ? "Removing..." : "Remove"}
            </button>
          );
        },
      },
    ],
    [canManageOrg, deletingId, handleDelete],
  );

  return (
    <div className="border-line bg-panel flex min-w-0 flex-col gap-4 rounded-lg border p-4 sm:p-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Protected CIDR allowlists
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Both automatic and manual SOAR blocks check PostgreSQL CIDR containment before issuing
            any firewall drop rule.
          </p>
        </div>
        <span className="text-ink-muted font-mono text-[11.5px]">{allowlists.length} entries</span>
      </div>

      {canManageOrg ? (
        <form
          onSubmit={(e) => void onSubmit(e)}
          className="border-line bg-well/60 flex flex-col gap-2 rounded-md border p-3"
        >
          <div className="flex flex-wrap items-end gap-2.5">
            <div className="min-w-[180px] flex-1">
              <label
                htmlFor="allowlistCidr"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                IP or CIDR range
              </label>
              <input
                id="allowlistCidr"
                type="text"
                placeholder="10.0.0.0/8 or 203.0.113.10"
                {...register("cidr")}
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none"
              />
            </div>
            <div className="min-w-[200px] flex-1">
              <label
                htmlFor="allowlistLabel"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                Label
              </label>
              <input
                id="allowlistLabel"
                type="text"
                placeholder="Corporate VPN egress"
                maxLength={120}
                {...register("label")}
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 text-[12.5px] focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={isSubmitting || !cidrVal.trim() || !labelVal.trim()}
              className="bg-ink text-canvas h-8 cursor-pointer rounded px-3.5 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {isSubmitting ? "Adding..." : "Add allowlist"}
            </button>
          </div>
          {errors.cidr ? (
            <p className="text-danger text-[11.5px]">{errors.cidr.message}</p>
          ) : errors.label ? (
            <p className="text-danger text-[11.5px]">{errors.label.message}</p>
          ) : null}
        </form>
      ) : (
        <div className="border-line bg-well/60 text-ink-muted rounded-md border px-3 py-2 text-[12px]">
          Only organization owners and admins can edit allowlists.
        </div>
      )}

      <DataTable
        data={allowlists}
        columns={columns}
        getRowId={(entry) => entry.id}
        emptyMessage="No protected IPs or CIDR ranges configured yet."
      />
    </div>
  );
});
