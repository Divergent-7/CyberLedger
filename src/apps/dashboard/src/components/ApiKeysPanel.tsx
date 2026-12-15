import { CreateApiKeySchema } from "@cyberledger/contracts";
import { zodResolver } from "@hookform/resolvers/zod";
import type { ColumnDef } from "@tanstack/react-table";
import { memo, useCallback, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";

import { DataTable } from "@/components/DataTable";
import { fmtRelativeTime } from "@/lib/telemetry";
import type { ApiCreatedKey, ApiKeyMetadata } from "@/lib/types";

interface ApiKeysPanelProps {
  apiKeys: ApiKeyMetadata[];
  canManageOrg: boolean;
  onCreateKey: (name: string) => Promise<ApiCreatedKey | null>;
  onRevokeKey: (id: string) => Promise<void>;
}

type CreateKeyFormValues = z.infer<typeof CreateApiKeySchema>;

export const ApiKeysPanel = memo(function ApiKeysPanel({
  apiKeys,
  canManageOrg,
  onCreateKey,
  onRevokeKey,
}: ApiKeysPanelProps) {
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [latestCreated, setLatestCreated] = useState<ApiCreatedKey | null>(null);
  const [copied, setCopied] = useState(false);

  const {
    register,
    handleSubmit,
    reset,
    watch,
    formState: { errors, isSubmitting },
  } = useForm<CreateKeyFormValues>({
    resolver: zodResolver(CreateApiKeySchema),
    defaultValues: { name: "" },
  });

  const nameVal = watch("name");

  const onSubmit = handleSubmit(async (values) => {
    const created = await onCreateKey(values.name);
    if (created) {
      setLatestCreated(created);
      reset({ name: "" });
      setCopied(false);
    }
  });

  const handleCopy = async () => {
    if (!latestCreated) return;
    await navigator.clipboard?.writeText(latestCreated.apiKey).catch(() => null);
    setCopied(true);
  };

  const handleRevoke = useCallback(
    async (id: string) => {
      setRevokingId(id);
      try {
        await onRevokeKey(id);
      } finally {
        setRevokingId(null);
      }
    },
    [onRevokeKey],
  );

  const columns = useMemo<ColumnDef<ApiKeyMetadata, unknown>[]>(
    () => [
      {
        accessorKey: "name",
        header: "Name",
        cell: ({ row }) => {
          const key = row.original;
          return (
            <>
              <div className="text-ink font-medium">{key.name}</div>
              <div className="text-ink-muted font-mono text-[11px]">
                Created {fmtRelativeTime(key.createdAt)}
              </div>
            </>
          );
        },
      },
      {
        accessorKey: "keyPrefix",
        header: "Prefix",
        cell: ({ row }) => (
          <span className="text-ink-secondary font-mono text-[12px]">
            {row.original.keyPrefix}…
          </span>
        ),
      },
      {
        accessorKey: "lastUsedAt",
        header: "Last used",
        cell: ({ row }) => (
          <span className="text-ink-muted font-mono text-[11.5px]">
            {fmtRelativeTime(row.original.lastUsedAt)}
          </span>
        ),
      },
      {
        id: "status",
        accessorFn: (row) => (row.revokedAt ? "revoked" : "active"),
        header: "Status",
        cell: ({ row }) => {
          const revoked = Boolean(row.original.revokedAt);
          return (
            <span
              className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                revoked ? "bg-well text-ink-muted border-line border" : "bg-safe/12 text-safe"
              }`}
            >
              {revoked ? "Revoked" : "Active"}
            </span>
          );
        },
      },
      {
        id: "action",
        header: "Action",
        enableSorting: false,
        meta: { align: "right" },
        cell: ({ row }) => {
          const key = row.original;
          const revoked = Boolean(key.revokedAt);
          if (revoked || !canManageOrg) {
            return <span className="text-ink-muted font-mono text-[11px]">—</span>;
          }
          return (
            <button
              type="button"
              disabled={revokingId === key.id}
              onClick={() => void handleRevoke(key.id)}
              className="border-danger/35 bg-danger/12 text-danger hover:bg-danger/20 h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
            >
              {revokingId === key.id ? "Revoking..." : "Revoke"}
            </button>
          );
        },
      },
    ],
    [canManageOrg, revokingId, handleRevoke],
  );

  return (
    <div className="border-line bg-panel flex min-w-0 flex-col gap-4 rounded-lg border p-4 sm:p-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Ingestion &amp; agent API keys
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Keys are hashed with SHA-256 at rest and cached in Redis for sub-millisecond ingest
            validation.
          </p>
        </div>
        <span className="text-ink-muted font-mono text-[11.5px]">
          {apiKeys.filter((k) => !k.revokedAt).length} active
        </span>
      </div>

      {canManageOrg ? (
        <form
          onSubmit={(e) => void onSubmit(e)}
          className="border-line bg-well/60 flex flex-col gap-2 rounded-md border p-3"
        >
          <div className="flex flex-wrap items-end gap-2.5">
            <div className="min-w-[220px] flex-1">
              <label
                htmlFor="newApiKeyName"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                Key label
              </label>
              <input
                id="newApiKeyName"
                type="text"
                placeholder="prod-eu-fluent-bit"
                maxLength={120}
                {...register("name")}
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 text-[12.5px] focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={isSubmitting || !nameVal.trim()}
              className="bg-ink text-canvas h-8 cursor-pointer rounded px-3.5 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {isSubmitting ? "Creating..." : "Create API key"}
            </button>
          </div>
          {errors.name ? <p className="text-danger text-[11.5px]">{errors.name.message}</p> : null}
        </form>
      ) : (
        <div className="border-line bg-well/60 text-ink-muted rounded-md border px-3 py-2 text-[12px]">
          Only organization owners and admins can create or revoke API keys.
        </div>
      )}

      {latestCreated ? (
        <div className="border-safe/40 bg-safe/8 flex flex-col gap-2 rounded-md border p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-safe text-[12px] font-semibold">
              API key &ldquo;{latestCreated.name}&rdquo; created — copy it now (shown once)
            </span>
            <button
              type="button"
              onClick={() => setLatestCreated(null)}
              className="text-ink-muted hover:text-ink cursor-pointer text-[12px]"
            >
              Dismiss
            </button>
          </div>
          <div className="border-line bg-canvas flex items-center justify-between gap-2 rounded border px-2.5 py-2">
            <code className="text-ink overflow-x-auto font-mono text-[12px] whitespace-nowrap">
              {latestCreated.apiKey}
            </code>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="border-line bg-surface text-ink hover:border-line-hover shrink-0 cursor-pointer rounded border px-2.5 py-1 text-[11.5px] font-medium"
            >
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
      ) : null}

      <DataTable
        data={apiKeys}
        columns={columns}
        getRowId={(key) => key.id}
        emptyMessage="No API keys created yet."
      />
    </div>
  );
});
