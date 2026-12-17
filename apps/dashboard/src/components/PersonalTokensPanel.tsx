import { CreatePersonalTokenSchema } from "@cyberledger/contracts";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { memo, useMemo, useState } from "react";
import { toast } from "sonner";

import { DataTable } from "@/components/DataTable";
import { formatError } from "@/hooks/useDashboardData";
import type { CyberLedgerApiClient } from "@/lib/api";
import { fmtRelativeTime } from "@/lib/telemetry";
import type { ApiCreatedPersonalToken, ApiPersonalToken, PersonalTokenScope } from "@/lib/types";

interface PersonalTokensPanelProps {
  apiClient: CyberLedgerApiClient;
  orgId: string;
}

const EXPIRY_OPTIONS = [
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "365", label: "1 year" },
  { value: "never", label: "Never" },
] as const;

function tokenStatus(token: ApiPersonalToken): "active" | "revoked" | "expired" {
  if (token.revokedAt) return "revoked";
  if (token.expiresAt && Date.parse(token.expiresAt) <= Date.now()) return "expired";
  return "active";
}

/**
 * Personal access tokens act as the signed-in user in this workspace (management API and
 * `cyberledger-cli`). Every member can manage their own tokens; they never grant ingest access.
 */
export const PersonalTokensPanel = memo(function PersonalTokensPanel({
  apiClient,
  orgId,
}: PersonalTokensPanelProps) {
  const queryClient = useQueryClient();
  const queryKey = useMemo(() => ["workspace", orgId, "personal-tokens"] as const, [orgId]);
  const [name, setName] = useState("");
  const [scope, setScope] = useState<PersonalTokenScope>("read");
  const [expiry, setExpiry] = useState<(typeof EXPIRY_OPTIONS)[number]["value"]>("90");
  const [formError, setFormError] = useState<string | null>(null);
  const [latestCreated, setLatestCreated] = useState<ApiCreatedPersonalToken | null>(null);
  const [copied, setCopied] = useState(false);

  const tokensQuery = useQuery({
    queryKey,
    queryFn: ({ signal }) => apiClient.listPersonalTokens(signal),
  });
  const tokens = tokensQuery.data ?? [];

  const createMutation = useMutation({
    mutationFn: (body: Parameters<CyberLedgerApiClient["createPersonalToken"]>[0]) =>
      apiClient.createPersonalToken(body),
    onSuccess: (created) => {
      queryClient.setQueryData<ApiPersonalToken[]>(queryKey, (prev = []) => [created, ...prev]);
      setLatestCreated(created);
      setCopied(false);
      setName("");
      toast.success(`Personal token "${created.name}" created`);
    },
    onError: (err) => toast.error(formatError(err, "Failed to create personal token")),
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => apiClient.revokePersonalToken(id),
    onSuccess: (revoked) => {
      queryClient.setQueryData<ApiPersonalToken[]>(queryKey, (prev = []) =>
        prev.map((item) => (item.id === revoked.id ? revoked : item)),
      );
      toast.success(`Revoked personal token "${revoked.name}"`);
    },
    onError: (err) => toast.error(formatError(err, "Failed to revoke personal token")),
  });

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    const parsed = CreatePersonalTokenSchema.safeParse({
      name,
      scope,
      expires_in_days: expiry === "never" ? null : Number(expiry),
    });
    if (!parsed.success) {
      setFormError(parsed.error.issues[0]?.message ?? "Invalid token settings");
      return;
    }
    setFormError(null);
    createMutation.mutate({
      name: parsed.data.name,
      scope: parsed.data.scope,
      expires_in_days: parsed.data.expires_in_days ?? null,
    });
  };

  const revokingId = revokeMutation.isPending ? revokeMutation.variables : null;

  const columns = useMemo<ColumnDef<ApiPersonalToken, unknown>[]>(
    () => [
      {
        accessorKey: "name",
        header: "Name",
        cell: ({ row }) => (
          <>
            <div className="text-ink font-medium">{row.original.name}</div>
            <div className="text-ink-muted font-mono text-[11px]">
              {row.original.tokenPrefix}… · created {fmtRelativeTime(row.original.createdAt)}
            </div>
          </>
        ),
      },
      {
        accessorKey: "scope",
        header: "Scope",
        cell: ({ row }) => (
          <span className="text-ink-secondary font-mono text-[12px]">{row.original.scope}</span>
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
        accessorKey: "expiresAt",
        header: "Expires",
        cell: ({ row }) => (
          <span className="text-ink-muted font-mono text-[11.5px]">
            {row.original.expiresAt
              ? new Date(row.original.expiresAt).toLocaleDateString()
              : "Never"}
          </span>
        ),
      },
      {
        id: "status",
        accessorFn: tokenStatus,
        header: "Status",
        cell: ({ row }) => {
          const status = tokenStatus(row.original);
          return (
            <span
              className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                status === "active"
                  ? "bg-safe/12 text-safe"
                  : "bg-well text-ink-muted border-line border"
              }`}
            >
              {status === "active" ? "Active" : status === "expired" ? "Expired" : "Revoked"}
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
          const token = row.original;
          if (token.revokedAt) {
            return <span className="text-ink-muted font-mono text-[11px]">—</span>;
          }
          return (
            <button
              type="button"
              disabled={revokingId === token.id}
              onClick={() => revokeMutation.mutate(token.id)}
              className="border-danger/35 bg-danger/12 text-danger hover:bg-danger/20 h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
            >
              {revokingId === token.id ? "Revoking..." : "Revoke"}
            </button>
          );
        },
      },
    ],
    [revokeMutation, revokingId],
  );

  const handleCopy = async () => {
    if (!latestCreated) return;
    await navigator.clipboard?.writeText(latestCreated.token).catch(() => null);
    setCopied(true);
  };

  const fieldClass =
    "border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 text-[12.5px] focus:outline-none";

  return (
    <div className="border-line bg-panel flex min-w-0 flex-col gap-4 rounded-lg border p-4 sm:p-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Personal access tokens
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Tokens act as you in this workspace for <code>cyberledger-cli</code> and scripts. Read
            tokens can only call GET endpoints. Stored as SHA-256 hashes.
          </p>
        </div>
        <span className="text-ink-muted font-mono text-[11.5px]">
          {tokens.filter((t) => tokenStatus(t) === "active").length} active
        </span>
      </div>

      <form
        onSubmit={handleSubmit}
        className="border-line bg-well/60 flex flex-col gap-2 rounded-md border p-3"
      >
        <div className="flex flex-wrap items-end gap-2.5">
          <div className="min-w-[200px] flex-1">
            <label
              htmlFor="newPersonalTokenName"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Token name
            </label>
            <input
              id="newPersonalTokenName"
              type="text"
              placeholder="ci-incident-triage"
              maxLength={120}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={`${fieldClass} placeholder:text-ink-muted`}
            />
          </div>
          <div className="w-[120px]">
            <label
              htmlFor="newPersonalTokenScope"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Scope
            </label>
            <select
              id="newPersonalTokenScope"
              value={scope}
              onChange={(e) => setScope(e.target.value as PersonalTokenScope)}
              className={fieldClass}
            >
              <option value="read">Read only</option>
              <option value="write">Read &amp; write</option>
            </select>
          </div>
          <div className="w-[120px]">
            <label
              htmlFor="newPersonalTokenExpiry"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Expires
            </label>
            <select
              id="newPersonalTokenExpiry"
              value={expiry}
              onChange={(e) => setExpiry(e.target.value as typeof expiry)}
              className={fieldClass}
            >
              {EXPIRY_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            disabled={createMutation.isPending || !name.trim()}
            className="bg-ink text-canvas h-8 cursor-pointer rounded px-3.5 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {createMutation.isPending ? "Creating..." : "Create token"}
          </button>
        </div>
        {formError ? <p className="text-danger text-[11.5px]">{formError}</p> : null}
      </form>

      {latestCreated ? (
        <div className="border-safe/40 bg-safe/8 flex flex-col gap-2 rounded-md border p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-safe text-[12px] font-semibold">
              Token &ldquo;{latestCreated.name}&rdquo; created — copy it now (shown once)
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
              {latestCreated.token}
            </code>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="border-line bg-surface text-ink hover:border-line-hover shrink-0 cursor-pointer rounded border px-2.5 py-1 text-[11.5px] font-medium"
            >
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <p className="text-ink-muted text-[11.5px]">
            Use it with <code>cyberledger-cli login --token &lt;token&gt;</code> or{" "}
            <code>CYBERLEDGER_TOKEN</code>.
          </p>
        </div>
      ) : null}

      <DataTable
        data={tokens}
        columns={columns}
        getRowId={(token) => token.id}
        emptyMessage={tokensQuery.isLoading ? "Loading tokens..." : "No personal tokens yet."}
      />
    </div>
  );
});
