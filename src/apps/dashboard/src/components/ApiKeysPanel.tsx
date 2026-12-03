import { memo, useState } from "react";

import { fmtRelativeTime } from "@/lib/telemetry";
import type { ApiCreatedKey, ApiKeyMetadata } from "@/lib/types";

interface ApiKeysPanelProps {
  apiKeys: ApiKeyMetadata[];
  canManageOrg: boolean;
  onCreateKey: (name: string) => Promise<ApiCreatedKey | null>;
  onRevokeKey: (id: string) => Promise<void>;
}

export const ApiKeysPanel = memo(function ApiKeysPanel({
  apiKeys,
  canManageOrg,
  onCreateKey,
  onRevokeKey,
}: ApiKeysPanelProps) {
  const [name, setName] = useState("");
  const [creating, setCreating] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [latestCreated, setLatestCreated] = useState<ApiCreatedKey | null>(null);
  const [copied, setCopied] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed || creating) return;
    setCreating(true);
    try {
      const created = await onCreateKey(trimmed);
      if (created) {
        setLatestCreated(created);
        setName("");
        setCopied(false);
      }
    } finally {
      setCreating(false);
    }
  };

  const handleCopy = async () => {
    if (!latestCreated) return;
    await navigator.clipboard?.writeText(latestCreated.apiKey).catch(() => null);
    setCopied(true);
  };

  const handleRevoke = async (id: string) => {
    setRevokingId(id);
    try {
      await onRevokeKey(id);
    } finally {
      setRevokingId(null);
    }
  };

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
          onSubmit={(e) => void handleSubmit(e)}
          className="border-line bg-well/60 flex flex-wrap items-end gap-2.5 rounded-md border p-3"
        >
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
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="prod-eu-fluent-bit"
              maxLength={120}
              required
              className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 text-[12.5px] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={creating || !name.trim()}
            className="bg-ink text-canvas h-8 cursor-pointer rounded px-3.5 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {creating ? "Creating..." : "Create API key"}
          </button>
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

      <div className="border-line overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-left text-[12.5px]">
          <thead>
            <tr className="border-line bg-well text-ink-muted border-b font-mono text-[10.5px] tracking-[0.04em] uppercase">
              <th className="px-3 py-2.5 font-medium">Name</th>
              <th className="px-3 py-2.5 font-medium">Prefix</th>
              <th className="px-3 py-2.5 font-medium">Last used</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 text-right font-medium">Action</th>
            </tr>
          </thead>
          <tbody className="divide-line divide-y">
            {apiKeys.length === 0 ? (
              <tr>
                <td colSpan={5} className="text-ink-muted px-4 py-8 text-center text-[12.5px]">
                  No API keys created yet.
                </td>
              </tr>
            ) : (
              apiKeys.map((key) => {
                const revoked = Boolean(key.revokedAt);
                return (
                  <tr key={key.id} className="hover:bg-surface/40">
                    <td className="px-3 py-2.5">
                      <div className="text-ink font-medium">{key.name}</div>
                      <div className="text-ink-muted font-mono text-[11px]">
                        Created {fmtRelativeTime(key.createdAt)}
                      </div>
                    </td>
                    <td className="text-ink-secondary px-3 py-2.5 font-mono text-[12px]">
                      {key.keyPrefix}…
                    </td>
                    <td className="text-ink-muted px-3 py-2.5 font-mono text-[11.5px]">
                      {fmtRelativeTime(key.lastUsedAt)}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                          revoked
                            ? "bg-well text-ink-muted border-line border"
                            : "bg-safe/12 text-safe"
                        }`}
                      >
                        {revoked ? "Revoked" : "Active"}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      {!revoked && canManageOrg ? (
                        <button
                          type="button"
                          disabled={revokingId === key.id}
                          onClick={() => void handleRevoke(key.id)}
                          className="border-danger/35 bg-danger/12 text-danger hover:bg-danger/20 h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
                        >
                          {revokingId === key.id ? "Revoking..." : "Revoke"}
                        </button>
                      ) : (
                        <span className="text-ink-muted font-mono text-[11px]">—</span>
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
