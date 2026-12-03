import { memo, useState } from "react";

import { fmtRelativeTime } from "@/lib/telemetry";
import type { ApiAllowlist } from "@/lib/types";

interface AllowlistsPanelProps {
  allowlists: ApiAllowlist[];
  canManageOrg: boolean;
  onCreateAllowlist: (cidr: string, label: string) => Promise<boolean>;
  onDeleteAllowlist: (id: string) => Promise<void>;
}

export const AllowlistsPanel = memo(function AllowlistsPanel({
  allowlists,
  canManageOrg,
  onCreateAllowlist,
  onDeleteAllowlist,
}: AllowlistsPanelProps) {
  const [cidr, setCidr] = useState("");
  const [label, setLabel] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cidr.trim() || !label.trim() || submitting) return;
    setSubmitting(true);
    try {
      const ok = await onCreateAllowlist(cidr.trim(), label.trim());
      if (ok) {
        setCidr("");
        setLabel("");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    try {
      await onDeleteAllowlist(id);
    } finally {
      setDeletingId(null);
    }
  };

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
          onSubmit={(e) => void handleSubmit(e)}
          className="border-line bg-well/60 flex flex-wrap items-end gap-2.5 rounded-md border p-3"
        >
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
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              placeholder="10.0.0.0/8 or 203.0.113.10"
              required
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
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Corporate VPN egress"
              maxLength={120}
              required
              className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 text-[12.5px] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={submitting || !cidr.trim() || !label.trim()}
            className="bg-ink text-canvas h-8 cursor-pointer rounded px-3.5 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {submitting ? "Adding..." : "Add allowlist"}
          </button>
        </form>
      ) : (
        <div className="border-line bg-well/60 text-ink-muted rounded-md border px-3 py-2 text-[12px]">
          Only organization owners and admins can edit allowlists.
        </div>
      )}

      <div className="border-line overflow-x-auto rounded-md border">
        <table className="w-full border-collapse text-left text-[12.5px]">
          <thead>
            <tr className="border-line bg-well text-ink-muted border-b font-mono text-[10.5px] tracking-[0.04em] uppercase">
              <th className="px-3 py-2.5 font-medium">CIDR</th>
              <th className="px-3 py-2.5 font-medium">Label</th>
              <th className="px-3 py-2.5 font-medium">Added</th>
              <th className="px-3 py-2.5 text-right font-medium">Action</th>
            </tr>
          </thead>
          <tbody className="divide-line divide-y">
            {allowlists.length === 0 ? (
              <tr>
                <td colSpan={4} className="text-ink-muted px-4 py-8 text-center text-[12.5px]">
                  No protected IPs or CIDR ranges configured yet.
                </td>
              </tr>
            ) : (
              allowlists.map((entry) => (
                <tr key={entry.id} className="hover:bg-surface/40">
                  <td className="text-ink px-3 py-2.5 font-mono text-[12.5px] font-medium">
                    {entry.cidr}
                  </td>
                  <td className="text-ink-secondary px-3 py-2.5">{entry.label}</td>
                  <td className="text-ink-muted px-3 py-2.5 font-mono text-[11.5px]">
                    {fmtRelativeTime(entry.createdAt)}
                  </td>
                  <td className="px-3 py-2.5 text-right">
                    {canManageOrg ? (
                      <button
                        type="button"
                        disabled={deletingId === entry.id}
                        onClick={() => void handleDelete(entry.id)}
                        className="border-danger/35 bg-danger/12 text-danger hover:bg-danger/20 h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
                      >
                        {deletingId === entry.id ? "Removing..." : "Remove"}
                      </button>
                    ) : (
                      <span className="text-ink-muted font-mono text-[11px]">—</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
});
