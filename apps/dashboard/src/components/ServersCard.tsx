import { Trash2 } from "lucide-react";
import { memo, useState } from "react";

import { fmtRelativeTime } from "@/lib/telemetry";
import type { ApiHost } from "@/lib/types";

interface ServersCardProps {
  hosts: ApiHost[];
  activeHostId: string;
  canManageHosts?: boolean;
  onSelectHost: (hostId: string) => void;
  onDeleteHost?: (host: ApiHost) => Promise<void> | void;
  onAddServer?: () => void;
}

export const ServersCard = memo(function ServersCard({
  hosts,
  activeHostId,
  canManageHosts = false,
  onSelectHost,
  onDeleteHost,
  onAddServer,
}: ServersCardProps) {
  const [removingId, setRemovingId] = useState<string | null>(null);
  const onlineCount = hosts.filter((h) => h.status === "online").length;

  const handleRemove = async (host: ApiHost) => {
    if (!onDeleteHost || removingId) return;
    setRemovingId(host.id);
    try {
      await onDeleteHost(host);
    } finally {
      setRemovingId(null);
    }
  };

  return (
    <div className="border-line bg-panel rounded-lg border p-4 sm:p-5">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Connected servers
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Click a host to filter logs and metrics
          </p>
        </div>
        <span
          className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
            onlineCount > 0 ? "bg-safe/12 text-safe" : "bg-well text-ink-muted border-line border"
          }`}
        >
          {onlineCount} of {hosts.length} online
        </span>
      </div>

      {hosts.length === 0 ? (
        <div className="border-line bg-well/60 rounded-md border px-3 py-6 text-center">
          <p className="text-ink-muted text-[12px]">
            No hosts registered yet. Send telemetry with an API key or connect a SOAR agent.
          </p>
          {onAddServer ? (
            <button
              type="button"
              onClick={onAddServer}
              className="border-line bg-surface text-ink hover:border-line-hover mt-3 h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors"
            >
              Add server
            </button>
          ) : null}
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          {hosts.map((host) => {
            const isActive = activeHostId === host.id;
            const isOnline = host.status === "online";
            const isRemoving = removingId === host.id;
            return (
              <div
                key={host.id}
                className={`flex w-full items-center gap-2 rounded-md border transition-colors ${
                  isActive
                    ? "border-accent/60 bg-surface"
                    : "border-line bg-well/60 hover:border-line-hover hover:bg-surface/60"
                }`}
              >
                <button
                  type="button"
                  aria-pressed={isActive}
                  onClick={() => onSelectHost(host.id)}
                  className="flex min-w-0 flex-1 cursor-pointer items-center justify-between gap-3 px-3 py-2.5 text-left"
                >
                  <span className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`h-2 w-2 shrink-0 rounded-full ${
                        isOnline ? "bg-safe" : "bg-ink-muted"
                      }`}
                      aria-hidden="true"
                    />
                    <span className="min-w-0">
                      <span className="text-ink block truncate font-mono text-[12.5px] font-medium">
                        {host.hostname}
                      </span>
                      <span className="text-ink-muted mt-0.5 flex flex-wrap items-center gap-2 text-[11px]">
                        <span>{host.osInfo ?? "Unknown OS"}</span>
                        {host.ipAddress ? (
                          <span className="font-mono">{host.ipAddress}</span>
                        ) : null}
                        {host.agentVersion ? (
                          <span className="font-mono">{host.agentVersion}</span>
                        ) : null}
                      </span>
                    </span>
                  </span>

                  <span className="text-ink-secondary flex shrink-0 flex-col items-end gap-0.5 font-mono text-[10.5px] tabular-nums">
                    <span className={isOnline ? "text-safe" : "text-ink-muted"}>{host.status}</span>
                    <span className="text-ink-muted">
                      {fmtRelativeTime(host.lastSeenAt ?? host.lastLogAt)}
                    </span>
                  </span>
                </button>

                {canManageHosts && onDeleteHost ? (
                  <button
                    type="button"
                    disabled={isRemoving}
                    aria-label={`Remove ${host.hostname}`}
                    title={`Remove ${host.hostname}`}
                    onClick={() => void handleRemove(host)}
                    className="text-ink-muted hover:text-danger hover:bg-danger/10 mr-2 flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded transition-colors disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                ) : null}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
});
