import { memo } from "react";

import { SERVERS } from "@/data/telemetry";

interface ServersCardProps {
  activeHost: string;
  onSelectHost: (name: string) => void;
}

export const ServersCard = memo(function ServersCard({
  activeHost,
  onSelectHost,
}: ServersCardProps) {
  return (
    <div className="border-line bg-panel rounded-lg border p-4 sm:p-5">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Connected servers
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Click a host to filter metrics and incidents
          </p>
        </div>
        <span className="bg-safe/12 text-safe rounded px-1.5 py-0.5 font-mono text-[10.5px]">
          4 of 4 online
        </span>
      </div>

      <div className="flex flex-col gap-2">
        {SERVERS.map((s) => {
          const isActive = activeHost === s.name;
          return (
            <button
              key={s.name}
              type="button"
              aria-pressed={isActive}
              onClick={() => onSelectHost(s.name)}
              className={`flex w-full cursor-pointer items-center justify-between gap-3 rounded-md border px-3 py-2.5 text-left transition-colors ${
                isActive
                  ? "border-accent/60 bg-surface"
                  : "border-line bg-well/60 hover:border-line-hover hover:bg-surface/60"
              }`}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <span className="bg-safe h-2 w-2 shrink-0 rounded-full" aria-hidden="true" />
                <span className="min-w-0">
                  <span className="text-ink block truncate font-mono text-[12.5px] font-medium">
                    {s.name}
                  </span>
                  <span className="text-ink-muted mt-0.5 flex items-center gap-2 text-[11px]">
                    <span>{s.os}</span>
                    <span className="font-mono">{s.region}</span>
                  </span>
                </span>
              </span>

              <span className="text-ink-secondary flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums">
                <span>{s.rpm}</span>
                <span className="text-safe">{s.latency}</span>
                <span className="text-ink-muted">{s.cpu}</span>
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
});
