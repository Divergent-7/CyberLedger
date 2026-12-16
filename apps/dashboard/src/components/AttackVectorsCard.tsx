import { memo } from "react";

import type { AttackVector } from "@/lib/types";

interface AttackVectorsCardProps {
  vectors: AttackVector[];
  maxCount: number;
  totalHits: number;
  activeQueryLower: string;
  onToggleFilter: (mitre: string) => void;
}

export const AttackVectorsCard = memo(function AttackVectorsCard({
  vectors,
  maxCount,
  totalHits,
  activeQueryLower,
  onToggleFilter,
}: AttackVectorsCardProps) {
  return (
    <div className="border-line bg-panel flex flex-col justify-between rounded-lg border p-4 sm:p-5">
      <div>
        <div className="mb-3 flex items-start justify-between gap-2">
          <div>
            <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
              Top attack vectors
            </h2>
            <p className="text-ink-muted mt-0.5 text-[12px]">
              MITRE ATT&amp;CK classified activity
            </p>
          </div>
          <span className="text-ink-muted font-mono text-[11px]">
            {totalHits.toLocaleString()} hits
          </span>
        </div>

        {vectors.length === 0 ? (
          <div className="border-line bg-well/60 text-ink-muted rounded-md border px-3 py-8 text-center text-[12px]">
            No MITRE ATT&amp;CK techniques recorded yet. Correlated incidents will populate this
            breakdown automatically.
          </div>
        ) : (
          <div className="flex flex-col gap-2.5">
            {vectors.map((v) => {
              const pct = Math.max(6, Math.round((v.count / Math.max(1, maxCount)) * 100));
              const isFiltered =
                activeQueryLower.length > 0 && activeQueryLower === v.mitre.toLowerCase();
              return (
                <button
                  key={v.mitre}
                  type="button"
                  title={`Filter incidents by ${v.mitre}`}
                  onClick={() => onToggleFilter(v.mitre)}
                  className={`group flex w-full cursor-pointer flex-col gap-1.5 rounded-md border px-2.5 py-2 text-left transition-colors ${
                    isFiltered
                      ? "border-accent/60 bg-surface"
                      : "hover:border-line hover:bg-surface/60 border-transparent"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[12.5px]">
                    <span className="flex min-w-0 items-center gap-2">
                      <span className="text-ink truncate font-medium">{v.name}</span>
                      <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10px]">
                        {v.mitre}
                      </span>
                    </span>
                    <span className="text-ink-secondary font-mono text-[12px] tabular-nums">
                      {v.count.toLocaleString()}
                    </span>
                  </div>
                  <div className="bg-well h-1.5 w-full overflow-hidden rounded-full">
                    <div
                      style={{ width: `${pct}%`, backgroundColor: v.color }}
                      className="h-full rounded-full transition-all duration-200"
                    />
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="border-line text-ink-muted mt-4 flex items-center justify-between border-t pt-3 text-[11.5px]">
        <span>
          Sources: <strong className="text-ink-soft font-medium">UFW, Auth, Nginx, App</strong>
        </span>
        <span className="font-mono">MITRE v15</span>
      </div>
    </div>
  );
});
