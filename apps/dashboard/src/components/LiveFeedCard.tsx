import { useVirtualizer } from "@tanstack/react-virtual";
import { memo, useRef } from "react";

import type { FeedRow, FeedTone, LogSourceLayer, TabId } from "@/lib/types";

interface LiveFeedCardProps {
  tab: TabId;
  hostLabel: string;
  layerFilter: LogSourceLayer | "all";
  onLayerFilterChange: (layer: LogSourceLayer | "all") => void;
  feedPaused: boolean;
  feedRows: FeedRow[];
  totalLogs: number;
  loading: boolean;
  onTogglePause: () => void;
  onRefresh: () => void;
}

const LAYER_OPTIONS: readonly { id: LogSourceLayer | "all"; label: string }[] = [
  { id: "all", label: "All layers" },
  { id: "firewall", label: "Firewall" },
  { id: "nginx", label: "Nginx" },
  { id: "linux_auth", label: "OS Auth" },
  { id: "custom_app", label: "App" },
];

const FEED_TAG_CLASS: Record<FeedTone, string> = {
  bad: "bg-danger/15 text-danger",
  warn: "bg-warn/15 text-warn",
  block: "bg-accent/15 text-accent",
  ok: "bg-safe/12 text-safe",
};

export const LiveFeedCard = memo(function LiveFeedCard({
  tab,
  hostLabel,
  layerFilter,
  onLayerFilterChange,
  feedPaused,
  feedRows,
  totalLogs,
  loading,
  onTogglePause,
  onRefresh,
}: LiveFeedCardProps) {
  const scrollParentRef = useRef<HTMLDivElement>(null);

  const rowVirtualizer = useVirtualizer({
    count: feedRows.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => 30,
    overscan: 8,
  });

  const virtualItems = rowVirtualizer.getVirtualItems();

  return (
    <div className="border-line bg-panel flex flex-col rounded-lg border p-4 sm:p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            {tab === "feed" ? "Forensic event stream" : "Live event stream"}
          </h2>
          <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
            {hostLabel}
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-[10.5px] ${
              feedPaused ? "bg-well text-ink-muted" : "bg-safe/12 text-safe"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                feedPaused ? "bg-ink-muted" : "bg-safe animate-pulse"
              }`}
              aria-hidden="true"
            />
            {feedPaused ? "Paused" : `${totalLogs.toLocaleString()} logs`}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors disabled:opacity-50"
          >
            {loading ? "Syncing..." : "Refresh"}
          </button>
          <button
            type="button"
            onClick={onTogglePause}
            className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors"
          >
            {feedPaused ? "Resume" : "Pause"}
          </button>
        </div>
      </div>

      <div className="mb-2.5 flex flex-wrap items-center gap-1.5">
        {LAYER_OPTIONS.map((layer) => {
          const active = layerFilter === layer.id;
          return (
            <button
              key={layer.id}
              type="button"
              onClick={() => onLayerFilterChange(layer.id)}
              className={`h-6 cursor-pointer rounded border px-2 font-mono text-[10.5px] transition-colors ${
                active
                  ? "border-accent/60 bg-surface text-ink"
                  : "border-line bg-well text-ink-muted hover:text-ink-secondary"
              }`}
            >
              {layer.label}
            </button>
          );
        })}
      </div>

      <div
        ref={scrollParentRef}
        role="log"
        aria-live="off"
        aria-label="Live security event stream"
        className={`border-line bg-well overflow-y-auto rounded-md border p-2 font-mono text-[11.5px] ${
          tab === "feed" ? "h-[560px]" : "h-[280px]"
        }`}
      >
        {feedRows.length === 0 ? (
          <div className="text-ink-muted px-3 py-8 text-center font-sans text-[12px]">
            {loading
              ? "Loading forensic logs..."
              : "No normalized logs found for the current filter and time range."}
          </div>
        ) : (
          <div
            style={{
              height: `${rowVirtualizer.getTotalSize()}px`,
              width: "100%",
              position: "relative",
            }}
          >
            {virtualItems.map((virtualRow) => {
              const row = feedRows[virtualRow.index];
              if (!row) return null;
              return (
                <div
                  key={row.id}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: `${virtualRow.size}px`,
                    transform: `translateY(${virtualRow.start}px)`,
                  }}
                  className={`hover:bg-panel/80 grid grid-cols-[58px_108px_minmax(0,1fr)_auto] items-center gap-2 rounded px-2 py-1 ${
                    row.isNew ? "animate-feed-in bg-panel/60" : ""
                  }`}
                >
                  <span className="text-ink-muted text-[10.5px] tabular-nums">{row.ts}</span>
                  <span className="text-ink-secondary truncate text-[11px]" title={row.ip}>
                    {row.ip}
                  </span>
                  <span className="text-ink-soft truncate" title={row.msg}>
                    {row.msg}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] leading-none whitespace-nowrap ${FEED_TAG_CLASS[row.cls]}`}
                  >
                    {row.tag}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
});
