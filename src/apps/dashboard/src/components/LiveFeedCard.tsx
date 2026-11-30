import { memo } from "react";

import type { FeedRow, FeedTone, TabId } from "@/data/telemetry";

interface LiveFeedCardProps {
  tab: TabId;
  host: string;
  feedPaused: boolean;
  feedRows: FeedRow[];
  onTogglePause: () => void;
}

const FEED_TAG_CLASS: Record<FeedTone, string> = {
  bad: "bg-danger/15 text-danger",
  warn: "bg-warn/15 text-warn",
  block: "bg-accent/15 text-accent",
  ok: "bg-safe/12 text-safe",
};

export const LiveFeedCard = memo(function LiveFeedCard({
  tab,
  host,
  feedPaused,
  feedRows,
  onTogglePause,
}: LiveFeedCardProps) {
  return (
    <div className="border-line bg-panel flex flex-col rounded-lg border p-4 sm:p-5">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Live event stream
          </h2>
          <span className="border-line bg-well text-ink-muted rounded border px-1.5 py-0.5 font-mono text-[10.5px]">
            {host === "all" ? "All hosts" : host}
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
            {feedPaused ? "Paused" : "Live"}
          </span>
        </div>

        <button
          type="button"
          onClick={onTogglePause}
          className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink h-7 cursor-pointer rounded border px-2.5 text-[11.5px] font-medium transition-colors"
        >
          {feedPaused ? "Resume" : "Pause"}
        </button>
      </div>

      <div
        role="log"
        aria-live="off"
        aria-label="Live security event stream"
        className={`border-line bg-well flex flex-col gap-1 overflow-y-auto rounded-md border p-2 font-mono text-[11.5px] ${
          tab === "feed" ? "max-h-[520px]" : "max-h-[268px]"
        }`}
      >
        {feedRows.map((row) => (
          <div
            key={row.id}
            className={`hover:bg-panel/80 grid grid-cols-[58px_102px_minmax(0,1fr)_auto] items-center gap-2 rounded px-2 py-1.5 ${
              row.isNew ? "animate-feed-in bg-panel/60" : ""
            }`}
          >
            <span className="text-ink-muted text-[10.5px] tabular-nums">{row.ts}</span>
            <span className="text-ink-secondary truncate text-[11px]">{row.ip}</span>
            <span className="text-ink-soft truncate" title={row.msg}>
              {row.msg}
            </span>
            <span
              className={`rounded px-1.5 py-0.5 text-[10px] leading-none whitespace-nowrap ${FEED_TAG_CLASS[row.cls]}`}
            >
              {row.tag}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
});
