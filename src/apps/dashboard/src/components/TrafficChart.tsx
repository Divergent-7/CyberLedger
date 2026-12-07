import { memo } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { TrafficPoint } from "@/lib/types";

interface TrafficChartProps {
  data: TrafficPoint[];
}

function formatYAxisTick(value: number): string {
  if (value >= 1000) {
    return `${Math.round(value / 1000)}k`;
  }
  return String(Math.round(value));
}

interface ChartTooltipProps {
  active?: boolean;
  label?: string;
  payload?: readonly {
    dataKey?: string;
    value?: number;
  }[];
}

function TrafficTooltip({ active, label, payload }: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const eventsVal = payload.find((item) => item.dataKey === "events")?.value ?? 0;
  const threatsVal = payload.find((item) => item.dataKey === "threats")?.value ?? 0;

  return (
    <div className="border-line-strong bg-surface/95 w-[156px] rounded-md border px-2.5 py-2 text-[11.5px] shadow-lg backdrop-blur-xs">
      <div className="text-ink-muted mb-1 font-mono text-[10.5px]">{label}</div>
      <div className="flex items-center justify-between gap-2 py-0.5">
        <span className="text-ink-secondary inline-flex items-center gap-1.5">
          <i className="bg-baseline inline-block h-1.5 w-1.5 rounded-full" />
          Events
        </span>
        <span className="text-ink font-mono font-medium tabular-nums">
          {Number(eventsVal).toLocaleString()}
        </span>
      </div>
      <div className="flex items-center justify-between gap-2 py-0.5">
        <span className="text-ink-secondary inline-flex items-center gap-1.5">
          <i className="bg-danger inline-block h-1.5 w-1.5 rounded-full" />
          Threats
        </span>
        <span className="text-ink font-mono font-medium tabular-nums">
          {Number(threatsVal).toLocaleString()}
        </span>
      </div>
    </div>
  );
}

export const TrafficChart = memo(function TrafficChart({ data }: TrafficChartProps) {
  return (
    <div
      className="h-[214px] w-full select-none"
      role="img"
      aria-label="Traffic and threat velocity over time"
    >
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 12, left: -12, bottom: 2 }}>
          <defs>
            <linearGradient id="evFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#7B95B5" stopOpacity={0.18} />
              <stop offset="100%" stopColor="#7B95B5" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="thFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#E06C62" stopOpacity={0.22} />
              <stop offset="100%" stopColor="#E06C62" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#26241E" strokeDasharray="0" vertical={false} />
          <XAxis
            dataKey="t"
            tick={{ fill: "#6D6B65", fontSize: 10.5, fontFamily: "Geist Mono, monospace" }}
            axisLine={false}
            tickLine={false}
            minTickGap={20}
          />
          <YAxis
            yAxisId="events"
            tickFormatter={formatYAxisTick}
            tick={{ fill: "#6D6B65", fontSize: 10.5, fontFamily: "Geist Mono, monospace" }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
            width={44}
          />
          <YAxis yAxisId="threats" orientation="right" hide allowDecimals={false} />
          <Tooltip
            content={<TrafficTooltip />}
            cursor={{ stroke: "#4A463C", strokeWidth: 1, strokeDasharray: "2 3" }}
          />
          <Area
            yAxisId="events"
            type="monotone"
            dataKey="events"
            stroke="#7B95B5"
            strokeWidth={1.6}
            fill="url(#evFill)"
            isAnimationActive={false}
            activeDot={{ r: 3.5, fill: "#14120B", stroke: "#7B95B5", strokeWidth: 1.75 }}
          />
          <Area
            yAxisId="threats"
            type="monotone"
            dataKey="threats"
            stroke="#E06C62"
            strokeWidth={1.6}
            fill="url(#thFill)"
            isAnimationActive={false}
            activeDot={{ r: 3.5, fill: "#14120B", stroke: "#E06C62", strokeWidth: 1.75 }}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
});
