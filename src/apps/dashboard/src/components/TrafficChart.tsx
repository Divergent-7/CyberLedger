import { memo, startTransition, useEffect, useMemo, useRef, useState } from "react";

import type { TrafficPoint } from "@/data/telemetry";

interface TrafficChartProps {
  data: TrafficPoint[];
}

const CHART_HEIGHT = 214;
const PAD_L = 38;
const PAD_R = 12;
const PAD_T = 12;
const PAD_B = 26;
const PLOT_H = CHART_HEIGHT - PAD_T - PAD_B;
const BASE_Y = (PAD_T + PLOT_H).toFixed(1);
const TIP_W = 156;
const Y_TICK_INDICES = [0, 1, 2, 3] as const;

const CHART_DEFS = (
  <defs>
    <linearGradient id="evFill" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stopColor="#7B95B5" stopOpacity="0.16" />
      <stop offset="100%" stopColor="#7B95B5" stopOpacity="0.0" />
    </linearGradient>
    <linearGradient id="thFill" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stopColor="#E06C62" stopOpacity="0.18" />
      <stop offset="100%" stopColor="#E06C62" stopOpacity="0.0" />
    </linearGradient>
  </defs>
);

function smoothPath(pts: { x: number; y: number }[]): string {
  if (pts.length < 2) return "";
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i];
    const p1 = pts[i + 1];
    const cx = ((p0.x + p1.x) / 2).toFixed(1);
    d += ` C ${cx} ${p0.y.toFixed(1)}, ${cx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  }
  return d;
}

export const TrafficChart = memo(function TrafficChart({ data }: TrafficChartProps) {
  const stageRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [width, setWidth] = useState(560);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const sync = () => {
      const next = Math.max(el.clientWidth || 560, 280);
      startTransition(() => {
        setWidth((prev) => (prev === next ? prev : next));
      });
    };
    sync();
    const ro = new ResizeObserver(sync);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const geometry = useMemo(() => {
    const plotW = width - PAD_L - PAD_R;

    let peakEvents = 10;
    let peakThreats = 5;
    for (let i = 0; i < data.length; i++) {
      const pt = data[i];
      if (pt.events > peakEvents) peakEvents = pt.events;
      if (pt.threats > peakThreats) peakThreats = pt.threats;
    }

    const maxEv = peakEvents * 1.12;
    const maxTh = peakThreats * 1.18;
    const stepX = data.length > 1 ? plotW / (data.length - 1) : plotW;

    const evPts: { x: number; y: number }[] = [];
    const thPts: { x: number; y: number }[] = [];
    for (let i = 0; i < data.length; i++) {
      const x = PAD_L + i * stepX;
      evPts.push({ x, y: PAD_T + PLOT_H - (data[i].events / maxEv) * PLOT_H });
      thPts.push({ x, y: PAD_T + PLOT_H - (data[i].threats / maxTh) * PLOT_H });
    }

    const evLine = smoothPath(evPts);
    const thLine = smoothPath(thPts);
    const evArea =
      evPts.length > 1
        ? `${evLine} L ${evPts[evPts.length - 1].x.toFixed(1)} ${BASE_Y} L ${evPts[0].x.toFixed(1)} ${BASE_Y} Z`
        : "";
    const thArea =
      thPts.length > 1
        ? `${thLine} L ${thPts[thPts.length - 1].x.toFixed(1)} ${BASE_Y} L ${thPts[0].x.toFixed(1)} ${BASE_Y} Z`
        : "";

    const yTicks = Y_TICK_INDICES.map((i) => {
      const frac = i / 3;
      const y = PAD_T + PLOT_H * (1 - frac);
      const val = Math.round(maxEv * frac);
      return {
        key: i,
        y: y.toFixed(1),
        labelY: (y + 3.5).toFixed(1),
        label: val >= 1000 ? `${Math.round(val / 1000)}k` : String(val),
      };
    });

    const labelEvery = width < 440 && data.length > 7 ? 2 : 1;
    const xTicks: { key: string; x: string; label: string }[] = [];
    for (let i = 0; i < data.length; i++) {
      if (i % labelEvery !== 0 && i !== data.length - 1) continue;
      xTicks.push({
        key: data[i].t,
        x: (PAD_L + i * stepX).toFixed(1),
        label: data[i].t,
      });
    }

    return { plotW, stepX, evPts, thPts, evLine, thLine, evArea, thArea, yTicks, xTicks };
  }, [data, width]);

  const handlePointerMove = (clientX: number) => {
    const svg = svgRef.current;
    if (!svg || data.length === 0) return;
    const rect = svg.getBoundingClientRect();
    const relX = ((clientX - rect.left) / rect.width) * width;
    const rawIdx = Math.round((relX - PAD_L) / geometry.stepX);
    const nextIdx = Math.max(0, Math.min(data.length - 1, rawIdx));
    setHoverIdx((prev) => (prev === nextIdx ? prev : nextIdx));
  };

  const hovered = hoverIdx !== null ? data[hoverIdx] : null;
  const hoveredEv = hoverIdx !== null ? geometry.evPts[hoverIdx] : null;
  const hoveredTh = hoverIdx !== null ? geometry.thPts[hoverIdx] : null;

  const tipLeft = hoveredEv
    ? hoveredEv.x > width - TIP_W - 24
      ? Math.max(8, hoveredEv.x - TIP_W - 14)
      : Math.min(width - TIP_W - 8, hoveredEv.x + 14)
    : 0;

  return (
    <div ref={stageRef} className="relative h-[214px] w-full select-none">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${CHART_HEIGHT}`}
        className="block h-full w-full overflow-visible"
        role="img"
        aria-label="Traffic and threat velocity over time"
      >
        {CHART_DEFS}

        <g>
          {geometry.yTicks.map((tick) => (
            <g key={tick.key}>
              <line
                x1={PAD_L}
                y1={tick.y}
                x2={width - PAD_R}
                y2={tick.y}
                stroke="#26241E"
                strokeWidth="1"
              />
              <text
                x={PAD_L - 8}
                y={tick.labelY}
                textAnchor="end"
                fill="#6D6B65"
                fontFamily="Geist Mono, monospace"
                fontSize="10.5"
              >
                {tick.label}
              </text>
            </g>
          ))}
        </g>

        <g>
          {geometry.xTicks.map((tick) => (
            <text
              key={tick.key}
              x={tick.x}
              y={CHART_HEIGHT - 6}
              textAnchor="middle"
              fill="#6D6B65"
              fontFamily="Geist Mono, monospace"
              fontSize="10.5"
            >
              {tick.label}
            </text>
          ))}
        </g>

        {geometry.evArea ? <path d={geometry.evArea} fill="url(#evFill)" /> : null}
        {geometry.thArea ? <path d={geometry.thArea} fill="url(#thFill)" /> : null}
        {geometry.evLine ? (
          <path
            d={geometry.evLine}
            fill="none"
            stroke="#7B95B5"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        ) : null}
        {geometry.thLine ? (
          <path
            d={geometry.thLine}
            fill="none"
            stroke="#E06C62"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        ) : null}

        {hoveredEv && hoveredTh ? (
          <>
            <line
              x1={hoveredEv.x.toFixed(1)}
              y1={PAD_T}
              x2={hoveredEv.x.toFixed(1)}
              y2={PAD_T + PLOT_H}
              stroke="#4A463C"
              strokeWidth="1"
              strokeDasharray="2 3"
            />
            <circle
              cx={hoveredEv.x.toFixed(1)}
              cy={hoveredEv.y.toFixed(1)}
              r="3.5"
              fill="#14120B"
              stroke="#7B95B5"
              strokeWidth="1.75"
            />
            <circle
              cx={hoveredTh.x.toFixed(1)}
              cy={hoveredTh.y.toFixed(1)}
              r="3.5"
              fill="#14120B"
              stroke="#E06C62"
              strokeWidth="1.75"
            />
          </>
        ) : null}

        <rect
          x={PAD_L}
          y={PAD_T}
          width={Math.max(geometry.plotW, 1)}
          height={Math.max(PLOT_H, 1)}
          fill="transparent"
          className="cursor-crosshair"
          onPointerMove={(e) => handlePointerMove(e.clientX)}
          onPointerLeave={() => setHoverIdx(null)}
        />
      </svg>

      {hovered ? (
        <div
          style={{ left: `${tipLeft}px` }}
          className="border-line-strong bg-surface/95 pointer-events-none absolute top-2 z-10 w-[156px] rounded-md border px-2.5 py-2 text-[11.5px] shadow-lg backdrop-blur-xs"
        >
          <div className="text-ink-muted mb-1 font-mono text-[10.5px]">{hovered.t}</div>
          <div className="flex items-center justify-between gap-2 py-0.5">
            <span className="text-ink-secondary inline-flex items-center gap-1.5">
              <i className="bg-baseline inline-block h-1.5 w-1.5 rounded-full" />
              Events
            </span>
            <span className="text-ink font-mono font-medium tabular-nums">
              {hovered.events.toLocaleString()}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 py-0.5">
            <span className="text-ink-secondary inline-flex items-center gap-1.5">
              <i className="bg-danger inline-block h-1.5 w-1.5 rounded-full" />
              Threats
            </span>
            <span className="text-ink font-mono font-medium tabular-nums">
              {hovered.threats.toLocaleString()}
            </span>
          </div>
        </div>
      ) : null}
    </div>
  );
});
