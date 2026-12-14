// Small SVG charts (donut and area), drawn by hand to keep the dependency
// list short.
import {useEffect, useId, useRef, useState, type RefObject} from "react";

export const CHART_COLORS = ["var(--chart-cyan,#36b5d4)", "var(--chart-purple,#797dd0)", "var(--chart-amber,#d1a462)", "var(--chart-slate,#607c96)"];

export type Slice = {name: string; value: number};

/** Ring of slices with the total in the middle and a legend beside it. */
export function Donut({data, center, label}: {data: Slice[]; center: string; label: string}) {
  const total = data.reduce((n, d) => n + d.value, 0);
  const [hover, setHover] = useState<number | null>(null);
  const r = 58;
  const circumference = 2 * Math.PI * r;
  const gap = data.filter(d => d.value > 0).length > 1 ? 4 : 0;
  let offset = 0;
  return (
    <div className="donut-wrap">
      <div className="donut">
        <svg width="100%" height={150} viewBox="0 0 150 150" role="img" aria-label={data.map(d => `${d.name} ${d.value}`).join(", ") || "자료 없음"}>
          <circle cx={75} cy={75} r={r} fill="none" stroke="var(--chart-grid,#2c3644)" strokeWidth={16} />
          {total > 0 && data.map((d, i) => {
            const length = (d.value / total) * circumference;
            const dash = Math.max(0, length - gap);
            const el = d.value > 0 && (
              <circle
                key={d.name}
                cx={75}
                cy={75}
                r={r}
                fill="none"
                stroke={CHART_COLORS[i % CHART_COLORS.length]}
                strokeWidth={hover === i ? 19 : 16}
                strokeDasharray={`${dash} ${circumference - dash}`}
                strokeDashoffset={-offset}
                transform="rotate(-90 75 75)"
                onMouseEnter={() => setHover(i)}
                onMouseLeave={() => setHover(null)}
              >
                <title>{`${d.name}: ${d.value}`}</title>
              </circle>
            );
            offset += length;
            return el;
          })}
        </svg>
        <div className="donut-center"><strong>{center}</strong><span>{label}</span></div>
      </div>
      <div className="chart-legend">
        {data.map((d, i) => <div key={d.name}><i style={{background: CHART_COLORS[i % CHART_COLORS.length]}} /><span>{d.name}</span><b>{d.value}</b></div>)}
      </div>
    </div>
  );
}

/** The box's own width, so a chart draws at it and text and dots keep their shape. */
function useBoxWidth(): [RefObject<HTMLDivElement | null>, number] {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(560);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const fit = () => setWidth(Math.max(240, Math.round(el.clientWidth)));
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [box, width];
}

export type TrendPoint = {label: string; value: number; title?: string};

/** values: null where a point has no value; the line breaks there. */
export type Series = {name: string; color: string; values: (number | null)[]};
const valueText = (v: number | null, unit: string) => (v === null ? "—" : `${v.toLocaleString()}${unit}`);
/** The line through the points that have a value, broken where one has none. */
const linePath = (values: (number | null)[], x: (i: number) => number, y: (v: number) => number) => {
  let pen = false;
  return values.map((v, i) => {
    if (v === null) { pen = false; return ""; }
    const d = `${pen ? "L" : "M"} ${x(i)} ${y(v)}`;
    pen = true;
    return d;
  }).filter(Boolean).join(" ");
};

/**
 * Several series over the same points as lines from zero, oldest first, with a
 * legend; hovering a point shows every series' value there.
 */
export function LineTrend({labels, titles, series, height = 200, unit = "개", onPick}: {labels: string[]; titles?: string[]; series: Series[]; height?: number; unit?: string; onPick?: (i: number) => void}) {
  const [hover, setHover] = useState<number | null>(null);
  const [box, width] = useBoxWidth();
  const left = 40;
  const right = 14;
  const top = 14;
  const bottom = 26;
  const n = labels.length;
  const max = Math.max(1, ...series.flatMap(s => s.values.filter((v): v is number => v !== null)));
  const step = max <= 10 ? 5 : 10 ** Math.floor(Math.log10(max)) / 2;
  const hi = Math.ceil((max * 1.1) / step) * step;
  const x = (i: number) => left + (n > 1 ? (i / (n - 1)) * (width - left - right) : (width - left - right) / 2);
  const y = (v: number) => top + (1 - v / hi) * (height - top - bottom);
  const ticks = [0, hi / 2, hi];
  const every = Math.max(1, Math.ceil(n / 6));
  const slot = (width - left - right) / Math.max(2, n);
  return (
    <div className="ks-trend" ref={box}>
      <div className="ks-trend-legend">
        {series.map(s => <span key={s.name}><i style={{background: s.color}} />{s.name}</span>)}
      </div>
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={labels.map((l, i) => `${l}: ${series.map(s => `${s.name} ${valueText(s.values[i], unit)}`).join(", ")}`).join("; ")} onMouseLeave={() => setHover(null)}>
        {ticks.map(t => (
          <g key={t}>
            <line x1={left} x2={width - right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" />
            <text x={left - 8} y={y(t) + 4} textAnchor="end" fontSize={12} fill="var(--k-ink-3)">{Math.round(t).toLocaleString()}</text>
          </g>
        ))}
        {labels.map((l, i) => i % every === 0 && <text key={i} x={x(i)} y={height - 6} textAnchor={n === 1 ? "middle" : i === 0 ? "start" : i === n - 1 ? "end" : "middle"} fontSize={12} fill="var(--k-ink-3)">{l}</text>)}
        {hover !== null && <line x1={x(hover)} x2={x(hover)} y1={top} y2={height - bottom} stroke="var(--k-line-strong)" />}
        {series.map(s => (
          <g key={s.name}>
            <path d={linePath(s.values, x, y)} fill="none" stroke={s.color} strokeWidth={2.5} strokeLinejoin="round" />
            {s.values.map((v, i) => v !== null && <circle key={i} cx={x(i)} cy={y(v)} r={hover === i ? 5 : 3} fill={s.color} />)}
          </g>
        ))}
        {labels.map((_, i) => (
          <rect key={i} x={x(i) - slot / 2} y={top} width={slot} height={height - top - bottom} fill="transparent" style={onPick ? {cursor: "pointer"} : undefined} onMouseEnter={() => setHover(i)} onClick={onPick ? () => onPick(i) : undefined} />
        ))}
      </svg>
      {hover !== null && (
        <div className="ks-trend-tip">
          <span>{titles?.[hover] ?? labels[hover]}</span>
          {series.map(s => <b key={s.name}><i style={{background: s.color}} />{s.name} {valueText(s.values[hover], unit)}</b>)}
        </div>
      )}
    </div>
  );
}

/** Area chart of one series over time, oldest first. */
export function AreaTrend({points, height = 220, unit = "개"}: {points: TrendPoint[]; height?: number; unit?: string}) {
  const id = useId().replaceAll(":", "");
  const [hover, setHover] = useState<number | null>(null);
  const [box, width] = useBoxWidth();
  const left = 44;
  const right = 14;
  const top = 20;
  const bottom = 28;
  const max = Math.max(1, ...points.map(p => p.value));
  const min = Math.min(...points.map(p => p.value));
  const lo = Math.max(0, Math.floor((min - (max - min) * 0.2) / 10) * 10);
  const hi = Math.ceil((max + (max - lo) * 0.1) / 10) * 10 || 10;
  const x = (i: number) => left + (points.length > 1 ? (i / (points.length - 1)) * (width - left - right) : (width - left - right) / 2);
  const y = (v: number) => top + (1 - (v - lo) / (hi - lo || 1)) * (height - top - bottom);
  const line = points.map((p, i) => `${i ? "L" : "M"} ${x(i)} ${y(p.value)}`).join(" ");
  const area = `${line} L ${x(points.length - 1)} ${height - bottom} L ${x(0)} ${height - bottom} Z`;
  const ticks = [lo, Math.round((lo + hi) / 2), hi];
  const every = Math.max(1, Math.ceil(points.length / 6));
  const shown = hover === null ? null : points[hover];
  return (
    <div className="ks-trend" ref={box}>
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={points.map(p => `${p.label} ${p.value}${unit}`).join(", ")} onMouseLeave={() => setHover(null)}>
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--chart-cyan,#42a6d3)" stopOpacity={0.22} />
            <stop offset="100%" stopColor="var(--chart-cyan,#42a6d3)" stopOpacity={0} />
          </linearGradient>
        </defs>
        {ticks.map(t => (
          <g key={t}>
            <line x1={left} x2={width - right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid,#2c3644)" />
            <text x={left - 8} y={y(t) + 4} textAnchor="end" fontSize={12} fill="var(--graph-muted,#9aa9bc)">{t.toLocaleString()}</text>
          </g>
        ))}
        {points.map((p, i) => i % every === 0 && <text key={i} x={x(i)} y={height - 8} textAnchor={i === 0 ? "start" : i === points.length - 1 ? "end" : "middle"} fontSize={12} fill="var(--graph-muted,#9aa9bc)">{p.label}</text>)}
        <path d={area} fill={`url(#${id})`} />
        <path d={line} fill="none" stroke="var(--chart-cyan,#42a6d3)" strokeWidth={2.5} />
        {points.map((p, i) => (
          <g key={i} onMouseEnter={() => setHover(i)}>
            <rect x={x(i) - (width - left - right) / Math.max(2, points.length) / 2} y={top} width={(width - left - right) / Math.max(2, points.length)} height={height - top - bottom} fill="transparent" />
            <circle cx={x(i)} cy={y(p.value)} r={hover === i ? 5 : 3} fill="var(--chart-cyan,#42a6d3)" />
          </g>
        ))}
      </svg>
      {shown && <div className="ks-trend-tip"><b>{shown.value.toLocaleString()}{unit}</b><span>{shown.title ?? shown.label}</span></div>}
    </div>
  );
}
