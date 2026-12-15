// Small SVG charts (donut and area), drawn by hand to keep the dependency
// list short.
import {useEffect, useId, useLayoutEffect, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode, type RefObject} from "react";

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
  // as many axis labels as fit side by side at 12px (about 7px a character), never more than six
  const labelRoom = Math.max(0, ...labels.map(l => l.length)) * 7 + 14;
  const every = Math.max(1, Math.ceil(n / 6), Math.ceil((n * labelRoom) / Math.max(1, width - left - right)));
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

/** A bar series: undefined where its column has no record (no bar is drawn, the tip says so). */
export type BarSeries = {name: string; color: string; values: (number | undefined)[]};
const barText = (v: number | undefined, unit: string) => (v === undefined ? "기록 없음" : `${v.toLocaleString()}${unit}`);
/** A bar from the baseline up to y, its top corners rounded. */
const barPath = (x: number, w: number, y: number, base: number) => {
  const r = Math.min(3, w / 2, base - y);
  return `M ${x} ${base} V ${y + r} Q ${x} ${y} ${x + r} ${y} H ${x + w - r} Q ${x + w} ${y} ${x + w} ${y + r} V ${base} Z`;
};

/**
 * Grouped bars, one group per column (oldest first), one bar per series; hovering a group shows
 * every series' value there, beside the pointer. picked: the columns marked as chosen; onPick: a click on a group.
 * Too many groups for the box and the chart scrolls sideways instead of thinning the bars away.
 * gutter: the room left of the first group and right of the last; below: drawn under the bars in the
 * same scroll, given the groups' layout, so a table can put one column under each group.
 * visible: show that many groups at a time in a window the hand drags sideways (the gutters stay put,
 * the latest groups show first); onView tells which group is first in it. A drag picks nothing.
 */
export type BarsLayout = {width: number; left: number; right: number; slot: number};
export function GroupedBars({columns, series, picked = [], onPick, height = 240, unit = "개", gutter = {left: 40, right: 12}, below, visible, onView}: {columns: {id?: string; label: string; title?: string}[]; series: BarSeries[]; picked?: number[]; onPick?: (i: number) => void; height?: number; unit?: string; gutter?: {left: number; right: number}; below?: (layout: BarsLayout) => ReactNode; visible?: number; onView?: (start: number) => void}) {
  const [hover, setHover] = useState<number | null>(null);
  const [dragging, setDragging] = useState(false);
  // set once a press moved far enough to be a drag; the click that ends it is then ignored
  const dragged = useRef(false);
  const scroller = useRef<HTMLDivElement>(null);
  // where the pointer is in the chart's box; the tip sits beside it, on its left past the middle
  const [pointer, setPointer] = useState<{x: number; y: number} | null>(null);
  const [box, boxWidth] = useBoxWidth();
  const {left, right} = gutter;
  const top = 14;
  // with a table below, its header names the groups: no labels under the bars
  const bottom = below ? 4 : 26;
  const n = columns.length;
  const k = Math.max(1, series.length);
  const minSlot = k * 7 + 16;
  const windowed = visible !== undefined && n > visible;
  const slot = windowed
    ? Math.max(minSlot, (boxWidth - left - right) / visible)
    : (Math.max(boxWidth, left + right + n * minSlot) - left - right) / Math.max(1, n);
  const width = left + right + n * slot;
  const bar = Math.max(3, Math.min(22, (slot - 14 - (k - 1) * 2) / k));
  const groupWidth = k * bar + (k - 1) * 2;
  const max = Math.max(1, ...series.flatMap(s => s.values.filter((v): v is number => v !== undefined)));
  const step = max <= 10 ? 5 : 10 ** Math.floor(Math.log10(max)) / 2;
  const hi = Math.ceil((max * 1.1) / step) * step;
  const base = height - bottom;
  const y = (v: number) => top + (1 - v / hi) * (base - top);
  const ticks = [0, hi / 4, hi / 2, (hi * 3) / 4, hi].filter(t => Number.isInteger(t));
  const every = Math.max(1, Math.ceil((n * 64) / (width - left - right)));
  const x0 = (i: number) => left + i * slot;
  // the first group in the window; a new set of columns opens on the latest ones
  const first = useRef(0);
  const columnsKey = `${n}:${columns[0]?.id ?? columns[0]?.label}:${columns[n - 1]?.id ?? columns[n - 1]?.label}`;
  const shownKey = useRef("");
  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el || !windowed || !boxWidth) return;
    if (shownKey.current !== columnsKey) { shownKey.current = columnsKey; first.current = n - visible; }
    el.scrollLeft = first.current * slot;
    onView?.(first.current);
  }, [columnsKey, slot, windowed, boxWidth]); // eslint-disable-line react-hooks/exhaustive-deps
  const onScroll = () => {
    const el = scroller.current;
    if (!el || !windowed) return;
    const at = Math.max(0, Math.min(n - visible, Math.round(el.scrollLeft / slot)));
    if (at !== first.current) { first.current = at; onView?.(at); }
  };
  const startDrag = (ev: ReactPointerEvent) => {
    const el = scroller.current;
    if (!el || !windowed || ev.button !== 0 || (ev.target as Element).closest("a, button, input, select")) return;
    const from = ev.clientX;
    const at = el.scrollLeft;
    dragged.current = false;
    const move = (e: PointerEvent) => {
      const dx = e.clientX - from;
      if (!dragged.current && Math.abs(dx) < 5) return;
      if (!dragged.current) { dragged.current = true; setDragging(true); setHover(null); }
      el.scrollLeft = at - dx;
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      // the window stays where the hand left it
      if (dragged.current) setDragging(false);
      setTimeout(() => { dragged.current = false; }, 0);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };
  const axis = (
    <svg width={left} height={height} aria-hidden="true">
      {ticks.map(t => <text key={t} x={left - 8} y={y(t) + 4} textAnchor="end" fontSize={12} fill="var(--k-ink-3)">{t.toLocaleString()}</text>)}
    </svg>
  );
  return (
    <div className="ks-trend ks-bars" ref={box}>
      <div className="ks-trend-legend">
        {series.map(s => <span key={s.name}><i style={{background: s.color}} />{s.name}</span>)}
      </div>
      <div ref={scroller} className={windowed ? (dragging ? "ks-bars-scroll ks-bars-window dragging" : "ks-bars-scroll ks-bars-window") : "ks-bars-scroll"}
        onPointerDown={startDrag} onScroll={onScroll}>
        <div style={{width}}>
          {windowed && (
            <>
              {/* the axis and the right gutter stay put while the groups pass under them */}
              <div className="ks-bars-pin" style={{width: left, height, marginBottom: -height, left: 0}}>{axis}</div>
              <div className="ks-bars-pin" style={{width: right, height, marginBottom: -height, left: Math.max(0, boxWidth - right)}} />
            </>
          )}
          <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" onMouseLeave={() => { setHover(null); setPointer(null); }}
            onMouseMove={ev => { const r = box.current?.getBoundingClientRect(); if (r) setPointer({x: ev.clientX - r.left, y: ev.clientY - r.top}); }}
            aria-label={columns.map((c, i) => `${c.title ?? c.label}: ${series.map(s => `${s.name} ${barText(s.values[i], unit)}`).join(", ")}`).join("; ")}>
            {picked.map(i => <rect key={`p${i}`} x={x0(i) + 2} y={top - 6} width={slot - 4} height={base - top + 6} rx={6} fill="var(--k-accent-soft, rgba(80,140,255,.14))" />)}
            {hover !== null && !picked.includes(hover) && <rect x={x0(hover) + 2} y={top - 6} width={slot - 4} height={base - top + 6} rx={6} fill="var(--k-hover)" />}
            {ticks.map(t => (
              <g key={t}>
                <line x1={left} x2={width - right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" />
                {!windowed && <text x={left - 8} y={y(t) + 4} textAnchor="end" fontSize={12} fill="var(--k-ink-3)">{t.toLocaleString()}</text>}
              </g>
            ))}
            {columns.map((c, i) => {
              const gx = x0(i) + (slot - groupWidth) / 2;
              return (
                <g key={i}>
                  {series.map((s, j) => {
                    const v = s.values[i];
                    return v !== undefined && v > 0 && <path key={s.name} d={barPath(gx + j * (bar + 2), bar, y(v), base)} fill={s.color} />;
                  })}
                  {!below && i % every === 0 && <text x={x0(i) + slot / 2} y={height - 7} textAnchor="middle" fontSize={12} fill={picked.includes(i) ? "var(--k-ink)" : "var(--k-ink-3)"}>{c.label}</text>}
                  <rect x={x0(i)} y={top - 6} width={slot} height={height - top + 6} fill="transparent" style={onPick && !windowed ? {cursor: "pointer"} : undefined}
                    onMouseEnter={() => { if (!dragging) setHover(i); }} onClick={onPick ? () => { if (!dragged.current) onPick(i); } : undefined} />
                </g>
              );
            })}
            <line x1={left} x2={width - right} y1={base} y2={base} stroke="var(--k-line-strong)" />
          </svg>
          {below?.({width, left, right, slot})}
        </div>
      </div>
      {hover !== null && pointer && !dragging && (
        <div className="ks-trend-tip ks-bars-tip" style={{left: pointer.x + (pointer.x > boxWidth / 2 ? -14 : 14), top: Math.max(0, pointer.y - 40),
          transform: pointer.x > boxWidth / 2 ? "translateX(-100%)" : undefined}}>
          <span>{columns[hover].title ?? columns[hover].label}</span>
          {series.map(s => <b key={s.name}><i style={{background: s.color}} />{s.name} {barText(s.values[hover], unit)}</b>)}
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
  const labelRoom = Math.max(0, ...points.map(p => p.label.length)) * 7 + 14;
  const every = Math.max(1, Math.ceil(points.length / 6), Math.ceil((points.length * labelRoom) / Math.max(1, width - left - right)));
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
