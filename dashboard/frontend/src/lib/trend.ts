// The evaluation trend of the operations screen: each succeeded evaluation's
// summary numbers side by side, as the engine and the recommendation counted
// them. Nothing is judged here, and a value an evaluation has no record of
// stays undefined (no bar), never 0.
import {evaluatedAt} from "./period.ts";

export type TrendGroup = "paths" | "checks";
export type TrendUnit = "each" | "day" | "week";

export const TREND_GROUPS: {value: TrendGroup; label: string}[] = [
  {value: "paths", label: "공격 경로"},
  {value: "checks", label: "설정 점검"},
];
export const TREND_UNITS: {value: TrendUnit; label: string}[] = [
  {value: "each", label: "평가마다"},
  {value: "day", label: "하루 단위"},
  {value: "week", label: "주 단위"},
];

/** What the trend reads of an evaluation (the list API's shape). */
export type TrendEvaluation = {
  id: string;
  state: string;
  created_at: string;
  finished_at?: string | null;
  collected_at?: string | null;
  evaluated_at?: string | null;
  cluster_id?: string | null;
  summary?: {
    paths?: {TRUE: number; FALSE: number; UNKNOWN: number};
    paths_by_severity?: Record<string, number>;
    assets?: number;
    checks?: {checks: {pass: number; fail: number; unknown: number}; fail_by_severity: Record<string, number>} | null;
  } | null;
};

/** One bar group (or table column): an evaluation, or the last one of a day or week. */
export type TrendColumn = {id: string; label: string; title: string; at: number};
/** A row: a bar series (color set) or a reference row drawn only in the table. */
export type TrendRow = {key: string; label: string; color?: string; values: (number | undefined)[]};
export type Trend = {columns: TrendColumn[]; bars: TrendRow[]; notes: TrendRow[]};

type Pick = (e: TrendEvaluation) => number | undefined;
type RowDef = {key: string; label: string; color?: string; pick: Pick};

const sev = (k: string): Pick => e => e.summary?.paths_by_severity?.[k];
const failSev = (k: string): Pick => e => (e.summary?.checks ? e.summary.checks.fail_by_severity[k] ?? 0 : undefined);
const assets: RowDef = {key: "assets", label: "자산", pick: e => e.summary?.assets};

/** The bars add up to the problems left: TRUE paths by severity, failing checks by severity. */
const ROWS: Record<TrendGroup, {bars: RowDef[]; notes: RowDef[]}> = {
  paths: {
    bars: [
      {key: "CRITICAL", label: "Critical", color: "var(--k-crit)", pick: sev("CRITICAL")},
      {key: "HIGH", label: "High", color: "var(--k-high)", pick: sev("HIGH")},
      {key: "MEDIUM", label: "Medium", color: "var(--k-med)", pick: sev("MEDIUM")},
      {key: "LOW", label: "Low", color: "var(--k-low)", pick: sev("LOW")},
      {key: "NONE", label: "등급 없음", color: "var(--k-ink-3)", pick: sev("NONE")},
    ],
    notes: [
      {key: "TRUE", label: "성립 합계", pick: e => e.summary?.paths?.TRUE},
      {key: "UNKNOWN", label: "판단 불가 경로", pick: e => e.summary?.paths?.UNKNOWN},
      {key: "ALL", label: "평가한 경로", pick: e => (e.summary?.paths ? e.summary.paths.TRUE + e.summary.paths.FALSE + e.summary.paths.UNKNOWN : undefined)},
      assets,
    ],
  },
  checks: {
    bars: [
      {key: "HIGH", label: "높음", color: "var(--k-crit)", pick: failSev("HIGH")},
      {key: "MEDIUM", label: "중간", color: "var(--k-high)", pick: failSev("MEDIUM")},
      {key: "LOW", label: "낮음", color: "var(--k-med)", pick: failSev("LOW")},
    ],
    notes: [
      {key: "FAIL", label: "취약 합계", pick: e => e.summary?.checks?.checks.fail},
      {key: "UNKNOWN", label: "판단 불가 점검", pick: e => e.summary?.checks?.checks.unknown},
      {key: "PASS", label: "양호 점검", pick: e => e.summary?.checks?.checks.pass},
      assets,
    ],
  },
};

const pad = (n: number) => String(n).padStart(2, "0");
const dayKey = (t: number) => { const d = new Date(t); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
const shortDay = (t: number) => { const d = new Date(t); return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
const clock = (t: number) => { const d = new Date(t); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
/** The Monday (local time) of the week t falls in. */
const weekStart = (t: number) => {
  const d = new Date(t);
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() - ((d.getDay() + 6) % 7));
  return d.getTime();
};

/** The clusters the succeeded evaluations ran on, the latest evaluation's first; "" stands for no cluster recorded. */
export function trendClusters(list: TrendEvaluation[]): string[] {
  const out: string[] = [];
  const done = list.filter(e => e.state === "SUCCEEDED").sort((a, b) => evaluatedAt(b) - evaluatedAt(a));
  for (const e of done) if (!out.includes(e.cluster_id ?? "")) out.push(e.cluster_id ?? "");
  return out;
}

/**
 * The trend of one cluster's succeeded evaluations from start up to end (null: open), oldest first. A day or week
 * takes the values of its last evaluation (an evaluation is a picture of the state then; adding or
 * averaging them means nothing). A label is the date and the time of the evaluation it shows; a week
 * reads by its Monday.
 */
export function buildTrend(list: TrendEvaluation[], opts: {group: TrendGroup; unit: TrendUnit; start: number | null; end: number | null; cluster: string}): Trend {
  const {start, end} = opts;
  const kept = list
    .filter(e => e.state === "SUCCEEDED" && e.summary && (e.cluster_id ?? "") === opts.cluster)
    .filter(e => (start === null || evaluatedAt(e) >= start) && (end === null || evaluatedAt(e) < end))
    .sort((a, b) => evaluatedAt(a) - evaluatedAt(b) || a.id.localeCompare(b.id));
  let picked = kept;
  if (opts.unit !== "each") {
    const last = new Map<string, TrendEvaluation>();
    for (const e of kept) last.set(opts.unit === "day" ? dayKey(evaluatedAt(e)) : String(weekStart(evaluatedAt(e))), e);
    picked = [...last.values()];
  }
  const columns = picked.map(e => {
    const at = evaluatedAt(e);
    const label = opts.unit === "week" ? `${shortDay(weekStart(at))} 주` : `${shortDay(at)} ${clock(at)}`;
    const when = `${dayKey(at)} ${clock(at)}`;
    const title = opts.unit === "each" ? `${when} · ${e.id}` : `마지막 평가 ${when} · ${e.id}`;
    return {id: e.id, label, title, at};
  });
  const row = (d: RowDef): TrendRow => ({key: d.key, label: d.label, ...(d.color ? {color: d.color} : {}), values: picked.map(d.pick)});
  return {columns, bars: ROWS[opts.group].bars.map(row), notes: ROWS[opts.group].notes.map(row)};
}

/** How many columns the chart shows at once; more are paged through. */
export const TREND_WINDOW = 10;

/**
 * The columns [start, end) of a trend, every row cut the same way. end is clamped to the columns,
 * start to end - size; undefined end means the latest ones.
 */
export function trendWindow(t: Trend, end: number | undefined, size = TREND_WINDOW): {trend: Trend; start: number; end: number} {
  const e = Math.min(t.columns.length, Math.max(Math.min(size, t.columns.length), end ?? t.columns.length));
  const s = Math.max(0, e - size);
  const cut = (r: TrendRow): TrendRow => ({...r, values: r.values.slice(s, e)});
  return {trend: {columns: t.columns.slice(s, e), bars: t.bars.map(cut), notes: t.notes.map(cut)}, start: s, end: e};
}

/** The change from the first column that has a value to the last one that has; undefined with fewer than two. */
export function trendChange(values: (number | undefined)[]): number | undefined {
  const known = values.filter((v): v is number => v !== undefined);
  return known.length >= 2 ? known[known.length - 1] - known[0] : undefined;
}

/** The table as CSV: a header of the columns, then every bar row and reference row; a value with no record is empty. */
export function trendCSV(t: Trend): string {
  const cell = (s: string) => (/[",\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s);
  const lines = [["지표", ...t.columns.map(c => `${c.label} (${c.id})`), "처음 → 끝"]];
  for (const r of [...t.bars, ...t.notes]) {
    const change = trendChange(r.values);
    lines.push([r.label, ...r.values.map(v => (v === undefined ? "" : String(v))), change === undefined ? "" : String(change)]);
  }
  return lines.map(l => l.map(cell).join(",")).join("\n") + "\n";
}
