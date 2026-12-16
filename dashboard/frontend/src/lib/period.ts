/** How far back the evaluations are shown: the last 24 hours, 7 or 30 days, or all of them. */
export type Period = "1d" | "7d" | "30d" | "all";

export const PERIODS: {value: Period; label: string}[] = [
  {value: "1d", label: "최근 24시간"},
  {value: "7d", label: "최근 7일"},
  {value: "30d", label: "최근 30일"},
  {value: "all", label: "전체 기간"},
];

const DAYS: Record<Period, number | null> = {"1d": 1, "7d": 7, "30d": 30, all: null};

export function isPeriod(v: unknown): v is Period {
  return v === "1d" || v === "7d" || v === "30d" || v === "all";
}

/** The oldest time (ms) the period keeps, counted back from now; null keeps everything. */
export function periodStart(period: Period, now = Date.now()): number | null {
  const days = DAYS[period];
  return days === null ? null : now - days * 86400000;
}

type Timed = {created_at?: string; finished_at?: string | null; collected_at?: string | null; evaluated_at?: string | null};

/**
 * The time an evaluation takes its place by, as the server orders the list (evaluated_at): when its
 * engine ran, or for an imported report when its input was collected. A server before that field:
 * when it finished, else was collected, else was asked for.
 */
export function evaluationTime(e: Timed): string {
  return e.evaluated_at || e.finished_at || e.collected_at || e.created_at || "";
}

export function evaluatedAt(e: Timed): number {
  return Date.parse(evaluationTime(e));
}

/** A span of days as date inputs give them (YYYY-MM-DD, local time), both days kept; "" leaves that end open. */
export type DayRange = {from: string; to: string};

const pad = (n: number) => String(n).padStart(2, "0");

/** A preset period as a range of whole days up to today ("1d": today alone). */
export function periodRange(period: Period, now = Date.now()): DayRange {
  return lastDays(DAYS[period], now);
}

/** The local day of a time, as a date input reads it. */
export function localDay(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** The last `days` days up to today, today counted; null: from the first evaluation. */
export function lastDays(days: number | null, now = Date.now()): DayRange {
  if (days === null) return {from: "", to: localDay(now)};
  const d = new Date(now);
  d.setDate(d.getDate() - (days - 1));
  return {from: localDay(d.getTime()), to: localDay(now)};
}

function dayStart(s: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const [y, m, d] = s.split("-").map(Number);
  const t = new Date(y, m - 1, d).getTime();
  return Number.isNaN(t) ? null : t;
}

/**
 * The range as times: start at the first day's midnight, end (not kept) at the midnight after the last
 * day. An open end, or one that is not a date, is null; days given the wrong way round are swapped.
 */
export function rangeBounds(r: DayRange): {start: number | null; end: number | null} {
  let a = dayStart(r.from), b = dayStart(r.to);
  if (a !== null && b !== null && a > b) [a, b] = [b, a];
  if (b === null) return {start: a, end: null};
  const after = new Date(b);
  after.setDate(after.getDate() + 1);
  return {start: a, end: after.getTime()};
}

export function withinPeriod<T extends Timed>(list: T[], period: Period, now = Date.now()): T[] {
  const start = periodStart(period, now);
  return start === null ? list : list.filter(e => evaluatedAt(e) >= start);
}
