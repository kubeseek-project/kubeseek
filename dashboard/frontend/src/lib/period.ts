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

export function withinPeriod<T extends Timed>(list: T[], period: Period, now = Date.now()): T[] {
  const start = periodStart(period, now);
  return start === null ? list : list.filter(e => evaluatedAt(e) >= start);
}
