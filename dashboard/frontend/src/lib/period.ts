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

/**
 * The time an evaluation's results describe: when its input was collected, else (not that far yet)
 * when it finished, else when it was asked for. An imported report of an older scan stays at its
 * scan, as the server orders the list.
 */
export function evaluatedAt(e: {created_at: string; finished_at?: string | null; collected_at?: string | null}): number {
  return Date.parse(e.collected_at || e.finished_at || e.created_at);
}

export function withinPeriod<T extends {created_at: string; finished_at?: string | null; collected_at?: string | null}>(list: T[], period: Period, now = Date.now()): T[] {
  const start = periodStart(period, now);
  return start === null ? list : list.filter(e => evaluatedAt(e) >= start);
}
