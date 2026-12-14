import {api, type Evaluation} from "@/api";
import {useLoad, type Load} from "@/lib/use-load";
import {evaluatedAt, periodStart, withinPeriod, type Period} from "@/lib/period";

/** Newest evaluation that succeeded, among the last 30; null when there is none. */
export async function latestSucceeded(signal?: AbortSignal): Promise<Evaluation | null> {
  const list = await api.evaluations({limit: 30}, signal);
  return list.evaluations.find(e => e.state === "SUCCEEDED") ?? null;
}

/** The evaluation named, or the newest succeeded one when none is named. */
export function useEvaluationOrLatest(id: string | undefined, refreshKey = ""): Load<Evaluation | null> {
  return useLoad(signal => (id ? api.evaluation(id, signal) : latestSucceeded(signal)), [id ?? "", refreshKey]);
}

const PAGE = 500;
/** "전체" stops after this many evaluations. */
const MOST = 5000;

/**
 * The evaluations of the period, newest first: pages back until one is older than the period, the list
 * ends, or MOST are read.
 */
export async function evaluationsIn(period: Period, signal?: AbortSignal): Promise<Evaluation[]> {
  const start = periodStart(period);
  const out: Evaluation[] = [];
  for (let before: string | undefined; out.length < MOST;) {
    const page = (await api.evaluations({limit: PAGE, before}, signal)).evaluations;
    out.push(...page);
    const last = page[page.length - 1];
    if (page.length < PAGE || !last || (start !== null && evaluatedAt(last) < start)) break;
    before = last.id;
  }
  return withinPeriod(out, period);
}