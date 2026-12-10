import {api, type Evaluation} from "@/api";
import {useLoad, type Load} from "@/lib/use-load";

/** Newest evaluation that succeeded, among the last 30; null when there is none. */
export async function latestSucceeded(signal?: AbortSignal): Promise<Evaluation | null> {
  const list = await api.evaluations({limit: 30}, signal);
  return list.evaluations.find(e => e.state === "SUCCEEDED") ?? null;
}

/** The evaluation named, or the newest succeeded one when none is named. */
export function useEvaluationOrLatest(id: string | undefined, refreshKey = ""): Load<Evaluation | null> {
  return useLoad(signal => (id ? api.evaluation(id, signal) : latestSucceeded(signal)), [id ?? "", refreshKey]);
}
