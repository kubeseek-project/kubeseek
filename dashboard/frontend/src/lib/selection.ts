// Why a candidate is first: the engine's own comparison, said in words. Each
// path result ranks its candidates per criterion by the criterion's metrics in
// order (metric_order, metric_directions, metric_values per candidate) and
// names the metric that decided (selection_reason.deciding_metric). Nothing
// here ranks again; it reads those values and puts the first-ranked candidate
// beside the best of the next tier.
import type {CriterionResult, Recommendations} from "./recommend.ts";

/** Short names of the engine's metrics (the document's metric_catalog has the long ones). */
const METRIC_LABEL: Record<string, string> = {
  "RISK.setting_score": "제거하는 설정의 영향 점수",
  "RISK.scope": "해당 설정의 영향 범위",
  "RISK.max_impact": "차단하는 경로의 최고 영향 점수",
  "SERVICE_IMPACT.services": "영향받는 Service 수",
  "SERVICE_IMPACT.workloads": "영향받는 워크로드 수",
  "SERVICE_IMPACT.pods": "영향받는 Pod 수",
  "SERVICE_IMPACT.subjects": "권한이 바뀌는 주체 수",
  "SERVICE_IMPACT.removed_verbs": "제거하는 verb 수",
  "SERVICE_IMPACT.restarted_pods": "다시 만들어지는 Pod 수",
  "SERVICE_IMPACT.removed_settings": "제거하는 설정 수",
  "SERVICE_IMPACT.service_accounts": "영향받는 ServiceAccount 수",
  "BLOCKING_EFFECT.cuts_this_path": "이 경로의 단독 차단 여부",
  "BLOCKING_EFFECT.share_of_this_path": "이 경로의 증인 차단 비율",
  "BLOCKING_EFFECT.cut_paths": "단독 차단 경로 수",
  "BLOCKING_EFFECT.path_share": "경로별 차단 비율의 합",
  "BLOCKING_EFFECT.touched_paths": "일부라도 차단하는 경로 수",
  "EASE.grade": "절차 등급",
  "EASE.resources": "수정하는 객체 수",
  "EASE.steps": "적용·확인·복구 단계 수",
  "EASE.changes": "개별 작업 수",
};

export function metricLabel(criterion: string, metric: string): string {
  return METRIC_LABEL[`${criterion}.${metric}`] ?? metric;
}

export type Direction = "higher" | "lower";
export type RuleStep = {metric: string; label: string; direction: Direction};

const dir = (v: unknown): Direction => (v === "lower" ? "lower" : "higher");
const num = (v: number) => (Number.isInteger(v) ? String(v) : v.toFixed(2));

/** The criterion's comparison: its metrics in the order they decide, as the path results give them. */
export function comparisonRule(doc: Recommendations, criterion: string): RuleStep[] {
  for (const r of doc.path_results) {
    const cr = r.criteria?.find(c => c.criterion === criterion);
    if (cr?.metric_order?.length) {
      return cr.metric_order.map((m, i) => ({metric: m, label: metricLabel(criterion, m), direction: dir(cr.metric_directions?.[i])}));
    }
  }
  return [];
}

/** "높을수록 앞" or "낮을수록 앞". */
export function directionText(d: Direction): string {
  return d === "lower" ? "낮을수록 우선" : "높을수록 우선";
}

/** How one path chose its first tier: decided on a metric against the next tier, all equal, or alone. */
export type Reason =
  | {kind: "decided"; metric: string; label: string; direction: Direction; own: string; next: string; peers: number}
  | {kind: "all_equal"; peers: number}
  | {kind: "only"}
  | {kind: "unknown"};

/** The reason one criterion result puts `key` first (the first tier); undefined when it does not. */
export function pathReason(cr: CriterionResult, key: string, criterion = cr.criterion): Reason | undefined {
  const tops = cr.top_candidates ?? [];
  if (!tops.includes(key)) return undefined;
  const status = cr.selection_reason?.status;
  const peers = tops.length - 1;
  if (status === "ONLY_RANKED") return {kind: "only"};
  const next = cr.ranked?.[1]?.[0];
  if (!next) return peers > 0 ? {kind: "all_equal", peers} : {kind: "only"};
  const metric = cr.selection_reason?.deciding_metric;
  const at = metric ? (cr.metric_order ?? []).indexOf(metric) : -1;
  const own = cr.metric_values?.[key]?.[at], other = cr.metric_values?.[next]?.[at];
  if (!metric || at < 0 || typeof own !== "number" || typeof other !== "number") return {kind: "unknown"};
  return {kind: "decided", metric, label: metricLabel(criterion, metric), direction: dir(cr.metric_directions?.[at]), own: num(own), next: num(other), peers};
}

/** The reason in a sentence. */
export function reasonText(r: Reason): string {
  switch (r.kind) {
    case "decided": {
      const word = r.direction === "lower" ? "낮아" : "높아";
      const tie = r.peers > 0 ? ` 같은 값인 후보 ${r.peers}개와 함께 1순위입니다.` : "";
      return `「${r.label}」 ${r.own}: 다음 후보(${r.next})보다 ${word} 앞섰습니다.${tie}`;
    }
    case "all_equal": return `비교한 후보 ${r.peers + 1}개의 지표가 모두 같아 함께 1순위입니다.`;
    case "only": return "이 기준으로 비교할 수 있는 유일한 후보입니다.";
    case "unknown": return "순위를 결정한 지표가 기록되지 않았습니다.";
  }
}

/** The reason in a few words, for a row's one line. */
export function reasonShort(r: Reason): string {
  switch (r.kind) {
    case "decided": return `「${r.label}」에서 앞섬 (${r.own} 대 ${r.next}${r.peers > 0 ? ` · 동순위 ${r.peers + 1}개` : ""})`;
    case "all_equal": return `모든 지표가 같아 ${r.peers + 1}개가 동순위`;
    case "only": return "비교할 다른 후보 없음";
    case "unknown": return "결정 지표 기록 없음";
  }
}

/** A candidate's reasons in one line: the most common one, with how many paths and how many other reasons there are. */
export function reasonsLine(groups: ReasonGroup[]): string {
  if (!groups.length) return "";
  const [main, ...rest] = groups;
  const short = reasonShort(main.reason);
  return rest.length ? `주로 ${short} · ${main.paths.length}개 경로, 그 밖의 이유 ${rest.length}가지` : short;
}

export type ReasonGroup = {reason: Reason; text: string; paths: string[]};

/** Why `key` is first, over every path that puts it first: one group per distinct reason, the most paths first. */
export function selectionReasons(doc: Recommendations, criterion: string, key: string): ReasonGroup[] {
  const groups = new Map<string, ReasonGroup>();
  for (const r of doc.path_results) {
    const cr = r.criteria?.find(c => c.criterion === criterion);
    const reason = cr && pathReason(cr, key, criterion);
    if (!reason) continue;
    const text = reasonText(reason);
    const g = groups.get(text) ?? {reason, text, paths: []};
    g.paths.push(r.path_id);
    groups.set(text, g);
  }
  return [...groups.values()].sort((a, b) => b.paths.length - a.paths.length || a.text.localeCompare(b.text));
}
