// The 경로 요약 of the security graph sheet: what one path is, in words, from
// the engine's own result. The scenario name gives the method and the outcome
// ("역할 연결 변경 → 고권한 API 작업"), the connections give the route from the
// start to what it reaches, and the fix points give the objects that hold it
// up. Nothing here judges the path again; it only says what the result says.
import type {DigestPath, Names} from "../api/client.ts";
import {routeOf, type PathGraph} from "./graph.ts";
import {effectLabel} from "./effects.ts";
import {fixPoints} from "./paths.ts";

export type StoryStop = {role: "시작" | "경유" | "도달"; kind: string; name: string; label: string; more: number};
export type PathStory = {
  /** What the path is and how it stands in this evaluation. */
  lead: string;
  /** Why it ranks as it does: the risk model's impact class of what it reaches (a TRUE path with recommendations). */
  impact?: string;
  /** One line through the path, start to end, as the route map draws it. */
  route: StoryStop[];
  /** How wide it is: starts, ends, steps, witnesses. */
  reach?: string;
  /** The objects the fix points name (a TRUE path only), and how many points there are. */
  holders: string[];
  points: number;
};

/** "방식 → 결과" as the scenario names it; a name without an arrow is all outcome. */
export function scenarioParts(name: string | undefined): {method?: string; outcome?: string} {
  const text = (name ?? "").trim();
  if (!text) return {};
  const i = text.indexOf("→");
  if (i < 0) return {outcome: text};
  const method = text.slice(0, i).trim();
  const outcome = text.slice(i + 1).trim();
  return {method: method || undefined, outcome: outcome || undefined};
}

type StoryPath = Pick<DigestPath, "name" | "value" | "effect" | "connections" | "fix_points">;

/**
 * The 경로 요약 of a path. `impact` is the recommendations' impact of what it
 * reaches (its label and severity), which may name more than the scenario's
 * outcome: reading a Secret that holds a cluster-admin token ranks as that.
 */
export function pathStory(p: StoryPath, graph: PathGraph | undefined, names: Names = {}, impact?: {label?: string; severity?: string}): PathStory {
  const {method, outcome} = scenarioParts(p.name);
  const goal = outcome || (p.effect ? effectLabel(p.effect) : "") || "이 효과";
  const how = method ? `「${method}」 단계를 거쳐 ` : "";
  const lead = p.value === "TRUE" ? `${how}「${goal}」에 이르는 경로가 이 평가의 설정과 권한으로 성립합니다.`
    : p.value === "UNKNOWN" ? `${how}「${goal}」에 이르는 경로인지 판단하지 못했습니다. 필요한 자료가 수집되지 않았거나 엔진이 평가하지 못하는 조건입니다.`
    : `${how}「${goal}」에 이르는 경로가 이 평가의 입력에서는 성립하지 않습니다.`;

  const stops = graph ? routeOf(graph) : [];
  const route: StoryStop[] = stops.length > 1 ? stops.map(({node, more}, i) => ({
    role: i === 0 ? "시작" : i === stops.length - 1 ? "도달" : "경유",
    kind: node.effect ? "효과" : node.kind,
    name: node.effect ? goal : node.namespace ? `${node.namespace}/${node.name}` : node.name,
    label: node.label,
    more,
  })) : [];

  let reach: string | undefined;
  if (graph && graph.starts.length && graph.ends.length) {
    const effectOnly = graph.ends.every(n => n.effect);
    const to = effectOnly ? "효과" : `대상 ${graph.ends.length}곳`;
    reach = `시작 ${graph.starts.length}곳에서 ${to}까지 최대 ${graph.steps}단계 · 관측된 연결(증인) ${graph.witnesses}개`;
  }

  const fixes = p.value === "TRUE" ? fixPoints(p as DigestPath, names) : {points: []};
  const holders = [...new Set(fixes.points.flatMap(pt => pt.alternatives.flatMap(a => a.objects)))];
  const graded = p.value === "TRUE" && impact?.label
    ? `위험도 평가에서는 이 경로의 최종 영향을 ${impact.severity ? `${impact.severity.charAt(0).toUpperCase()}${impact.severity.slice(1).toLowerCase()} 등급의 ` : ""}「${impact.label}」로 분류합니다.` : undefined;
  return {lead, impact: graded, route, reach, holders, points: fixes.points.length};
}
