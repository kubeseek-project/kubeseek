// The action recommendation document (kubeseek.action-recommendations.v1,
// contracts/report/action-recommendations-v1.json). Only the fields the
// dashboard shows are typed; labels and limitation notes come from the
// document itself.

export type Target = {kind?: string; namespace?: string; name?: string; uid?: string};
export type CandidatePath = {path_id: string; cut?: boolean; covers?: number; witnesses?: number; lower_bound?: string[]};
export type CandidateChange = {object?: Target; mode?: string; container?: string; settings?: string[]; limitations?: string[]};
export type Candidate = {
  key: string;
  family?: string;
  fix_kind?: string;
  fix?: string;
  targets?: Target[];
  /** Identities ("system:serviceaccount:ns:name") whose grant the fix removes or narrows. */
  identities?: string[];
  changes?: CandidateChange[];
  requests?: string[];
  description?: string;
  limitations?: string[];
  assumed?: string;
  paths?: CandidatePath[];
  metrics?: Record<string, Record<string, unknown>>;
  /** The setting belongs to a node infrastructure component; shown, not ranked by. */
  infrastructure?: "daemonset_host_access" | "control_plane";
};
export type SelectionReason = {status?: string; deciding_metric?: string; limitations?: string[]};
export type CriterionResult = {
  criterion: string;
  label?: string;
  source?: string;
  ranked?: string[][];
  top_candidates?: string[];
  /** Candidates left unranked: keys, or {key, reason} (RISK: setting_unclassified). */
  unknown?: (string | {key: string; reason?: string})[];
  selection_reason?: SelectionReason;
  limitations?: string[];
  /** The criterion's metrics in the order they decide, their directions, and each candidate's values in that order. */
  metric_order?: string[];
  metric_directions?: string[];
  metric_values?: Record<string, number[]>;
};
export type PathResult = {
  path_id: string;
  scenario_id?: string;
  scenario_name?: string;
  impact?: {score?: number; severity?: string; class?: string; label?: string};
  likelihood?: {score?: number; level?: string};
  risk?: {score?: number; basis?: string; impact?: number; likelihood?: number};
  candidate_keys?: string[];
  criteria?: CriterionResult[];
  residual?: string[];
  start_scope?: StartScope;
};
/** Where a path's observed witnesses start: node_infrastructure when every one starts in a node infrastructure Pod. Scores are not changed by it. */
export type StartScope = {
  scope: "node_infrastructure" | "workload";
  basis?: string;
  reason?: string;
  starts?: {start?: string; class: string; infrastructure?: string; owner?: Target; settings?: string[]; witnesses: number}[];
  limitations?: string[];
};
/** What the setting table's rows rest on (setting table 1.1): the Kubernetes documentation section, or OWN, and the CIS recommendations on the same risk. */
export type RowBasis = {doc: string; source: string; title?: string; url?: string; cis: string[]};
export type SettingBasis = {rows: Record<string, RowBasis>; cis_benchmark: string; cis: Record<string, string>; class_labels: Record<string, string>};
export type Criterion = {criterion: string; label?: string; source?: string; kind?: string};
export type Recommendations = {
  format: string;
  criteria: Criterion[];
  candidates: Candidate[];
  path_results: PathResult[];
  limitation_notes?: Record<string, string>;
  family_labels?: Record<string, string>;
  summary?: Record<string, unknown>;
  setting_basis?: SettingBasis;
};

export type RiskReason = {
  row: string;
  /** The documentation section ("Escalate verb"), or the table's own wording for an OWN row. */
  doc: string;
  source: string;
  title?: string;
  url?: string;
  cis: {id: string; title: string}[];
  classLabel: string;
  score: number;
  scope: string;
  /** The removed settings this row matched. */
  settings: string[];
};

const SCOPE_RBAC: Record<number, string> = {1: "이름 지정 객체", 2: "네임스페이스 전체", 3: "클러스터 전체"};
const SCOPE_HOST: Record<number, string> = {1: "노드 하나", 2: "여러 노드", 3: "모든 노드"};

/**
 * Why the RISK criterion grades a candidate as it does: the setting table's
 * rows its removed settings matched, each with what it rests on, highest
 * score first. A token row ("T-01/R-01") is read as the RBAC row of the
 * token's permissions. Empty for a document written before setting table 1.1.
 */
export function riskReasons(doc: Recommendations, candidate: Candidate): {reasons: RiskReason[]; token: boolean; unclassified: number} {
  const m = candidate.metrics?.RISK as {settings?: SettingMatch[]; unclassified_settings?: string[]} | undefined;
  const basis = doc.setting_basis;
  const out = new Map<string, RiskReason>();
  let token = false;
  for (const s of m?.settings ?? []) {
    const parts = s.row.split("/");
    const row = parts[parts.length - 1];
    if (parts.length > 1) token = true;
    const b = basis?.rows[row];
    if (!b) continue;
    const host = /^[WN]-/.test(row);
    const scope = (host ? SCOPE_HOST : SCOPE_RBAC)[s.scope] ?? String(s.scope);
    const old = out.get(row);
    const setting = s.setting.replace(/^T-01\//, "");
    // the matches come highest score and widest scope first: a row's first match is its grade
    if (old) {
      if (!old.settings.includes(setting)) old.settings.push(setting);
      continue;
    }
    out.set(row, {
      row, doc: b.doc.replace(/^\(자체 분류: (.*)\)$/, "$1"), source: b.source, title: b.title, url: b.url,
      cis: b.cis.map(id => ({id, title: basis!.cis[id] ?? ""})),
      classLabel: basis!.class_labels[s.class] ?? s.class, score: s.score, scope, settings: [setting],
    });
  }
  const reasons = [...out.values()].sort((a, b) => b.score - a.score || a.row.localeCompare(b.row, undefined, {numeric: true}));
  return {reasons, token, unclassified: m?.unclassified_settings?.length ?? 0};
}

export const FORMAT = "kubeseek.action-recommendations.v1";

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Checks the shape the dashboard relies on; throws on another format. */
export function parseRecommendations(raw: unknown): Recommendations {
  if (!isObject(raw)) throw new Error("조치 추천 문서가 객체가 아닙니다.");
  if (raw.format !== FORMAT) throw new Error(`조치 추천 형식이 다릅니다: ${String(raw.format)}`);
  for (const k of ["criteria", "candidates", "path_results"]) {
    if (!Array.isArray(raw[k])) throw new Error(`조치 추천 문서에 ${k} 배열이 없습니다.`);
  }
  const doc = raw as unknown as Recommendations;
  if (doc.candidates.some(c => !isObject(c) || typeof c.key !== "string")) throw new Error("조치 후보에 key가 없습니다.");
  if (doc.path_results.some(p => !isObject(p) || typeof p.path_id !== "string")) throw new Error("경로 결과에 path_id가 없습니다.");
  return doc;
}

export function candidateIndex(doc: Recommendations): Map<string, Candidate> {
  return new Map(doc.candidates.map(c => [c.key, c]));
}

export function pathResult(doc: Recommendations, scenario: string, path: string): PathResult | undefined {
  const id = `${scenario}/${path}`.toLowerCase();
  return doc.path_results.find(p => p.path_id.toLowerCase() === id);
}

export function criterionResult(result: PathResult, criterion: string): CriterionResult | undefined {
  return result.criteria?.find(c => c.criterion === criterion);
}

export const STATUS_LABEL: Record<string, string> = {
  UNIQUE_TOP: "단독 1순위",
  TIED_TOP: "동순위",
  ONLY_RANKED: "비교 가능한 단일 후보",
  UNKNOWN: "판정할 근거 없음",
};

export function note(doc: Recommendations, code: string): string {
  return doc.limitation_notes?.[code] ?? code;
}

export function familyLabel(doc: Recommendations, family: string | undefined): string {
  if (!family) return "—";
  return doc.family_labels?.[family] ?? family;
}

/** Path results by risk score, highest first; those without a score last. */
export function byRisk(results: PathResult[]): PathResult[] {
  const score = (p: PathResult) => (typeof p.risk?.score === "number" ? p.risk.score : -1);
  return [...results].sort((a, b) => score(b) - score(a) || a.path_id.localeCompare(b.path_id, "en", {numeric: true}));
}

/** How many path results put the candidate among the top ones for the criterion. */
/**
 * The TRUE paths that start in node infrastructure (summary.node_infrastructure_paths),
 * lower-cased "scenario/path": views count and list them apart from
 * the rest. An older document has none.
 */
export function infraPaths(doc: Recommendations | null | undefined): Set<string> {
  const ids = doc?.summary?.node_infrastructure_paths;
  return new Set(Array.isArray(ids) ? ids.map(x => String(x).toLowerCase()) : []);
}

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
/** "Critical 3 · Medium 1": the grades of some path results, highest first. */
export function severityLine(results: PathResult[]): string {
  const n = new Map<string, number>();
  for (const r of results) { const s = r.impact?.severity?.toUpperCase(); if (s) n.set(s, (n.get(s) ?? 0) + 1); }
  return SEVERITY_ORDER.filter(s => n.has(s)).map(s => `${s[0]}${s.slice(1).toLowerCase()} ${n.get(s)}`).join(" · ");
}

/** The node infrastructure panel's wording. */
export const INFRA_TEXT = {
  title: "노드 인프라 구성 요소에서 시작하는 경로",
  body: "노드 권한이 필요한 구성 요소(DaemonSet + 호스트 접근 설정, 또는 컨트롤 플레인)를 장악했을 때의 경로다. 설정을 빼면 구성 요소가 멈출 수 있어 일반 조치와 따로 보인다.",
  actions: [
    "구성 요소 버전을 최신으로 유지",
    "이 Pod에 exec·attach·ephemeral container 권한(RBAC) 점검",
    "여는 포트에 NetworkPolicy 적용(hostNetwork Pod에는 안 됨)",
    "꼭 필요한 구성 요소인지 확인하고 아니면 제거 검토",
  ],
  undecided: "꼭 필요한 구성 요소인지는 자동으로 판단하지 않습니다.",
};

/** Per candidate, on how many paths it is a top candidate; `only` keeps some paths (the default view leaves node infrastructure out). */
export function topCounts(doc: Recommendations, criterion: string, only?: (r: PathResult) => boolean): Map<string, number> {
  const out = new Map<string, number>();
  for (const r of doc.path_results) {
    if (only && !only(r)) continue;
    for (const key of criterionResult(r, criterion)?.top_candidates ?? []) out.set(key, (out.get(key) ?? 0) + 1);
  }
  return out;
}

/** Where a removed setting reaches (risk.scope). */
export const SCOPE_LABEL: Record<number, string> = {1: "객체·노드 하나", 2: "네임스페이스·여러 노드", 3: "클러스터 전체"};

export type SettingMatch = {row: string; class: string; score: number; scope: number; setting: string};
export type RiskBasis = {settingClass: string; settingScore: number; scope: number; settings: SettingMatch[]; unclassified: string[]};

/** The RISK criterion's grounds for a candidate: the impact class of the settings it removes; nothing before that criterion existed. */
export function riskBasis(c: Candidate): RiskBasis | undefined {
  const m = c.metrics?.RISK;
  if (!m || typeof m.setting_score !== "number") return undefined;
  const list = <T,>(v: unknown) => (Array.isArray(v) ? (v as T[]) : []);
  return {
    settingClass: typeof m.setting_class === "string" ? m.setting_class : "",
    settingScore: m.setting_score,
    scope: typeof m.scope === "number" ? m.scope : 0,
    settings: list<SettingMatch>(m.settings).filter(s => s && typeof s.setting === "string"),
    unclassified: list<string>(m.unclassified_settings).filter(s => typeof s === "string"),
  };
}

/** Candidates a criterion left unranked and why (criteria[].unknown of every path), once each. */
export function unrankedCandidates(doc: Recommendations, criterion: string): {key: string; reason: string}[] {
  const out = new Map<string, string>();
  for (const r of doc.path_results) {
    for (const u of (criterionResult(r, criterion)?.unknown ?? []) as unknown[]) {
      if (u && typeof u === "object" && typeof (u as {key?: unknown}).key === "string") {
        const {key, reason} = u as {key: string; reason?: unknown};
        if (!out.has(key)) out.set(key, typeof reason === "string" ? reason : "");
      } else if (typeof u === "string" && !out.has(u)) out.set(u, "");
    }
  }
  return [...out].map(([key, reason]) => ({key, reason}));
}

export function targetLabel(t: Target): string {
  const name = t.name ? `${t.namespace ? t.namespace + "/" : ""}${t.name}` : t.uid ?? "";
  return [t.kind, name].filter(Boolean).join(" ") || "—";
}
