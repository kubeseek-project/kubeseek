// Helpers over the digest paths (format kubeseek.report-digest.v1) and the
// object names the server resolves from the evaluation's snapshot. The
// engine's codes (effects, reasons, fixes) are shown as they are: the
// dashboard does not reinterpret engine results.
import type {DigestPath, Names, Value} from "../api/client.ts";

export type ObjectRef = Record<string, unknown>;
export type Connection = {effect?: string; source?: ObjectRef; via?: string[]; target?: ObjectRef; assumptions?: string[]};

const VALUE_ORDER: Record<Value, number> = {TRUE: 0, UNKNOWN: 1, FALSE: 2};

const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);

// `assumed` marks an end the engine supplied (lib/assumptions.ts): not part of what names it
const OWN = new Set(["kind", "uid", "name", "namespace", "container", "apiVersion", "cluster_id", "assumed"]);
const isRef = (v: unknown): v is ObjectRef => !!v && typeof v === "object" && !Array.isArray(v) && ("uid" in v || "name" in v);

const sub = (v: unknown): ObjectRef => (v && typeof v === "object" && !Array.isArray(v) ? (v as ObjectRef) : {});

/**
 * The ends the engine gives without a cluster object of their own, named as the
 * HTML report names them: the network outside the cluster, a user by name
 * (system:anonymous being a request without authentication), a node's client
 * credential by its node and user, and a cloud identity by its id with its
 * provider and mechanism.
 */
export function startEnd(ref: ObjectRef, names: Names = {}): {kind: string; name: string; note?: string} | undefined {
  if (ref.kind === "ExternalNetworkStart") return {kind: "클러스터 외부", name: "외부 네트워크"};
  if (ref.kind === "User" && !str(ref.uid)) {
    const user = str(ref.username) ?? str(ref.name) ?? "이름 없음";
    return {kind: "사용자", name: user, note: user === "system:anonymous" ? "인증 없는 요청" : undefined};
  }
  if (ref.kind === "NodeClientStart") {
    const identity = sub(ref.identity);
    const node = str(sub(ref.node_ref).uid) ?? str(sub(identity.node_ref).uid);
    const user = str(identity.username);
    if (!node) return {kind: "노드 자격", name: user ?? "노드"};
    return {kind: "노드 자격", name: `노드 ${str(names[node]?.name) ?? node}`, note: user};
  }
  if (ref.kind === "CloudIdentity") {
    const via = [str(ref.provider), str(ref.mechanism)].filter(Boolean).join(" · ");
    return {kind: "클라우드 신원", name: str(ref.id) ?? "이름 없음", note: via || undefined};
  }
  return undefined;
}

/**
 * "Pod default/app" from a name record or an object reference; container
 * appended when present. Other identifying fields follow in parentheses:
 * references (`*_ref` objects, `*_uid` strings) by name, scalars as
 * "field value", e.g. "HostFile (Node k8s-w1)".
 */
export function objectLabel(ref: ObjectRef | undefined, names: Names = {}): string {
  if (!ref) return "—";
  const start = startEnd(ref, names);
  // "외부 네트워크" alone: "클러스터 외부 외부 네트워크" says outside twice
  if (start) return ref.kind === "ExternalNetworkStart" ? start.name : `${start.kind} ${start.name}${start.note ? ` (${start.note})` : ""}`;
  const uid = str(ref.uid);
  const known = uid ? names[uid] : undefined;
  const kind = str(known?.kind) ?? str(ref.kind);
  const namespace = str(known?.namespace) ?? str(ref.namespace);
  const name = str(known?.name) ?? str(ref.name);
  let label = name ? `${namespace ? namespace + "/" : ""}${name}` : uid ?? "";
  if (kind) label = label ? `${kind} ${label}` : kind;
  const container = str(ref.container);
  if (container) label += ` · 컨테이너 ${container}`;
  const extra: string[] = [];
  for (const [k, v] of Object.entries(ref)) {
    if (OWN.has(k)) continue;
    if (k.endsWith("_ref") && isRef(v)) extra.push(objectLabel(v, names));
    else if (k.endsWith("_uid") && typeof v === "string") extra.push(names[v] ? objectLabel({uid: v}, names) : `${k} ${v}`);
    else if (typeof v === "string" && v !== "" || typeof v === "number") extra.push(`${k} ${v}`);
  }
  if (extra.length) label += ` (${extra.join(", ")})`;
  return label || JSON.stringify(ref);
}

/** Identical connections (the same edge seen by several witnesses) once, with how many times. */
export function uniqueConnections(connections: unknown): {connection: Connection; count: number}[] {
  if (!Array.isArray(connections)) return [];
  const seen = new Map<string, {connection: Connection; count: number}>();
  for (const c of connections) {
    if (!c || typeof c !== "object") continue;
    const key = JSON.stringify(c);
    const entry = seen.get(key);
    if (entry) entry.count++;
    else seen.set(key, {connection: c as Connection, count: 1});
  }
  return [...seen.values()];
}

function natural(a: string, b: string): number {
  return a.localeCompare(b, "en", {numeric: true});
}

/** TRUE first, then UNKNOWN, then FALSE; by scenario and path within. */
export function sortPaths(paths: DigestPath[]): DigestPath[] {
  return [...paths].sort((a, b) => VALUE_ORDER[a.value] - VALUE_ORDER[b.value] || natural(a.scenario, b.scenario) || natural(a.path, b.path));
}

export function countValues(paths: DigestPath[]): Record<Value, number> {
  const out: Record<Value, number> = {TRUE: 0, FALSE: 0, UNKNOWN: 0};
  for (const p of paths) out[p.value]++;
  return out;
}

/** Paths whose scenario, name, path, effect or reasons contain the text (case ignored). */
export function searchPaths(paths: DigestPath[], text: string | undefined): DigestPath[] {
  const q = (text ?? "").trim().toLowerCase();
  if (!q) return paths;
  return paths.filter(p => [p.scenario, p.name, p.path, p.effect ?? "", ...(p.reasons ?? [])].join(" ").toLowerCase().includes(q));
}

export type ScenarioGroup = {scenario: string; name: string; paths: DigestPath[]; counts: Record<Value, number>};

/** Scenarios in order of their worst path, then id. */
export function groupByScenario(paths: DigestPath[]): ScenarioGroup[] {
  const groups = new Map<string, ScenarioGroup>();
  for (const p of sortPaths(paths)) {
    let g = groups.get(p.scenario);
    if (!g) groups.set(p.scenario, g = {scenario: p.scenario, name: p.name, paths: [], counts: {TRUE: 0, FALSE: 0, UNKNOWN: 0}});
    g.paths.push(p);
    g.counts[p.value]++;
  }
  return [...groups.values()];
}

export type FixAlternative = {fix: string; kind: string; objects: string[]; settings: string[]; assumed?: string; requests: string[]};
export type FixPoint = {covers?: number; starts?: number; alternatives: FixAlternative[]};

/** The fix points of a TRUE path, each with the alternatives that cut it, objects named. */
export function fixPoints(path: DigestPath, names: Names = {}): {basis?: string; witnesses?: number; points: FixPoint[]} {
  const fp = path.fix_points as Record<string, unknown> | undefined;
  if (!fp || typeof fp !== "object") return {points: []};
  const points: FixPoint[] = [];
  for (const raw of Array.isArray(fp.points) ? fp.points : []) {
    if (!raw || typeof raw !== "object") continue;
    const point = raw as Record<string, unknown>;
    const alternatives: FixAlternative[] = [];
    for (const a of Array.isArray(point.alternatives) ? point.alternatives : []) {
      if (!a || typeof a !== "object") continue;
      const alt = a as Record<string, unknown>;
      const detail = (alt.detail && typeof alt.detail === "object" ? alt.detail : {}) as Record<string, unknown>;
      alternatives.push({
        fix: str(alt.fix) ?? "—",
        kind: str(alt.kind) ?? "—",
        objects: (Array.isArray(alt.objects) ? alt.objects : []).map(o => objectLabel(o as ObjectRef, names)),
        settings: (Array.isArray(detail.settings) ? detail.settings : []).filter((s): s is string => typeof s === "string"),
        assumed: str(detail.assumed),
        requests: (Array.isArray(alt.requests) ? alt.requests : []).filter((s): s is string => typeof s === "string"),
      });
    }
    points.push({
      covers: typeof point.covers === "number" ? point.covers : undefined,
      // starts: a list, a count, or {count, …} (the engine's digest)
      starts: Array.isArray(point.starts) ? point.starts.length : typeof point.starts === "number" ? point.starts
        : point.starts && typeof (point.starts as {count?: unknown}).count === "number" ? (point.starts as {count: number}).count : undefined,
      alternatives,
    });
  }
  return {basis: str(fp.basis), witnesses: typeof fp.witnesses === "number" ? fp.witnesses : undefined, points};
}

/** Why a relations list may miss some (incomplete_reasons), in words. */
export const RELATION_REASONS: Record<string, string> = {
  untraced_lineages: "시작·목표 기록 없이 합쳐진 계보",
  target_unresolved: "목표를 정하지 못한 증인",
  relation_bound: "관계 수집 한도",
  search_limited: "탐색 한도",
};

/**
 * start and target as the engine labels them; undefined: no start choice / no target.
 * sourceInfra / targetInfra: the engine marked that end as node infrastructure
 * (daemonset_host_access | control_plane); absent otherwise. The dashboard only reads it.
 */
export type Relation = {
  source?: string; target?: string; models: string[]; witnesses?: number; points: number[]; sourceInfra?: string; targetInfra?: string;
  /** a folded target (Pods the attacker makes, a host file on every node): the concrete targets it stands for, counted up to 4,096 */
  targetVariants?: number;
  /** one witness of the pair step by step (example_path); absent when the report has none for it */
  example?: ExamplePath;
};

/**
 * A step of an example path: the start ("entry"), bindings no step reads
 * ("path") or a step id (s01 ...), with the objects it chose by name only.
 */
export type ExampleStep = {step: string; action?: string; request?: string; objects: {role: string; label: string}[]};
export type ExamplePath = {model: string; steps: ExampleStep[]};

function examplePath(v: unknown): ExamplePath | undefined {
  if (!v || typeof v !== "object") return undefined;
  const e = v as Record<string, unknown>;
  const steps: ExampleStep[] = [];
  for (const raw of Array.isArray(e.steps) ? e.steps : []) {
    if (!raw || typeof raw !== "object") continue;
    const s = raw as Record<string, unknown>;
    const step = str(s.step);
    if (!step) continue;
    const objects = (Array.isArray(s.objects) ? s.objects : []).flatMap(o => {
      const m = o && typeof o === "object" ? (o as Record<string, unknown>) : {};
      const label = str(m.label);
      return label ? [{role: str(m.role) ?? "", label}] : [];
    });
    const action = str(s.action), request = str(s.request);
    steps.push({step, ...(action ? {action} : {}), ...(request ? {request} : {}), objects});
  }
  return steps.length ? {model: str(e.model) ?? "", steps} : undefined;
}

/** A step of an example path in words: 시작, 경로 대상, N단계. */
export function stepName(step: string): string {
  if (step === "entry") return "시작";
  if (step === "path") return "경로 대상";
  const n = /^s(\d+)$/.exec(step);
  return n ? `${Number(n[1])}단계` : step;
}
export type Relations = {complete: boolean; reasons: string[]; total: number; listed: number; items: Relation[]};

/**
 * Every start and target a TRUE path holds from (the digest's relations);
 * points are positions in fixPoints. undefined when the evaluation has no
 * list (a report written before it).
 */
export function relations(path: DigestPath): Relations | undefined {
  const rel = path.relations as Record<string, unknown> | undefined;
  if (!rel || typeof rel !== "object") return undefined;
  const total = rel.total;
  if (typeof total !== "number") return undefined;
  const label = (v: unknown) => (v && typeof v === "object" ? str((v as Record<string, unknown>).label) : undefined);
  const infra = (v: unknown) => (v && typeof v === "object" ? str((v as Record<string, unknown>).infrastructure) : undefined);
  const variants = (v: unknown) => {
    const n = v && typeof v === "object" ? (v as Record<string, unknown>).variants : undefined;
    return typeof n === "number" && n >= 1 ? n : undefined;
  };
  const items: Relation[] = [];
  for (const raw of Array.isArray(rel.items) ? rel.items : []) {
    if (!raw || typeof raw !== "object") continue;
    const r = raw as Record<string, unknown>;
    const example = examplePath(r.example_path);
    items.push({
      source: label(r.source),
      target: label(r.target),
      models: (Array.isArray(r.models) ? r.models : []).filter((m): m is string => typeof m === "string"),
      witnesses: typeof r.witnesses === "number" ? r.witnesses : undefined,
      points: (Array.isArray(r.points) ? r.points : []).filter((n): n is number => typeof n === "number"),
      ...(infra(r.source) ? {sourceInfra: infra(r.source)} : {}),
      ...(infra(r.target) ? {targetInfra: infra(r.target)} : {}),
      ...(variants(r.target) ? {targetVariants: variants(r.target)} : {}),
      ...(example ? {example} : {}),
    });
  }
  return {
    complete: rel.complete === true,
    reasons: (Array.isArray(rel.incomplete_reasons) ? rel.incomplete_reasons : []).filter((s): s is string => typeof s === "string"),
    total,
    listed: typeof rel.listed === "number" ? rel.listed : items.length,
    items,
  };
}

/**
 * The listed pairs split by where they start: those the engine marked as
 * starting in node infrastructure fold away by default, as the paths that
 * start there do. A pair whose target alone is infrastructure (an app
 * reaching an infrastructure Pod) stays in the first list.
 */
export function splitRelations(items: Relation[]): {open: Relation[]; infra: Relation[]} {
  return {open: items.filter(r => !r.sourceInfra), infra: items.filter(r => r.sourceInfra)};
}