// Home posture blocks: counts over what the engine and the recommender already
// decided. Nothing here judges a path or an object; it only tallies results.
import type {AssetList, DigestPath, Names, Remediation} from "@/api";
import type {PathResult} from "@/lib/recommend";
import {dateTime} from "./format.ts";
import {evaluationTime} from "./period.ts";

export const CLUSTER_SCOPE = "(클러스터 범위)";

type NameEntry = {kind?: string; name?: string; namespace?: string | null};
const entry = (names: Names | undefined, uid: string): NameEntry | undefined => (names as Record<string, NameEntry> | undefined)?.[uid];

/** Every object a path's connections name: sources, targets and the objects they pass through. */
export function pathObjects(path: DigestPath): Set<string> {
  const out = new Set<string>();
  for (const c of path.connections ?? []) {
    for (const end of [c.source, c.target]) {
      const uid = end?.uid;
      if (uid) out.add(String(uid));
    }
    for (const v of c.via ?? []) if (v) out.add(String(v));
  }
  return out;
}

/** The namespace a path touches through an object; a Namespace object counts as its own. */
export function namespaceOf(e: NameEntry | undefined): string {
  if (!e) return CLUSTER_SCOPE;
  if (e.namespace) return e.namespace;
  if (e.kind === "Namespace" && e.name) return e.name;
  return CLUSTER_SCOPE;
}

export type NamespaceLoad = {namespace: string; paths: number; critical: number};
export type AssetLoad = {uid: string; kind: string; name: string; namespace: string; paths: number};

/** Where the TRUE paths gather: per namespace and per object, each path counted once per place. */
export function concentration(paths: DigestPath[], names: Names | undefined, severity: Map<string, string | undefined>) {
  const ns = new Map<string, NamespaceLoad>();
  const objects = new Map<string, number>();
  for (const p of paths) {
    const critical = severity.get(`${p.scenario}/${p.path}`.toLowerCase())?.toUpperCase() === "CRITICAL";
    const places = new Set<string>();
    for (const uid of pathObjects(p)) {
      objects.set(uid, (objects.get(uid) ?? 0) + 1);
      places.add(namespaceOf(entry(names, uid)));
    }
    for (const n of places) {
      const row = ns.get(n) ?? {namespace: n, paths: 0, critical: 0};
      row.paths += 1;
      if (critical) row.critical += 1;
      ns.set(n, row);
    }
  }
  const assets: AssetLoad[] = [...objects].map(([uid, n]) => {
    const e = entry(names, uid);
    return {uid, kind: e?.kind ?? "", name: e?.name ?? uid, namespace: e?.namespace ?? "", paths: n};
  });
  const order = <T extends {paths: number}>(a: T, b: T, ka: string, kb: string) => b.paths - a.paths || ka.localeCompare(kb, "en");
  return {
    namespaces: [...ns.values()].sort((a, b) => order(a, b, a.namespace, b.namespace)),
    assets: assets.sort((a, b) => order(a, b, a.name, b.name)),
  };
}

const CODE = /^[A-Z0-9]+(_[A-Z0-9]+)+$/;

/** What the paths gain, by the recommender's impact label; labels the engine left as codes go together. */
export function gains(results: PathResult[]) {
  const named = new Map<string, {label: string; n: number; critical: boolean}>();
  const codes = new Map<string, number>();
  for (const r of results) {
    const label = r.impact?.label ?? r.impact?.class ?? "";
    if (!label || CODE.test(label)) {
      const key = label || "미분류";
      codes.set(key, (codes.get(key) ?? 0) + 1);
      continue;
    }
    const row = named.get(label) ?? {label, n: 0, critical: false};
    row.n += 1;
    if (r.impact?.severity?.toUpperCase() === "CRITICAL") row.critical = true;
    named.set(label, row);
  }
  return {
    named: [...named.values()].sort((a, b) => b.n - a.n || a.label.localeCompare(b.label, "ko")),
    codes: [...codes].sort((a, b) => b[1] - a[1]).map(([code, n]) => ({code, n})),
  };
}

export const START_LABEL: Record<string, {label: string; hint: string}> = {
  ServiceAccount: {label: "서비스 계정", hint: "그 계정의 권한에서 시작"},
  Pod: {label: "실행 중인 Pod", hint: "컨테이너 안에서 시작"},
  NodeClientStart: {label: "노드 클라이언트", hint: "노드 자격 증명에서 시작"},
  ExternalNetworkStart: {label: "클러스터 외부", hint: "외부 네트워크에서 시작"},
  User: {label: "사용자", hint: "사용자 신원에서 시작(인증 없는 요청 포함)"},
};

/** Where each path starts: the kind of its first connection's source. */
export function starts(paths: DigestPath[], names: Names | undefined) {
  const out = new Map<string, number>();
  for (const p of paths) {
    const src = p.connections?.[0]?.source;
    if (!src) continue;
    const kind = entry(names, String(src.uid ?? ""))?.kind ?? String(src.kind ?? "");
    if (!kind) continue;
    out.set(kind, (out.get(kind) ?? 0) + 1);
  }
  return [...out].sort((a, b) => b[1] - a[1]).map(([kind, n]) => ({kind, n}));
}

/** Remediation state of this evaluation's candidates; a candidate nobody touched is OPEN. */
export function remediationProgress(keys: string[], states: Map<string, Remediation> | undefined) {
  const counts = {OPEN: 0, IN_PROGRESS: 0, REPORTED_DONE: 0};
  for (const k of keys) {
    const s = (states?.get(k)?.status ?? "OPEN") as keyof typeof counts;
    counts[s in counts ? s : "OPEN"] += 1;
  }
  return counts;
}

type KindState = {status: string; count: number; reason?: string};

/** The collector's reasons for a kind the cluster does not serve: there is nothing of it to collect. */
const UNSERVED = new Set(["api_not_served", "kind_not_served"]);

/**
 * Whether the cluster does not serve the kind (its API group or the kind is
 * absent, typically an alpha API behind a feature gate): no objects can exist,
 * so it is not a gap in collection. Snapshots without a reason read UNKNOWN
 * with no objects so, as before.
 */
export function unserved(k: KindState): boolean {
  if (k.status === "COMPLETE") return false;
  return k.reason ? UNSERVED.has(k.reason) : k.status === "UNKNOWN" && k.count === 0;
}

const REASON_LABEL: Record<string, string> = {
  api_not_served: "클러스터에 없는 API",
  kind_not_served: "클러스터에 없는 종류",
  forbidden: "읽기 권한 없음",
  not_listable: "목록 조회 미지원",
};

/** Why a kind was not read whole, in words; the collector's code when it has no word here. */
export function reasonLabel(k: KindState): string | undefined {
  if (k.status === "COMPLETE") return undefined;
  if (!k.reason) return unserved(k) ? "클러스터에 없는 API" : undefined;
  return REASON_LABEL[k.reason] ?? k.reason;
}

/** Kinds the collector read completely, the ones it could not, and the ones the cluster does not serve. */
export function coverage(kinds: AssetList["kinds"]) {
  const absent = kinds.filter(unserved);
  const incomplete = kinds.filter(k => k.status !== "COMPLETE" && !unserved(k));
  return {total: kinds.length - absent.length, complete: kinds.length - absent.length - incomplete.length, incomplete, unserved: absent};
}

/** The cluster's shape in a few counts; a group of kinds sums them. */
export const COMPOSITION: {label: string; kinds: string[]}[] = [
  {label: "노드", kinds: ["Node"]},
  {label: "네임스페이스", kinds: ["Namespace"]},
  {label: "워크로드", kinds: ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"]},
  {label: "파드", kinds: ["Pod"]},
  {label: "서비스", kinds: ["Service"]},
  {label: "서비스 계정", kinds: ["ServiceAccount"]},
  {label: "RBAC 바인딩", kinds: ["RoleBinding", "ClusterRoleBinding"]},
  {label: "시크릿", kinds: ["Secret"]},
];

type Counted = {assets: {kind: string}[]; kinds: {kind: string; status: string; count: number}[]};
export type CompositionRow = {label: string; kinds: string[]; n: number; delta?: number; partial: boolean};

/**
 * Counts of COMPOSITION in one snapshot, each with its change from the one
 * before when there is one. partial: a kind in it was not read completely, so
 * the count is a lower bound (UNKNOWN with nothing read is an API the cluster
 * does not serve).
 */
export function composition(list: Counted, before?: Counted): CompositionRow[] {
  const tally = (l: Counted) => {
    const m = new Map<string, number>();
    for (const a of l.assets) m.set(a.kind, (m.get(a.kind) ?? 0) + 1);
    return m;
  };
  const now = tally(list);
  const then = before ? tally(before) : undefined;
  const sum = (m: Map<string, number>, kinds: string[]) => kinds.reduce((n, k) => n + (m.get(k) ?? 0), 0);
  const short = new Set(list.kinds.filter(k => k.status !== "COMPLETE" && !(k.status === "UNKNOWN" && k.count === 0)).map(k => k.kind));
  return COMPOSITION.map(c => ({
    ...c,
    n: sum(now, c.kinds),
    delta: then ? sum(now, c.kinds) - sum(then, c.kinds) : undefined,
    partial: c.kinds.some(k => short.has(k)),
  }));
}

export type PathTrendPoint = {id: string; label: string; title: string; TRUE: number; UNKNOWN: number; FAIL?: number; RISKY?: number};

/**
 * TRUE and UNKNOWN path totals of the succeeded evaluations, oldest first (the list comes newest first),
 * FAIL, the failing posture checks the engine counted, and RISKY, the objects failing at least one
 * of them, when the evaluation has checks (RISKY also needs a server that counted it).
 */
export function pathTrend(evaluations: {id: string; state: string; created_at?: string; collected_at?: string | null; finished_at?: string | null; evaluated_at?: string | null; summary?: {paths?: {TRUE: number; UNKNOWN: number}; checks?: {checks: {fail: number}; fail_objects?: number} | null} | null}[]): PathTrendPoint[] {
  return evaluations
    .filter(e => e.state === "SUCCEEDED" && e.summary?.paths)
    .slice()
    .reverse()
    .map(e => {
      const at = dateTime(evaluationTime(e));
      return {id: e.id, label: at.slice(5, 16), title: `${at} · ${e.id}`, TRUE: e.summary!.paths!.TRUE, UNKNOWN: e.summary!.paths!.UNKNOWN, FAIL: e.summary!.checks?.checks.fail, RISKY: e.summary!.checks?.fail_objects};
    });
}

/** More points than this and the trend keeps one a day. */
export const TREND_MOST = 60;

/**
 * The trend as it fits a chart: up to TREND_MOST points as they are; past that, the last evaluation of
 * each day (its title starts with the date), so a long period reads by day.
 */
export function thinTrend(points: PathTrendPoint[], most = TREND_MOST): PathTrendPoint[] {
  if (points.length <= most) return points;
  const byDay = new Map<string, PathTrendPoint>();
  for (const p of points) byDay.set(p.title.slice(0, 10), p);
  return [...byDay.values()];
}