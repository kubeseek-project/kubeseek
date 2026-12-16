// Risk-acceptance exceptions on screen: a connection's names as the
// condition of an exception (match), and the server's acceptance of a path.
// The rule that applies them is contracts/exceptions; the dashboard only
// reads the result (acceptance) and fills a request.
import type {ExceptionMatch, ExceptionRef, Names, PathAcceptance} from "../api/client.ts";
import type {Connection, ObjectRef} from "./paths.ts";

const MAX = 253; // the server refuses longer values

const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);

// a cluster-scoped object's namespace comes as null (Names)
function refOf(n: {kind?: string; namespace?: string | null; name?: string} | undefined): ExceptionRef | undefined {
  const kind = str(n?.kind), name = str(n?.name), namespace = str(n?.namespace);
  if (!kind || !name || name.length > MAX || kind.length > MAX || (namespace?.length ?? 0) > MAX) return undefined;
  return namespace ? {kind, namespace, name} : {kind, name};
}

/**
 * The name a connection end is compared by, as contracts/exceptions resolves
 * it: an object by its uid in the snapshot names, a service endpoint by its
 * Service, a host file by its Node, a node start by its node, an external
 * receiver by its own name. Nothing when the names do not give one: a
 * condition could not meet that end anyway.
 */
export function endRef(o: ObjectRef | undefined, names: Names): ExceptionRef | undefined {
  if (!o) return undefined;
  // A cloud identity is named by its own id even when it also carries the node it was reached through.
  if (o.kind === "CloudIdentity") return refOf({kind: "CloudIdentity", name: str(o.id)});
  const uid = str(o.uid);
  if (uid) return refOf(names[uid]);
  for (const k of ["service_ref", "node_ref"]) {
    const r = o[k];
    if (r && typeof r === "object" && !Array.isArray(r)) return endRef(r as ObjectRef, names);
  }
  const node = str(o.node_uid);
  if (node) return refOf(names[node]);
  if (o.kind === "Receiver") return refOf({kind: "Receiver", name: str(o.name)});
  return undefined;
}

/** What a "this connection only" request can name: its two ends and the identities it passes, ServiceAccounts first. */
export function connectionRefs(c: Connection, names: Names): {source?: ExceptionRef; target?: ExceptionRef; via: ExceptionRef[]} {
  const via: ExceptionRef[] = [];
  const seen = new Set<string>();
  for (const uid of c.via ?? []) {
    const r = refOf(names[uid]);
    const key = r && refKey(r);
    if (r && key && !seen.has(key)) { seen.add(key); via.push(r); }
  }
  via.sort((a, b) => Number(b.kind === "ServiceAccount") - Number(a.kind === "ServiceAccount"));
  return {source: endRef(c.source, names), target: endRef(c.target, names), via};
}

export const refKey = (r: ExceptionRef) => [r.kind ?? "", r.namespace ?? "", r.name ?? ""].join("/");

/** "ServiceAccount ci/ci-bot"; a field left out reads as any. */
export function refText(r: ExceptionRef): string {
  const where = r.name ? `${r.namespace ? r.namespace + "/" : ""}${r.name}` : r.namespace ? `${r.namespace} 네임스페이스 전체` : "전체";
  return `${r.kind ?? "모든 종류"} ${where}`;
}

/** The conditions of an exception, in order; empty for one on the whole path. */
export function matchLines(m: ExceptionMatch | undefined): [string, string][] {
  if (!m) return [];
  const out: [string, string][] = [];
  if (m.source) out.push(["시작", refText(m.source)]);
  if (m.via) out.push(["경유 신원", refText(m.via)]);
  if (m.target) out.push(["대상", refText(m.target)]);
  return out;
}

export const ACCEPTANCE_LABEL: Record<PathAcceptance["state"], string> = {accepted: "수용됨", partially_accepted: "일부 수용", open: "예외 미적용"};

/** Why a path some exception touches is still counted open. */
export function acceptanceNote(a: PathAcceptance): string {
  if (a.state === "accepted") return a.connections ? `승인된 예외가 연결 ${a.connections}개 모두에 적용되었습니다.` : "승인된 예외가 경로 전체에 적용되었습니다.";
  if (a.state === "open") return "승인된 예외의 조건에 맞는 연결이 없습니다.";
  if (a.why === "witnesses_incomplete") return `표시된 연결 ${a.connections}개는 모두 예외 조건에 해당하지만, 판정하지 못했거나 보존하지 않은 증인이 있어 미수용(열린) 경로로 집계합니다.`;
  return `연결 ${a.connections}개 중 ${a.matched}개만 예외 조건에 해당해 미수용(열린) 경로로 집계합니다.`;
}

/** The acceptance of a path by its key, whatever the case of the key. */
export function acceptanceOf(map: Record<string, PathAcceptance> | undefined, key: string): PathAcceptance | undefined {
  if (!map) return undefined;
  if (map[key]) return map[key];
  const low = key.toLowerCase();
  for (const [k, v] of Object.entries(map)) if (k.toLowerCase() === low) return v;
  return undefined;
}

/** accepted and partially accepted among TRUE paths; the partial ones count as open. */
export function countAcceptance(states: (PathAcceptance | undefined)[]): {accepted: number; partial: number} {
  let accepted = 0, partial = 0;
  for (const a of states) {
    if (a?.state === "accepted") accepted++;
    else if (a?.state === "partially_accepted") partial++;
  }
  return {accepted, partial};
}

/** Fired on window when an exception is approved or revoked: counts that leave accepted paths out read again. */
export const EXCEPTIONS_CHANGED = "kubeseek:exceptions-changed";
