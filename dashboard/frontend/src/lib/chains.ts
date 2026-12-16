// Identity chains as the engine's report gives them (contracts/report/
// identity-chains-v1.json, engine/docs/identity-chain-design.md): the
// attacker states the true paths connect and, per start, what it reaches.
// The engine decides every edge and every reach row; this file words them
// and follows the engine's own edges for one start, by the rules the design
// gives readers (17.4): fixed rules cost no depth, a relation or self grant
// one, at most 6, the admin ends a chain, a virtual identity has no way out.

export type ChainGrant = {namespace: string | null; role: {kind: string; name: string}; namespace_admin: boolean};
export type ChainState = {id: string; kind: string; label: string; uid: string | null; node?: string; grant?: ChainGrant};
export type ChainVia = {
  kind: string;
  definition_ref?: string;
  path_ids?: string[];
  source_use?: string;
  relation?: {source: string; target: string | null};
  grant?: ChainGrant;
};
export type ChainEdge = {from: string; to: string; via: ChainVia; models?: string[]};
export type ChainReach = {
  start: string;
  models: string[];
  admin: boolean;
  admin_depth: number | null;
  admin_chain: number[];
  reached_states: number;
  chain_only_paths: string[];
  complete: boolean;
};
export type IdentityChains = {complete: boolean; incomplete_reasons: string[]; states: ChainState[]; edges: ChainEdge[]; reach: ChainReach[]};

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : []);

/** The document, or null when it is not one: a field that does not fit is dropped, never guessed. */
export function parseChains(raw: unknown): IdentityChains | null {
  if (!isObj(raw) || !Array.isArray(raw.states) || !Array.isArray(raw.edges) || !Array.isArray(raw.reach)) return null;
  const states = raw.states.filter((s): s is ChainState => isObj(s) && typeof s.id === "string" && typeof s.kind === "string")
    .map(s => ({...s, label: typeof s.label === "string" ? s.label : s.id, uid: typeof s.uid === "string" ? s.uid : null}));
  const edges = raw.edges.filter((e): e is ChainEdge => isObj(e) && typeof e.from === "string" && typeof e.to === "string" && isObj(e.via) && typeof e.via.kind === "string")
    .map(e => ({...e, models: e.models === undefined ? undefined : strs(e.models)}));
  const reach = raw.reach.filter((r): r is ChainReach => isObj(r) && typeof r.start === "string")
    .map(r => ({
      start: r.start,
      models: strs(r.models),
      admin: r.admin === true,
      admin_depth: typeof r.admin_depth === "number" ? r.admin_depth : null,
      admin_chain: Array.isArray(r.admin_chain) ? r.admin_chain.filter((i): i is number => Number.isInteger(i)) : [],
      reached_states: typeof r.reached_states === "number" ? r.reached_states : 0,
      chain_only_paths: strs(r.chain_only_paths),
      complete: r.complete !== false,
    }));
  return {complete: raw.complete === true, incomplete_reasons: strs(raw.incomplete_reasons), states, edges, reach};
}

/** The default model first: the chains that rest on no vulnerable-environment assumption. */
export const DEFAULT_MODEL = "general-v1";
const MODEL_LABEL: Record<string, string> = {"general-v1": "일반 모델", "vulnerable-v1": "취약 환경 가정 모델"};
export const modelLabel = (m: string) => MODEL_LABEL[m] ?? m;

/** The models the reach rows name, the default first. */
export function chainModels(doc: IdentityChains): string[] {
  const all = [...new Set(doc.reach.flatMap(r => r.models))];
  return all.sort((a, b) => Number(b === DEFAULT_MODEL) - Number(a === DEFAULT_MODEL) || a.localeCompare(b));
}

export const INCOMPLETE_REASON: Record<string, string> = {
  chain_bound: "연결 수가 엔진 한도를 넘어 일부를 담지 못했습니다",
  relations_incomplete: "일부 경로의 성립 관계 목록이 완전하지 않아 연결이 빠졌을 수 있습니다",
  self_grant_not_followed: "스스로 붙인 역할(가상 신원)로 더 갈 수 있는 곳은 평가하지 않았습니다",
  self_grant_unresolved: "스스로 역할을 붙일 수 있는지 판단하지 못한 ServiceAccount가 있습니다(RBAC 수집 불완전 또는 어드미션 미정)",
  state_target_unresolved: "목표가 정해지지 않아 어떤 신원·위치를 주는지 모르는 참 경로가 있습니다",
};
export const incompleteReason = (r: string) => INCOMPLETE_REASON[r] ?? r;

/** What kind of attacker state: an identity acts through the API from anywhere, a position only from where it is. */
export type StateRole = "admin" | "identity" | "position" | "virtual";
export const ROLE_LABEL: Record<StateRole, string> = {admin: "관리자", identity: "신원", position: "위치", virtual: "가상 신원"};
export function stateRole(kind: string): StateRole {
  if (kind === "Admin") return "admin";
  if (kind === "Pod" || kind === "NodeRoot") return "position";
  if (kind === "VirtualIdentity") return "virtual";
  return "identity";
}

/** "<ns>/<name>" of a pod:/sa: id, the node of a node:/noderoot: id. */
function idTail(id: string): string {
  const at = id.indexOf(":");
  return at < 0 ? id : id.slice(at + 1);
}

const grantScope = (g: ChainGrant) => (g.namespace === null ? "클러스터 전체" : `${g.namespace} 네임스페이스`);

/** A state in Korean, by kind; the engine's label when the kind is not known here. */
export function stateLabel(s: ChainState): string {
  switch (s.kind) {
    case "Admin": return "클러스터 관리자";
    case "Pod": return `Pod ${idTail(s.id)}`;
    case "ServiceAccount": return `ServiceAccount ${idTail(s.id)}`;
    case "Node": return `노드 ${idTail(s.id)} kubelet 신원`;
    case "NodeRoot": return `노드 ${idTail(s.id)} root`;
    case "VirtualIdentity": {
      // virtual:<ns>/<sa>:<binding namespace or *>:<role kind>/<role name>
      const sa = idTail(s.id).split(":")[0];
      const g = s.grant;
      if (!g) return s.label;
      return g.namespace_admin ? `${sa} + ${grantScope(g)} 관리자` : `${sa} + ${g.role.kind} ${g.role.name} (${grantScope(g)})`;
    }
    default: return s.label;
  }
}

/** A long kubelet token path as "…/<volume>/token"; the label as it is otherwise. full is the label. */
export function shortLabel(label: string): {text: string; full: string} {
  const m = /^(HostFile [^:]*:)\/var\/lib\/kubelet\/pods\/[^/]+\/volumes\/kubernetes\.io~(?:projected|secret)\/([^/]+)\/(.+)$/.exec(label);
  return m ? {text: `${m[1]}…/${m[2]}/${m[3]}`, full: label} : {text: label, full: label};
}

/** "builtin:KubeSeek-041" → "KubeSeek-041"; a reference without a source prefix stays. */
export const definitionScenario = (ref: string) => ref.replace(/^[a-z]+:/, "");

/** "<definition_ref>/<path_id>" → the two halves. */
export function splitPathRef(ref: string): {definition: string; path: string} {
  const at = ref.lastIndexOf("/");
  return at < 0 ? {definition: ref, path: ""} : {definition: ref.slice(0, at), path: ref.slice(at + 1)};
}

const FIXED: Record<string, string> = {
  TOKEN_MOUNT: "마운트된 ServiceAccount 토큰을 읽습니다",
  NODE_CONTAINS: "노드 root로 그 노드의 Pod에 들어갑니다",
  NODE_KUBELET: "노드 root로 kubelet 자격 증명을 읽습니다",
};
/** A fixed rule's sentence; undefined for a relation or self grant (the screen words those with their path or binding). */
export const fixedRule = (kind: string): string | undefined => FIXED[kind];
export const isFixed = (kind: string) => kind in FIXED;

export const SOURCE_USE: Record<string, string> = {POSITION: "그 자리에서", IDENTITY: "그 자격 증명으로"};

/** "RoleBinding (ns)" or "ClusterRoleBinding" and the role, for a self grant. */
export function grantText(g: ChainGrant): string {
  const binding = g.namespace === null ? "ClusterRoleBinding" : `${g.namespace}의 RoleBinding`;
  return `${binding}을 스스로 만들어 ${g.role.kind} ${g.role.name}을(를) 붙입니다${g.namespace_admin ? " (네임스페이스 관리자 권한)" : ""}`;
}

const holds = (e: ChainEdge, model: string) => isFixed(e.via.kind) || (e.models ?? []).includes(model);

/** The reach rows of one model, the admin first by depth, then by what they reach. */
export function reachRows(doc: IdentityChains, model: string): ChainReach[] {
  const label = new Map(doc.states.map(s => [s.id, stateLabel(s)]));
  return doc.reach.filter(r => r.models.includes(model)).sort((a, b) =>
    Number(b.admin) - Number(a.admin) || (a.admin_depth ?? 99) - (b.admin_depth ?? 99) ||
    b.reached_states - a.reached_states || (label.get(a.start) ?? a.start).localeCompare(label.get(b.start) ?? b.start));
}

/** The edges of a reach row's shortest chain to the admin, in order; empty when it has none or a position is out of range. */
export function adminChain(doc: IdentityChains, row: ChainReach): ChainEdge[] {
  const out = row.admin_chain.map(i => doc.edges[i]);
  return out.every(Boolean) ? out : [];
}

/** A state as a name and a line under it: the object's own name first, what and where it is after. */
export function stateParts(s: ChainState): {name: string; sub: string} {
  const tail = idTail(s.id);
  const slash = tail.indexOf("/");
  const ns = slash < 0 ? "" : tail.slice(0, slash);
  const own = slash < 0 ? tail : tail.slice(slash + 1);
  switch (s.kind) {
    case "Admin": return {name: "클러스터 관리자", sub: ""};
    case "Pod": return {name: own, sub: ["Pod", ns, s.node && `노드 ${s.node}`].filter(Boolean).join(" · ")};
    case "ServiceAccount": return {name: own, sub: ["ServiceAccount", ns].filter(Boolean).join(" · ")};
    case "Node": return {name: `노드 ${tail}`, sub: "kubelet 신원"};
    case "NodeRoot": return {name: `노드 ${tail}`, sub: "root 권한"};
    case "VirtualIdentity": {
      const sa = tail.split(":")[0];
      const slashSa = sa.indexOf("/");
      const g = s.grant;
      const what = !g ? "역할을 스스로 붙인 신원" : g.namespace_admin ? `${grantScope(g)} 관리자 역할을 스스로 붙임` : `${g.role.kind} ${g.role.name}을(를) 스스로 붙임`;
      return {name: slashSa < 0 ? sa : sa.slice(slashSa + 1), sub: what};
    }
    default: return {name: s.label, sub: s.kind};
  }
}

const TAG: Record<string, string> = {TOKEN_MOUNT: "토큰 읽기", NODE_CONTAINS: "Pod 진입", NODE_KUBELET: "kubelet 자격 증명", SELF_GRANT: "역할 부여"};

/** "builtin:KubeSeek-064" → "064"; the scenario when it has no trailing number. */
export function scenarioNumber(ref: string): string {
  const m = /-(\d+)$/.exec(ref);
  return m ? m[1] : definitionScenario(ref);
}

/** The short word an edge carries on the map: a relation's scenario number, a rule's own word. */
export function edgeTag(v: ChainVia): string {
  if (v.kind === "RELATION" && v.definition_ref) return scenarioNumber(v.definition_ref);
  return TAG[v.kind] ?? v.kind;
}

export type MapNode = {id: string; members: string[]; start: boolean};
export type MapEdge = {id: string; from: string; to: string; via: ChainVia; starts: string[]};
export type AdminMap = {
  /** left to right: the farthest starts first, the admin last */
  columns: MapNode[][];
  edges: MapEdge[];
  /** per map node, the starts whose shortest admin chain passes through it */
  through: Map<string, string[]>;
};

/** Starts that take the very same route this many times or more are drawn as one box. */
export const FOLD_AT = 3;

/**
 * The shortest admin chains of one model drawn together: every state on one of them once, each
 * column as far from the admin as its longest chain puts it. Nothing is added: the boxes and
 * arrows are the engine's chain edges, starts on the very same route folded together.
 */
export function adminMap(doc: IdentityChains, model: string): AdminMap {
  const chains = reachRows(doc, model).filter(r => r.admin)
    .map(r => ({start: r.start, idx: r.admin_chain, edges: adminChain(doc, r)}))
    .filter(c => c.edges.length > 0);
  const inner = new Set(chains.flatMap(c => c.edges.map(e => e.to)));
  const routes = new Map<string, string[]>();
  for (const c of chains) {
    if (inner.has(c.start)) continue;
    const f = c.edges[0];
    const sig = `${f.to}|${f.via.kind}|${f.via.definition_ref ?? ""}|${c.idx.slice(1).join(",")}`;
    routes.set(sig, [...(routes.get(sig) ?? []), c.start]);
  }
  const folded = new Map<string, string>();
  for (const [sig, starts] of routes) if (starts.length >= FOLD_AT) for (const s of starts) folded.set(s, `group:${sig}`);
  const nodeOf = (id: string) => folded.get(id) ?? id;

  const nodes = new Map<string, MapNode>();
  const rank = new Map<string, number>();
  const edges = new Map<string, MapEdge>();
  const through = new Map<string, string[]>();
  const add = <T,>(m: Map<string, T[]>, k: string, v: T) => { const l = m.get(k) ?? []; if (!l.includes(v)) l.push(v); m.set(k, l); };
  for (const c of chains) {
    const seq = [nodeOf(c.start), ...c.edges.map(e => nodeOf(e.to))];
    seq.forEach((id, p) => {
      const node = nodes.get(id) ?? {id, members: [], start: false};
      if (p === 0) { node.start = true; if (!node.members.includes(c.start)) node.members.push(c.start); }
      else if (!node.members.length) node.members.push(id);
      nodes.set(id, node);
      rank.set(id, Math.max(rank.get(id) ?? 0, seq.length - 1 - p));
      add(through, id, c.start);
    });
    c.edges.forEach((e, i) => {
      const from = seq[i], to = seq[i + 1];
      const key = `${from}>${to}>${e.via.kind}>${e.via.definition_ref ?? ""}`;
      const edge = edges.get(key) ?? {id: key, from, to, via: e.via, starts: []};
      if (!edge.starts.includes(c.start)) edge.starts.push(c.start);
      edges.set(key, edge);
    });
  }
  for (const n of nodes.values()) n.members.sort();

  const label = new Map(doc.states.map(s => [s.id, stateLabel(s)]));
  const name = (n: MapNode) => label.get(n.members[0]) ?? n.id;
  const max = Math.max(-1, ...rank.values());
  const byRank: MapNode[][] = Array.from({length: max + 1}, () => []);
  for (const n of nodes.values()) byRank[rank.get(n.id)!].push(n);
  // each column ordered by where its arrows land, to keep them from crossing
  const y = new Map<string, number>();
  byRank.forEach((col, k) => {
    const at = (n: MapNode) => {
      const ys = [...edges.values()].filter(e => e.from === n.id && y.has(e.to)).map(e => y.get(e.to)!);
      return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : 0.5;
    };
    if (k > 0) col.sort((a, b) => at(a) - at(b) || Number(b.start) - Number(a.start) || name(a).localeCompare(name(b)));
    col.forEach((n, i) => y.set(n.id, (i + 0.5) / col.length));
  });
  return {columns: byRank.reverse(), edges: [...edges.values()], through};
}

export const MAX_DEPTH = 6;

/**
 * The states one start reaches through at least one relation edge under a model, each at its
 * least depth, with the edge it was first reached by. Its own states (itself, the tokens it
 * holds) are not listed, as reached_states does not count them.
 */
export function reachedStates(doc: IdentityChains, start: string, model: string): {id: string; depth: number; by: ChainEdge}[] {
  const out = new Map<string, ChainEdge>();
  const from = new Map<string, ChainEdge[]>();
  for (const e of doc.edges) if (holds(e, model)) from.set(e.from, [...(from.get(e.from) ?? []), e]);
  const depth = new Map<string, number>([[start, 0]]);
  // each depth closes over the fixed rules before the next relation step
  let frontier = [start];
  for (let d = 0; d <= MAX_DEPTH && frontier.length; d++) {
    const queue = [...frontier];
    const next: string[] = [];
    while (queue.length) {
      const at = queue.shift()!;
      if (at === "admin") continue;
      for (const e of from.get(at) ?? []) {
        if (depth.has(e.to)) continue;
        if (isFixed(e.via.kind)) {
          depth.set(e.to, d);
          if (d > 0) out.set(e.to, e);
          queue.push(e.to);
        } else if (d < MAX_DEPTH && !next.includes(e.to)) {
          next.push(e.to);
          out.set(e.to, e);
        }
      }
    }
    for (const id of next) if (!depth.has(id)) depth.set(id, d + 1);
    frontier = next.filter(id => depth.get(id) === d + 1);
  }
  return [...out].filter(([id]) => (depth.get(id) ?? 0) > 0).map(([id, by]) => ({id, depth: depth.get(id)!, by}))
    .sort((a, b) => a.depth - b.depth || a.id.localeCompare(b.id));
}
