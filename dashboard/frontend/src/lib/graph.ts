// The path graph drawn in the security graph sheet: the connections of a
// path that holds (digest kubeseek.report-digest.v1), source → the
// ServiceAccounts of its identity chain → target, merged into one graph.
// A connection without a target ends in a node for its effect, named in Korean
// (lib/effects.ts) with its code kept in the label; the start kinds the
// engine gives without an object (outside the cluster, a user) read as the
// HTML report names them.
import type {DigestPath, Names} from "../api/client.ts";
import {effectLabel} from "./effects.ts";
import {objectLabel, startEnd, uniqueConnections, type ObjectRef} from "./paths.ts";
import type {Candidate} from "./recommend.ts";

export type GraphNode = {
  id: string;
  kind: string;
  name: string;
  namespace?: string;
  /** Full label of the object, for details. */
  label: string;
  uid?: string;
  ref?: ObjectRef;
  effect?: boolean;
  /** A group node (groupGraph): the objects it stands for. */
  members?: GraphNode[];
  /** The assumption that supplies the object, which was not observed (digest end `assumed`). */
  assumed?: string;
};
export type GraphEdge = {
  source: string;
  target: string;
  /** Effects of the connections that end with this edge. */
  effects: string[];
  /** Part of an identity chain (the source acts as the next ServiceAccount). */
  identity: boolean;
  /** Witnesses (connections, duplicates included) that use the edge. */
  witnesses: number;
};
export type PathGraph = {nodes: GraphNode[]; edges: GraphEdge[]; starts: GraphNode[]; ends: GraphNode[]; steps: number; witnesses: number};

const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);

function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + stable((v as Record<string, unknown>)[k])).join(",")}}`;
  return JSON.stringify(v) ?? "null";
}

function refNode(end: ObjectRef, names: Names): GraphNode {
  // the same object whether or not this connection relied on its assumption
  const {assumed, ...ref} = end;
  const start = startEnd(ref, names);
  if (start) return {id: "ref:" + stable(ref), kind: start.kind, name: start.name, label: objectLabel(ref, names), ref, assumed: str(assumed)};
  const uid = str(ref.uid);
  const known = uid ? names[uid] : undefined;
  const kind = str(ref.kind) ?? str(known?.kind) ?? "객체";
  const label = objectLabel(ref, names);
  let name = str(known?.name) ?? str(ref.name);
  if (!name) {
    const rest = label.startsWith(kind + " ") ? label.slice(kind.length + 1) : label;
    name = rest.replace(/^\((.*)\)$/, "$1") || uid || kind;
  }
  const container = str(ref.container);
  if (container) name += `/${container}`;
  return {id: "ref:" + stable(ref), kind, name, namespace: str(known?.namespace) ?? str(ref.namespace), label, uid, ref, assumed: str(assumed)};
}

function viaNode(uid: string, names: Names): GraphNode {
  const known = names[uid];
  const kind = str(known?.kind) ?? "ServiceAccount";
  const name = str(known?.name) ?? uid;
  const namespace = str(known?.namespace);
  return {id: "uid:" + uid, kind, name, namespace, label: `${kind} ${namespace ? namespace + "/" : ""}${name}`, uid};
}

/** The graph of a path's connections; empty for a path without any. */
export function pathGraph(path: Pick<DigestPath, "connections" | "effect">, names: Names = {}): PathGraph {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  const add = (n: GraphNode) => {
    const had = nodes.get(n.id);
    if (!had) return nodes.set(n.id, n), n;
    had.assumed ??= n.assumed;
    return had;
  };
  let steps = 0;
  let witnesses = 0;
  for (const {connection: c, count} of uniqueConnections(path.connections)) {
    const chain: GraphNode[] = [];
    if (c.source && typeof c.source === "object") chain.push(add(refNode(c.source, names)));
    for (const v of Array.isArray(c.via) ? c.via : []) if (typeof v === "string" && v) chain.push(add(viaNode(v, names)));
    const effect = str(c.effect) ?? str(path.effect);
    if (c.target && typeof c.target === "object") chain.push(add(refNode(c.target, names)));
    else if (effect) chain.push(add({id: "effect:" + effect, kind: "효과", name: effectLabel(effect), label: effectLabel(effect) === effect ? `효과 ${effect}` : `효과 ${effectLabel(effect)} (${effect})`, effect: true}));
    witnesses += count;
    if (chain.length < 2) continue;
    steps = Math.max(steps, chain.length - 1);
    for (let i = 1; i < chain.length; i++) {
      const a = chain[i - 1].id, b = chain[i].id;
      if (a === b) continue;
      const key = a + "\u0000" + b;
      let e = edges.get(key);
      if (!e) edges.set(key, e = {source: a, target: b, effects: [], identity: false, witnesses: 0});
      e.witnesses += count;
      const last = i === chain.length - 1;
      if (last && effect && !e.effects.includes(effect)) e.effects.push(effect);
      if (!last) e.identity = true;
    }
  }
  const list = [...nodes.values()];
  const edgeList = [...edges.values()];
  const incoming = new Set(edgeList.map(e => e.target));
  const outgoing = new Set(edgeList.map(e => e.source));
  return {
    nodes: list,
    edges: edgeList,
    starts: list.filter(n => !incoming.has(n.id)),
    ends: list.filter(n => !outgoing.has(n.id) && incoming.has(n.id)),
    steps,
    witnesses,
  };
}

export type RouteStop = {node: GraphNode; more: number};

/**
 * One line through a path graph, as the engine's connections give it: from the
 * first start along the first edge out of each node to an end. A start or end
 * stop counts the other starts or ends it stands for.
 */
export function routeOf(graph: PathGraph): RouteStop[] {
  const start = graph.starts[0];
  if (!start) return [];
  const byId = new Map(graph.nodes.map(n => [n.id, n]));
  const out = new Map<string, string>();
  for (const e of graph.edges) if (!out.has(e.source)) out.set(e.source, e.target);
  const stops: RouteStop[] = [{node: start, more: graph.starts.length - 1}];
  const seen = new Set([start.id]);
  for (let id = out.get(start.id); id && !seen.has(id); id = out.get(id)) {
    seen.add(id);
    const node = byId.get(id);
    if (node) stops.push({node, more: 0});
  }
  const last = stops[stops.length - 1];
  if (stops.length > 1 && graph.ends.some(n => n.id === last.node.id)) last.more = graph.ends.length - 1;
  return stops;
}

/**
 * How a recommended fix lands on a graph node: the node is the object the
 * fix changes ("target"), the ServiceAccount whose grant it removes or
 * narrows ("identity"), or a Pod of the workload it changes ("workload";
 * matched by namespace, the controller's "name-" prefix and container,
 * since the digest names Pods but not their owners).
 */
export type MarkHow = "target" | "identity" | "workload";
export type Mark = {key: string; how: MarkHow};

const CONTROLLERS = new Set(["Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"]);
const SA_IDENTITY = /^system:serviceaccount:([^:]+):(.+)$/;

/** The nodes each candidate's fix lands on; candidates landing on none are "outside". */
export function recommendationMarks(graph: Pick<PathGraph, "nodes">, candidates: Candidate[]): {marks: Map<string, Mark[]>; outside: string[]} {
  const marks = new Map<string, Mark[]>();
  const outside: string[] = [];
  const add = (id: string, mark: Mark) => {
    const list = marks.get(id) ?? [];
    if (!list.some(m => m.key === mark.key)) list.push(mark);
    marks.set(id, list);
  };
  for (const c of candidates) {
    let hit = false;
    const objects = [...(c.targets ?? []), ...(c.changes ?? []).map(ch => ch.object).filter((o): o is NonNullable<typeof o> => !!o)];
    const uids = new Set(objects.map(o => o.uid).filter(Boolean));
    for (const n of graph.nodes) {
      if (n.uid && uids.has(n.uid)) { add(n.id, {key: c.key, how: "target"}); hit = true; }
    }
    for (const identity of c.identities ?? []) {
      const m = SA_IDENTITY.exec(identity);
      if (!m) continue;
      for (const n of graph.nodes) {
        if (n.kind === "ServiceAccount" && n.namespace === m[1] && n.name === m[2]) { add(n.id, {key: c.key, how: "identity"}); hit = true; }
      }
    }
    for (const ch of c.changes ?? []) {
      const o = ch.object;
      if (!o?.name || !o.kind || !CONTROLLERS.has(o.kind)) continue;
      for (const n of graph.nodes) {
        if (!/^Pod/.test(n.kind) || n.namespace !== o.namespace || (n.uid && uids.has(n.uid))) continue;
        const container = typeof n.ref?.container === "string" ? n.ref.container : undefined;
        const pod = container ? n.name.slice(0, -(container.length + 1)) : n.name;
        if (!pod.startsWith(o.name + "-")) continue;
        if (ch.container && container && ch.container !== container) continue;
        add(n.id, {key: c.key, how: "workload"});
        hit = true;
      }
    }
    if (!hit) outside.push(c.key);
  }
  return {marks, outside};
}

export type Grouped = {
  graph: PathGraph;
  /** Original node id → the id of the node that shows it. */
  groupOf: Map<string, string>;
  /** Group nodes made, and the objects they hold. */
  groups: number;
  grouped: number;
};

/**
 * Objects that play the same part in a path, folded into one node: the
 * same kind, the same nodes before and after them, over edges with the
 * same effects. Repeated until nothing more folds, so Pods that all read
 * the same host files become one node pointing at one node. Effect nodes
 * stay as they are; fewer than `min` alike stay apart. An edge between two
 * groups means every member of the first reaches a member of the second
 * and every member of the second is reached from one of the first.
 */
export function groupGraph(graph: PathGraph, min = 3): Grouped {
  const edgeSig = (e: GraphEdge) => `${e.identity ? "i" : "d"}:${[...e.effects].sort().join(",")}`;
  let group = new Map(graph.nodes.map(n => [n.id, n.id]));
  for (let round = 0; round < graph.nodes.length; round++) {
    const sides = new Map(graph.nodes.map(n => [n.id, {into: new Set<string>(), out: new Set<string>()}]));
    for (const e of graph.edges) {
      if (e.source === e.target || !sides.has(e.source) || !sides.has(e.target)) continue;
      sides.get(e.source)!.out.add(group.get(e.target) + "\u0001" + edgeSig(e));
      sides.get(e.target)!.into.add(group.get(e.source) + "\u0001" + edgeSig(e));
    }
    const bySig = new Map<string, string[]>();
    for (const n of graph.nodes) {
      const s = sides.get(n.id)!;
      // supplied and observed objects stay apart
      const sig = n.effect ? "effect\u0000" + n.id : [n.kind, n.assumed ?? "", [...s.into].sort().join("\u0002"), [...s.out].sort().join("\u0002")].join("\u0000");
      bySig.set(sig, [...(bySig.get(sig) ?? []), n.id]);
    }
    const next = new Map<string, string>();
    for (const ids of bySig.values()) {
      if (ids.length < min) for (const id of ids) next.set(id, id);
      else {
        const id = `group:${[...ids].sort()[0]}+${ids.length}`;
        for (const member of ids) next.set(member, id);
      }
    }
    const same = graph.nodes.every(n => next.get(n.id) === group.get(n.id));
    group = next;
    if (same) break;
  }

  const byId = new Map(graph.nodes.map(n => [n.id, n]));
  const members = new Map<string, GraphNode[]>();
  for (const n of graph.nodes) {
    const id = group.get(n.id)!;
    members.set(id, [...(members.get(id) ?? []), n]);
  }
  const nodes: GraphNode[] = [];
  let groups = 0, grouped = 0;
  for (const [id, list] of members) {
    if (list.length === 1 && id === list[0].id) { nodes.push(byId.get(id)!); continue; }
    groups++;
    grouped += list.length;
    const sorted = [...list].sort((a, b) => (a.namespace ?? "").localeCompare(b.namespace ?? "") || a.name.localeCompare(b.name, "en", {numeric: true}));
    const spaces = new Set(sorted.map(n => n.namespace ?? ""));
    const kind = sorted[0].kind;
    nodes.push({
      id,
      kind,
      name: `${kind} ${sorted.length}개`,
      namespace: spaces.size === 1 ? sorted[0].namespace : undefined,
      label: `${kind} ${sorted.length}개: ${sorted.slice(0, 5).map(n => n.name).join(", ")}${sorted.length > 5 ? ` 외 ${sorted.length - 5}` : ""}`,
      members: sorted,
      assumed: sorted[0].assumed,
    });
  }
  const edges = new Map<string, GraphEdge>();
  for (const e of graph.edges) {
    const a = group.get(e.source), b = group.get(e.target);
    if (!a || !b || a === b) continue;
    const key = a + "\u0000" + b;
    let q = edges.get(key);
    if (!q) edges.set(key, q = {source: a, target: b, effects: [], identity: false, witnesses: 0});
    q.witnesses += e.witnesses;
    q.identity ||= e.identity;
    for (const effect of e.effects) if (!q.effects.includes(effect)) q.effects.push(effect);
  }
  const edgeList = [...edges.values()];
  const incoming = new Set(edgeList.map(e => e.target));
  const outgoing = new Set(edgeList.map(e => e.source));
  return {
    graph: {
      nodes,
      edges: edgeList,
      starts: nodes.filter(n => !incoming.has(n.id)),
      ends: nodes.filter(n => !outgoing.has(n.id) && incoming.has(n.id)),
      steps: graph.steps,
      witnesses: graph.witnesses,
    },
    groupOf: group,
    groups,
    grouped,
  };
}

/** Marks moved onto the nodes that show them (a group gets its members' marks). */
export function groupMarks(marks: Map<string, Mark[]>, groupOf: Map<string, string>): Map<string, Mark[]> {
  const out = new Map<string, Mark[]>();
  for (const [id, list] of marks) {
    const to = groupOf.get(id) ?? id;
    const have = out.get(to) ?? [];
    for (const m of list) if (!have.some(h => h.key === m.key)) have.push(m);
    out.set(to, have);
  }
  return out;
}

/**
 * What runs through one node: the nodes that lead to it, the nodes it leads
 * to, and the edges among those on each side. An edge that skips the node
 * (from something before it straight to something after it) is not part.
 */
export function traceThrough(graph: Pick<PathGraph, "edges">, id: string): {nodes: Set<string>; edges: Set<string>} {
  const walk = (forward: boolean) => {
    const seen = new Set([id]);
    const queue = [id];
    while (queue.length) {
      const at = queue.shift()!;
      for (const e of graph.edges) {
        const [from, to] = forward ? [e.source, e.target] : [e.target, e.source];
        if (from === at && !seen.has(to)) { seen.add(to); queue.push(to); }
      }
    }
    return seen;
  };
  const before = walk(false), after = walk(true);
  const edges = new Set(graph.edges.filter(e => (before.has(e.source) && before.has(e.target)) || (after.has(e.source) && after.has(e.target))).map(edgeKey));
  return {nodes: new Set([...before, ...after]), edges};
}

export const edgeKey = (e: Pick<GraphEdge, "source" | "target">) => e.source + "\u0000" + e.target;

export type Point = {x: number; y: number};

const MAX_ROWS = 6;

/**
 * How big nodes may be on screen, by how many are shown: a two-node path draws
 * them large, a sixty-node tree smaller, and neither end goes past readable.
 * Fitting a tree stays inside the band (a tree too big for it opens at its start
 * and is panned; a path is always shown whole, see containView); zooming by hand moves the layout while the glyphs (circle, icon, labels)
 * only follow a little past the band, so the gaps change more than the nodes.
 */
export function sizeBand(count: number): {min: number; max: number} {
  const t = Math.min(1, Math.max(0, Math.log(Math.max(count, 1) / 3) / Math.log(60 / 3)));
  return {min: 0.74 - 0.18 * t, max: 1 - 0.25 * t};
}

/** Extra scale for a node's glyph at view scale `scale` among `count` nodes. */
export function glyphScale(scale: number, count: number): number {
  const band = sizeBand(count);
  return Math.min(band.max * 1.2, Math.max(band.min * 0.75, scale)) / scale;
}

export type Bounds = {left: number; right: number; top: number; bottom: number};

/**
 * The view that fits `b` into width×height at a readable scale. When the graph is
 * still too big, it opens at its start: the left edge for left-to-right paths
 * (startX), the top for top-down trees, centred on the other axis.
 */
export function fitView(b: Bounds, width: number, height: number, startX: boolean, count: number): {x: number; y: number; scale: number} {
  const w = b.right - b.left, h = b.bottom - b.top;
  const band = sizeBand(count);
  const scale = Math.max(band.min, Math.min(band.max, width / w, height / h));
  const x = w * scale > width && startX ? 16 - b.left * scale : (width - w * scale) / 2 - b.left * scale;
  const y = h * scale > height ? 16 - b.top * scale : (height - h * scale) / 2 - b.top * scale;
  return {x, y, scale};
}

/** The space a path layout's stations and their labels take. */
export function pathBounds(layout: Map<string, Point>): Bounds {
  const points = [...layout.values()];
  return {
    left: Math.min(...points.map(p => p.x)) - 110, right: Math.max(...points.map(p => p.x)) + 110,
    top: Math.min(...points.map(p => p.y)) - 60, bottom: Math.max(...points.map(p => p.y)) + 110,
  };
}

/**
 * The view that shows all of `b` in width×height, centred: a path is short
 * enough to be read whole, so it is never left for the reader to pan to. A
 * small path stops at the top of the readable band instead of filling the box.
 */
export function containView(b: Bounds, width: number, height: number, count: number): {x: number; y: number; scale: number} {
  const w = b.right - b.left, h = b.bottom - b.top;
  const scale = Math.max(0.05, Math.min(sizeBand(count).max, width / w, height / h));
  return {x: (width - w * scale) / 2 - b.left * scale, y: (height - h * scale) / 2 - b.top * scale, scale};
}

/**
 * The path layout whose fold height lets it be drawn largest in width×height:
 * a wide box folds a long layer into more, shorter columns, a tall box into
 * fewer, taller ones. Ties keep the usual six rows.
 */
export function pathLayoutFor(graph: Pick<PathGraph, "nodes" | "edges">, width: number, height: number): Map<string, Point> {
  let best = pathLayout(graph), score = 0;
  for (const rows of [MAX_ROWS, 5, 4, 3, 2, 7, 8, 9, 10]) {
    const layout = rows === MAX_ROWS ? best : pathLayout(graph, rows);
    const b = pathBounds(layout);
    const s = Math.min(1, width / (b.right - b.left), height / (b.bottom - b.top));
    if (s > score + 0.01) { best = layout; score = s; }
  }
  return best;
}

/**
 * Columns by depth from the starts (longest path); rows within a column by
 * the mean row of their predecessors, then by where they lead, then name.
 * Nodes on a cycle keep the column they reached. Spacing as in the
 * dashboard before the rewrite (198 across, 172 down).
 */
export function pathLayout(graph: Pick<PathGraph, "nodes" | "edges">, foldRows = MAX_ROWS): Map<string, Point> {
  const byId = new Map(graph.nodes.map(n => [n.id, n]));
  const incoming = new Map(graph.nodes.map(n => [n.id, 0]));
  const outgoing = new Map<string, string[]>();
  const predecessors = new Map<string, string[]>();
  for (const e of graph.edges) {
    if (!byId.has(e.source) || !byId.has(e.target) || e.source === e.target) continue;
    incoming.set(e.target, (incoming.get(e.target) ?? 0) + 1);
    outgoing.set(e.source, [...(outgoing.get(e.source) ?? []), e.target]);
    predecessors.set(e.target, [...(predecessors.get(e.target) ?? []), e.source]);
  }
  const queue = graph.nodes.filter(n => incoming.get(n.id) === 0).map(n => n.id);
  const depth = new Map(graph.nodes.map(n => [n.id, 0]));
  while (queue.length) {
    const id = queue.shift()!;
    for (const next of outgoing.get(id) ?? []) {
      depth.set(next, Math.max(depth.get(next) ?? 0, (depth.get(id) ?? 0) + 1));
      incoming.set(next, (incoming.get(next) ?? 0) - 1);
      if (incoming.get(next) === 0) queue.push(next);
    }
  }
  const layers = new Map<number, GraphNode[]>();
  for (const n of graph.nodes) {
    const col = depth.get(n.id) ?? 0;
    layers.set(col, [...(layers.get(col) ?? []), n]);
  }
  const terminalKey = (id: string, seen = new Set<string>()): string => {
    const node = byId.get(id);
    if (!node) return id;
    if (seen.has(id)) return node.name;
    const next = outgoing.get(id) ?? [];
    if (!next.length) return node.name;
    const visited = new Set(seen).add(id);
    return next.map(child => terminalKey(child, visited)).sort()[0] ?? node.name;
  };
  // A layer taller than foldRows folds into side-by-side columns, so a
  // path that fans out to many objects stays readable when fitted.
  const positions = new Map<string, Point>();
  const ranks = new Map<string, number>();
  const maxRows = Math.min(foldRows,Math.max(1, ...[...layers.values()].map(items => items.length)));
  let x = 0;
  for (const [, items] of [...layers].sort(([a], [b]) => a - b)) {
    const rank = (n: GraphNode) => {
      const prior = (predecessors.get(n.id) ?? []).map(id => ranks.get(id)).filter((x): x is number => x !== undefined);
      return prior.length ? prior.reduce((s, x) => s + x, 0) / prior.length : 0;
    };
    items.sort((a, b) => rank(a) - rank(b) || terminalKey(a.id).localeCompare(terminalKey(b.id)) || a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
    const folds = Math.ceil(items.length / foldRows);
    items.forEach((n, i) => {
      const fold = Math.floor(i / foldRows), row = i % foldRows;
      const rows = Math.min(foldRows, items.length - fold * foldRows);
      ranks.set(n.id, i);
      positions.set(n.id, {x: 125 + (x + fold) * 198, y: 130 + (maxRows - rows) * 86 + row * 172});
    });
    x += folds;
  }
  return positions;
}
