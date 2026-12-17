// Asset structure from the evaluation's snapshot (GET .../assets): the
// Namespace → owner → Pod hierarchy, Service → Pod selection, and
// which paths of the evaluation go through each asset. Nothing here judges
// security; it arranges what the collector recorded.
import type {Asset, DigestPath, Project} from "../api/client.ts";
import {kindFamily} from "./kind-color.ts";

export type Point = {x: number; y: number};
/** `members`: a node of the structure view that stands for several Pods of one workload (foldStructure). */
export type AssetNode = {id: string; kind: string; name: string; namespace?: string; asset?: Asset; members?: string[]};
export type AssetEdge = {id: string; source: string; target: string; label: "PARENT" | "SELECTS_POD"};
export type AssetGraph = {
  nodes: AssetNode[];
  byId: Map<string, AssetNode>;
  /** Child id → parent id: owner when the owner is in the snapshot, else namespace; cluster-scoped assets have none. */
  parent: Map<string, string>;
  children: Map<string, string[]>;
  /** Service → Pod, by the Service's selector over Pods of its namespace. */
  selects: AssetEdge[];
};

/** Kinds the structure graph shows without "권한·구성·공통 자산". */
export const STRUCTURE_KINDS = ["Namespace", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob", "Pod", "Service", "Ingress"];

export function selectorMatches(selector: Record<string, string> | undefined, labels: Record<string, string>): boolean {
  if (!selector) return false;
  const keys = Object.keys(selector);
  return keys.length > 0 && keys.every(k => labels[k] === selector[k]);
}

/** An evaluation is one cluster: namespaces and cluster-scoped assets are roots, with no cluster node above them. */
export function assetGraph(assets: Asset[]): AssetGraph {
  const nodes: AssetNode[] = [];
  const byId = new Map<string, AssetNode>();
  const namespaces = new Map<string, string>();
  for (const a of assets) {
    const node: AssetNode = {id: a.uid, kind: a.kind, name: a.name, namespace: a.namespace, asset: a};
    if (byId.has(node.id)) continue;
    nodes.push(node);
    byId.set(node.id, node);
    if (a.kind === "Namespace" && !a.namespace) namespaces.set(a.name, a.uid);
  }
  // A namespace whose object was not collected still groups its assets.
  for (const a of assets) {
    if (a.namespace && !namespaces.has(a.namespace)) {
      const node: AssetNode = {id: "namespace:" + a.namespace, kind: "Namespace", name: a.namespace};
      namespaces.set(a.namespace, node.id);
      nodes.push(node);
      byId.set(node.id, node);
    }
  }
  // Kubernetes keeps a Service's Endpoints under the Service's own name, without an owner reference.
  const services = new Map<string, string>();
  for (const a of assets) if (a.kind === "Service" && a.namespace) services.set(`${a.namespace}/${a.name}`, a.uid);
  const parent = new Map<string, string>();
  for (const node of nodes) {
    const owners = node.asset?.owners ?? [];
    const owner = (owners.find(o => o.controller && byId.has(o.uid)) ?? owners.find(o => byId.has(o.uid)))?.uid
      ?? (node.kind === "Endpoints" && node.namespace ? services.get(`${node.namespace}/${node.name}`) : undefined);
    if (owner && owner !== node.id) parent.set(node.id, owner);
    else if (node.namespace) parent.set(node.id, namespaces.get(node.namespace)!);
  }
  // Ownership cycles (malformed input) fall back to the namespace, or to no parent.
  for (const node of nodes) {
    const seen = new Set<string>();
    let id: string | undefined = node.id;
    while (id && parent.has(id)) {
      if (seen.has(id)) {
        if (node.namespace) parent.set(node.id, namespaces.get(node.namespace)!);
        else parent.delete(node.id);
        break;
      }
      seen.add(id);
      id = parent.get(id);
    }
  }
  const children = new Map<string, string[]>();
  for (const [child, p] of parent) children.set(p, [...(children.get(p) ?? []), child]);
  const pods = assets.filter(a => a.kind === "Pod");
  const selects: AssetEdge[] = [];
  for (const s of assets) {
    if (s.kind !== "Service" || !s.selector) continue;
    for (const p of pods) {
      if (p.namespace === s.namespace && selectorMatches(s.selector, p.labels)) selects.push({id: `select:${s.uid}:${p.uid}`, source: s.uid, target: p.uid, label: "SELECTS_POD"});
    }
  }
  return {nodes, byId, parent, children, selects};
}

/** Ids of the node and everything under it (children, and selected Pods when given). */
export function branchIds(root: string, children: Map<string, string[]>): Set<string> {
  const ids = new Set<string>();
  const pending = [root];
  while (pending.length) {
    const id = pending.pop()!;
    if (ids.has(id)) continue;
    ids.add(id);
    pending.push(...(children.get(id) ?? []));
  }
  return ids;
}

export function ancestors(id: string, parent: Map<string, string>): string[] {
  const out: string[] = [];
  const seen = new Set([id]);
  let p = parent.get(id);
  while (p && !seen.has(p)) {
    out.push(p);
    seen.add(p);
    p = parent.get(p);
  }
  return out;
}

/** Id prefix of a Pod group node; the rest is the workload's id. */
export const POD_GROUP = "pods:";
/** Id prefix of a group of same-kind common assets under one parent (foldStructure). */
export const KIND_GROUP = "kinds:";
export const kindGroupId = (parent: string, kind: string) => `${KIND_GROUP}${parent}|${kind}`;
/** The kind group a common asset folds into: under its parent as the view draws it. */
export function kindGroupOf(node: AssetNode, parent: Map<string, string>): string | undefined {
  if (STRUCTURE_KINDS.includes(node.kind)) return undefined;
  return kindGroupId(parent.get(node.id) ?? "", node.kind);
}

/** ReplicaSets the structure view steps over: those a shown Deployment owns. */
export function foldedReplicaSets(nodes: AssetNode[], parentOf: Map<string, string>, byId: Map<string, AssetNode>): Set<string> {
  return new Set(nodes.filter(n => n.kind === "ReplicaSet" && byId.get(parentOf.get(n.id) ?? "")?.kind === "Deployment").map(n => n.id));
}

/** The workload a Pod's group hangs from in the structure view: its owner, or the Deployment over its ReplicaSet. */
export function podWorkload(id: string, parentOf: Map<string, string>, byId: Map<string, AssetNode>): string | undefined {
  const owner = parentOf.get(id);
  if (!owner) return undefined;
  const node = byId.get(owner);
  if (!node || node.kind === "Namespace") return undefined;
  const above = parentOf.get(owner);
  return node.kind === "ReplicaSet" && byId.get(above ?? "")?.kind === "Deployment" ? above : owner;
}

export type StructureView = {nodes: AssetNode[]; parent: Map<string, string>; selects: AssetEdge[]};

/**
 * The structure graph folds what is read as a whole rather than one by one:
 * a Deployment's ReplicaSets step aside, so its Pods hang from the Deployment,
 * and two or more Pods of one workload become one node that carries their count
 * (`members`). A workload in `open` shows its Pods one by one. Service → Pod
 * selections point at the group that holds the Pod. Pods without a workload
 * (directly under their namespace) stay one by one.
 * Common assets (the kinds outside STRUCTURE_KINDS: NetworkPolicies, Roles,
 * Secrets…) with nothing under them fold the same way: two or more of one kind
 * under one parent become one node, whatever the kind; a group id in `open`
 * (kindGroupId) shows them one by one.
 */
/** Parents as the structure view draws them: a stepped-over ReplicaSet's children hang from its Deployment. */
export function foldedParent(nodes: AssetNode[], graph: AssetGraph): Map<string, string> {
  const skipped = foldedReplicaSets(nodes, graph.parent, graph.byId);
  const parent = new Map(graph.parent);
  for (const [child, p] of graph.parent) if (skipped.has(p)) parent.set(child, graph.parent.get(p)!);
  return parent;
}

export function foldStructure(nodes: AssetNode[], graph: AssetGraph, open: Set<string>): StructureView {
  const skipped = foldedReplicaSets(nodes, graph.parent, graph.byId);
  const parent = foldedParent(nodes, graph);
  const kept = nodes.filter(n => !skipped.has(n.id));
  const pods = new Map<string, AssetNode[]>();
  for (const n of kept) {
    if (n.kind !== "Pod") continue;
    const w = podWorkload(n.id, graph.parent, graph.byId);
    if (w && !open.has(w)) pods.set(w, [...(pods.get(w) ?? []), n]);
  }
  const groupOf = new Map<string, string>();
  const groups = new Map<string, AssetNode>();
  for (const [w, members] of pods) {
    if (members.length < 2) continue;
    const id = POD_GROUP + w;
    groups.set(members[0].id, {id, kind: "Pod", name: `Pod ${members.length}개`, namespace: members[0].namespace, members: members.map(m => m.id)});
    parent.set(id, w);
    for (const m of members) groupOf.set(m.id, id);
  }
  const hasChildren = new Set<string>();
  for (const n of kept) { const p = parent.get(n.id); if (p) hasChildren.add(p); }
  const common = new Map<string, AssetNode[]>();
  for (const n of kept) {
    const id = hasChildren.has(n.id) ? undefined : kindGroupOf(n, parent);
    if (id && !open.has(id)) common.set(id, [...(common.get(id) ?? []), n]);
  }
  for (const [id, members] of common) {
    if (members.length < 2) continue;
    groups.set(members[0].id, {id, kind: members[0].kind, name: `${members[0].kind} ${members.length}개`, namespace: members[0].namespace, members: members.map(m => m.id)});
    const p = parent.get(members[0].id);
    if (p) parent.set(id, p);
    for (const m of members) groupOf.set(m.id, id);
  }
  const out: AssetNode[] = [];
  for (const n of kept) {
    const group = groups.get(n.id);
    if (group) out.push(group);
    else if (!groupOf.has(n.id)) out.push(n);
  }
  const selects = new Map<string, AssetEdge>();
  for (const e of graph.selects) {
    const target = groupOf.get(e.target) ?? e.target;
    const id = `select:${e.source}:${target}`;
    if (!selects.has(id)) selects.set(id, {...e, id, target});
  }
  return {nodes: out, parent, selects: [...selects.values()]};
}

/**
 * Lines of at most 14 characters, so a label stays inside its node's column
 * (200 units apart); the full name is in the node's tooltip and detail.
 * The kind is printed under the label, so a trailing "-deployment" or
 * "-service" that repeats it is left off. A generated name (Pod, ReplicaSet,
 * or one ending in a hash) keeps its start and its end on one line, where
 * siblings differ; any other name breaks after a hyphen onto a second line,
 * and only a name too long for two lines is cut.
 */
export function nameLines(name: string, kind = ""): string[] {
  const tail = "-" + kind.toLowerCase();
  const base = kind && name.toLowerCase().endsWith(tail) && name.length - tail.length >= 3 ? name.slice(0, -tail.length) : name;
  if (base.length <= 14) return [base];
  const generated = ["Pod", "ReplicaSet"].includes(kind) || /-[a-z0-9]*\d[a-z0-9]*$/.test(base);
  if (generated) return [base.slice(0, 8) + "…" + base.slice(-5)];
  const hyphen = base.lastIndexOf("-", 13);
  const cut = hyphen >= 4 ? hyphen + 1 : 14;
  const rest = base.slice(cut);
  return [base.slice(0, cut), rest.length <= 14 ? rest : rest.slice(0, 13) + "…"];
}

/**
 * `k` is the node glyph's extra scale (glyphScale): the edge stops at the scaled circle and labels.
 * `from`, when given, is how far from `a` the edge starts (a satellite has no label below it).
 */
export function edgePath(a: Point, b: Point, k = 1, from?: number): string {
  if (Math.abs(b.y - a.y) >= 200) {
    const direction = Math.sign(b.y - a.y);
    const startY = a.y + direction * (from ?? (direction > 0 ? 132 : 56) * k);
    const endY = b.y - direction * (direction > 0 ? 56 : 132) * k;
    const mid = (startY + endY) / 2;
    return `M ${a.x} ${startY} C ${a.x} ${mid},${b.x} ${mid},${b.x} ${endY}`;
  }
  const direction = Math.sign(b.x - a.x) || 1;
  const startX = a.x + direction * (from ?? 56 * k);
  const endX = b.x - direction * 48 * k;
  const mid = (startX + endX) / 2;
  return `M ${startX} ${a.y} C ${mid} ${a.y},${mid} ${b.y},${endX} ${b.y}`;
}

/** Siblings on a row group by kind in this order, then by name; kinds not listed follow, by kind name. */
const KIND_ORDER = ["Namespace", "Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job", "ReplicaSet", "Pod", "Service", "Ingress"];
const kindRank = (kind: string) => {
  const i = KIND_ORDER.indexOf(kind);
  return i < 0 ? KIND_ORDER.length : i;
};
export const compareNodes = (a: AssetNode, b: AssetNode) =>
  (a.namespace ?? "").localeCompare(b.namespace ?? "") || kindRank(a.kind) - kindRank(b.kind) || a.kind.localeCompare(b.kind)
  || a.name.localeCompare(b.name, "ko", {numeric: true}) || a.id.localeCompare(b.id);

/** An attached Service is drawn as a small satellite of its workload's circle. */
export const SATELLITE_SCALE = 0.42;

/**
 * Where the index-th Service attached to a workload sits: right of the workload's
 * circle, clear of its path badge (upper right) and expand button (lower right),
 * inside its 200-unit column for up to three. `glyph` is the node glyph scale.
 */
export function satellitePoint(workload: Point, index: number, glyph = 1): Point {
  // three to a column, top down beside the circle and its label; a fourth starts a second column
  return {x: workload.x + (92 + Math.floor(index / 3) * 44) * glyph, y: workload.y + (-14 + (index % 3) * 46) * glyph};
}

/**
 * Services that sit beside a workload instead of in their namespace's row: a shown
 * Service goes next to the shown sibling (same parent in the tree) that holds most
 * of the Pods it selects. A Service that selects nothing shown keeps its own place.
 * The Service's Endpoints and EndpointSlices follow it. Returns satellite id → workload id.
 */
export function serviceAnchors(nodes: AssetNode[], parentOf: Map<string, string>, selects: AssetEdge[]): Map<string, string> {
  const shown = new Set(nodes.map(n => n.id));
  const layoutParent = (id: string) => ancestors(id, parentOf).find(a => shown.has(a));
  const out = new Map<string, string>();
  for (const service of nodes) {
    if (service.kind !== "Service") continue;
    const home = layoutParent(service.id);
    if (!home) continue;
    const votes = new Map<string, number>();
    for (const e of selects) {
      if (e.source !== service.id) continue;
      const chain = [e.target, ...ancestors(e.target, parentOf)];
      // the first shown asset below `home` on the Pod's owner chain hangs from `home` too
      let sibling: string | undefined;
      for (let i = chain.indexOf(home) - 1; i >= 0 && !sibling; i--) if (shown.has(chain[i])) sibling = chain[i];
      if (sibling && sibling !== service.id) votes.set(sibling, (votes.get(sibling) ?? 0) + 1);
    }
    let best: string | undefined;
    for (const [id, n] of votes) if (!best || n > votes.get(best)!) best = id;
    if (best) out.set(service.id, best);
  }
  // A Service's Endpoints and EndpointSlices go with it, as satellites of the same workload.
  for (const node of nodes) {
    if (node.kind !== "Endpoints" && node.kind !== "EndpointSlice") continue;
    const service = layoutParent(node.id);
    const workload = service && out.get(service);
    if (workload) out.set(node.id, workload);
  }
  return out;
}

/** Workload id → the Services attached to it (serviceAnchors), in display order. */
export function attachedServices(nodes: AssetNode[], anchors: Map<string, string>): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const node of [...nodes].sort(compareNodes)) {
    const w = anchors.get(node.id);
    if (w) out.set(w, [...(out.get(w) ?? []), node.id]);
  }
  return out;
}

/** Families whose leaf assets share a column instead of one column each (lib/kind-color.ts). */
const STACKED = new Set(["identity", "config"]);
/** Vertical step between stacked assets, and how many go in one column before the next. */
export const STACK_STEP = 200;
export const STACK_ROWS = 4;

/**
 * ServiceAccounts, Roles, Secrets, ConfigMaps and the like hang from their namespace
 * with nothing under them, one column each. Leaf assets of the 권한·신원 and 설정·시크릿
 * families that share a parent stack in one column per family instead (STACK_ROWS
 * high, then a further column). Returns the first of each stack → the rest, in order.
 */
export function kindStacks(nodes: AssetNode[], parentOf: Map<string, string>, anchors = new Map<string, string>()): Map<string, string[]> {
  const shown = new Set(nodes.map(n => n.id));
  const parentIn = (id: string) => {
    const p = ancestors(id, parentOf).find(a => shown.has(a));
    return p ? anchors.get(p) ?? p : "";
  };
  const withChildren = new Set<string>();
  for (const n of nodes) if (!anchors.has(n.id)) withChildren.add(parentIn(n.id));
  const groups = new Map<string, string[]>();
  for (const n of [...nodes].sort(compareNodes)) {
    const family = kindFamily(n.kind);
    if (anchors.has(n.id) || STRUCTURE_KINDS.includes(n.kind) || withChildren.has(n.id) || !STACKED.has(family)) continue;
    const key = `${parentIn(n.id)}\u0000${family}`;
    groups.set(key, [...(groups.get(key) ?? []), n.id]);
  }
  const out = new Map<string, string[]>();
  for (const ids of groups.values()) if (ids.length > 1) out.set(ids[0], ids.slice(1));
  return out;
}

/** Where the k-th asset of a stack sits (k = 0 is its first, placed by the tree). */
export function stackPoint(first: Point, k: number): Point {
  return {x: first.x + Math.floor(k / STACK_ROWS) * 200, y: first.y + (k % STACK_ROWS) * STACK_STEP};
}

/**
 * Top-down tree layout: each subtree packed against its left sibling by
 * depth contour, parents centered over their children, one row per depth.
 * A node whose parent is not shown hangs from its nearest shown ancestor.
 * Siblings stay on one row however many there are; the canvas scrolls and fits.
 * A Service in `anchors` is a satellite of its workload (satellitePoint) and takes
 * no column; what it owns (EndpointSlices, with common assets) hangs under the workload.
 * Leaf permission and config assets stack in a column per family (kindStacks).
 */
export function structureLayout(nodes: AssetNode[], parentOf: Map<string, string>, anchors = new Map<string, string>()): Map<string, Point> {
  const shown = new Set(nodes.map(n => n.id));
  const ordered = [...nodes].sort(compareNodes);
  const stacks = kindStacks(nodes, parentOf, anchors);
  const stacked = new Set([...stacks.values()].flat());
  const parents = new Map<string, string>();
  for (const node of ordered) {
    if (anchors.has(node.id) || stacked.has(node.id)) continue;
    const p = ancestors(node.id, parentOf).find(id => shown.has(id));
    if (p) parents.set(node.id, anchors.get(p) ?? p);
  }
  const children = new Map<string, AssetNode[]>();
  for (const node of ordered) {
    const p = parents.get(node.id);
    if (p) children.set(p, [...(children.get(p) ?? []), node]);
  }
  const satellites = attachedServices(ordered, anchors);
  function branch(node: AssetNode): {points: Map<string, Point>; left: number[]; right: number[]} {
    const points = new Map<string, Point>([[node.id, {x: 0, y: 0}]]);
    // right contour by depth below this node (1 = its children's row)
    const right: number[] = [];
    const firstXs: number[] = [];
    for (const child of children.get(node.id) ?? []) {
      const tree = branch(child);
      let offset = 0;
      if (firstXs.length) for (let depth = 0; depth < tree.left.length; depth++) if (right[depth + 1] !== undefined) offset = Math.max(offset, right[depth + 1] + 200 - tree.left[depth]);
      firstXs.push(offset);
      for (const [id, point] of tree.points) points.set(id, {x: point.x + offset, y: point.y + 1});
      tree.right.forEach((value, depth) => { right[depth + 1] = Math.max(right[depth + 1] ?? -Infinity, value + offset); });
    }
    const center = firstXs.length ? (firstXs[0] + firstXs[firstXs.length - 1]) / 2 : 0;
    for (const [id, point] of points) if (id !== node.id) point.x -= center;
    const left: number[] = [];
    const bounds: number[] = [];
    for (const point of points.values()) {
      const depth = point.y;
      left[depth] = Math.min(left[depth] ?? Infinity, point.x);
      bounds[depth] = Math.max(bounds[depth] ?? -Infinity, point.x);
    }
    // one column of three satellites fits; each further column pushes the next sibling right
    bounds[0] += Math.max(0, Math.ceil((satellites.get(node.id)?.length ?? 0) / 3) - 1) * 44;
    // a stack reaches about three rows down and may take further columns: keep them clear
    const stack = stacks.get(node.id);
    if (stack) {
      const width = (Math.ceil((stack.length + 1) / STACK_ROWS) - 1) * 200;
      for (let depth = 0; depth <= 3; depth++) {
        left[depth] = Math.min(left[depth] ?? 0, 0);
        bounds[depth] = Math.max(bounds[depth] ?? -Infinity, width);
      }
    }
    return {points, left, right: bounds};
  }
  const result = new Map<string, Point>();
  let cursor = 80;
  for (const root of ordered.filter(node => !parents.has(node.id) && !anchors.has(node.id) && !stacked.has(node.id))) {
    const tree = branch(root);
    const left = Math.min(...tree.left);
    const right = Math.max(...tree.right);
    for (const [id, point] of tree.points) result.set(id, {x: cursor + point.x - left, y: point.y});
    cursor += right - left + 200;
  }
  // Wider rows get longer curves; every node of one depth stays on its row.
  const gaps: number[] = [];
  const rows = [120];
  for (const [id, group] of children) {
    const depth = result.get(id)!.y;
    const xs = group.map(child => result.get(child.id)!.x);
    gaps[depth] = Math.max(gaps[depth] || 220, 220 + Math.min(160, (Math.max(...xs) - Math.min(...xs)) / 8));
  }
  const maxDepth = Math.max(0, ...[...result.values()].map(point => point.y));
  for (let depth = 0; depth < maxDepth; depth++) rows[depth + 1] = rows[depth] + (gaps[depth] || 220);
  for (const point of result.values()) point.y = rows[point.y];
  for (const [workload, ids] of satellites) {
    const at = result.get(workload);
    if (at) ids.forEach((id, index) => result.set(id, satellitePoint(at, index)));
  }
  for (const [first, rest] of stacks) {
    const at = result.get(first);
    if (at) rest.forEach((id, index) => result.set(id, stackPoint(at, index + 1)));
  }
  return result;
}

/** Parent, children and selection neighbors of one asset, in display order. */
export function neighborhood(graph: AssetGraph, id: string): {upper: AssetNode[]; selected?: AssetNode; lower: AssetNode[]; edges: AssetEdge[]} {
  const selected = graph.byId.get(id);
  if (!selected) return {upper: [], lower: [], edges: []};
  const upper = new Set<string>();
  const lower = new Set<string>();
  const edges: AssetEdge[] = [];
  const p = graph.parent.get(id);
  if (p) {
    upper.add(p);
    edges.push({id: `parent:${p}:${id}`, source: p, target: id, label: "PARENT"});
  }
  for (const c of graph.children.get(id) ?? []) {
    lower.add(c);
    edges.push({id: `parent:${id}:${c}`, source: id, target: c, label: "PARENT"});
  }
  for (const e of graph.selects) {
    if (e.target === id && !upper.has(e.source)) { upper.add(e.source); edges.push(e); }
    else if (e.source === id && !lower.has(e.target)) { lower.add(e.target); edges.push(e); }
  }
  const pick = (ids: Set<string>) => [...ids].map(x => graph.byId.get(x)!).filter(Boolean).sort(compareNodes);
  return {upper: pick(upper), selected, lower: pick(lower), edges};
}

/** Uids each path's connections touch (source, via, target). */
export function pathUIDs(path: DigestPath): Set<string> {
  const uids = new Set<string>();
  for (const c of path.connections ?? []) {
    const s = c.source?.uid;
    const t = c.target?.uid;
    if (typeof s === "string") uids.add(s);
    if (typeof t === "string") uids.add(t);
    for (const v of c.via ?? []) uids.add(v);
  }
  return uids;
}

export function pathsByAsset(paths: DigestPath[]): Map<string, DigestPath[]> {
  const out = new Map<string, DigestPath[]>();
  for (const p of paths) for (const uid of pathUIDs(p)) out.set(uid, [...(out.get(uid) ?? []), p]);
  return out;
}

export type StartNamespace = {namespace: string; reason: string; basis: "paths" | "pods" | "default" | "all"};

/**
 * Where the asset structure opens: the namespace the most TRUE paths pass through
 * (a path counted once per namespace it touches, a Namespace object as its own,
 * as the dashboard's "위험이 모인 네임스페이스"); with no TRUE path, the namespace with
 * the most Pods outside `system`; then default; then all.
 */
export function startNamespace(
  nodes: Pick<AssetNode, "id" | "kind" | "name" | "namespace">[],
  byAsset: Map<string, Pick<DigestPath, "scenario" | "path" | "value">[]>,
  system: string[],
): StartNamespace {
  const byUid = new Map(nodes.map(n => [n.id, n]));
  const reached = new Map<string, Set<string>>();
  for (const [uid, list] of byAsset) {
    const n = byUid.get(uid);
    const ns = n ? (n.kind === "Namespace" ? n.name : n.namespace) : undefined;
    if (!ns) continue;
    for (const p of list) if (p.value === "TRUE") {
      let set = reached.get(ns);
      if (!set) reached.set(ns, set = new Set());
      set.add(`${p.scenario}/${p.path}`);
    }
  }
  const order = (a: [string, number], b: [string, number]) => b[1] - a[1] || a[0].localeCompare(b[0], "en");
  const risky = [...reached].map(([ns, set]): [string, number] => [ns, set.size]).sort(order)[0];
  if (risky) return {namespace: risky[0], reason: `성립 경로가 가장 많이 지나는 곳 (${risky[1]}개)`, basis: "paths"};
  const pods = new Map<string, number>();
  for (const n of nodes) if (n.kind === "Pod" && n.namespace && !system.includes(n.namespace)) pods.set(n.namespace, (pods.get(n.namespace) ?? 0) + 1);
  const busy = [...pods].sort(order)[0];
  if (busy) return {namespace: busy[0], reason: `성립 경로가 없어 Pod가 가장 많은 곳 (${busy[1]}개)`, basis: "pods"};
  if (nodes.some(n => n.kind === "Namespace" && n.name === "default")) return {namespace: "default", reason: "성립 경로와 업무 Pod가 없어 default", basis: "default"};
  return {namespace: "all", reason: "", basis: "all"};
}

/** Project scope: in one of its namespaces (when it lists any) and carrying all its labels (when it has any). */
export function inProject(asset: Pick<Asset, "kind" | "name" | "namespace" | "labels">, project: Pick<Project, "namespaces" | "labels">): boolean {
  const ns = asset.kind === "Namespace" && !asset.namespace ? asset.name : asset.namespace;
  if (project.namespaces.length && (!ns || !project.namespaces.includes(ns))) return false;
  return Object.entries(project.labels).every(([k, v]) => asset.labels[k] === v);
}

/** A CSV cell: quoted, and a leading = + - @ tab or newline defused with an apostrophe. */
export function csvCell(v: unknown): string {
  const text = String(v ?? "");
  return '"' + (/^[=+@\-\t\r\n]/.test(text) ? "'" : "") + text.replaceAll('"', '""') + '"';
}

/** CSV text with a byte order mark (Excel reads it as UTF-8) and CRLF rows. */
export function csv(rows: unknown[][]): string {
  return "﻿" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

export function download(name: string, content: string | Blob, type = "application/json;charset=utf-8") {
  const url = URL.createObjectURL(content instanceof Blob ? content : new Blob([content], {type}));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * GET url and save the body as name; the server's {"error": {message}} becomes the thrown message.
 * A zip (an ASFF export past 100 findings, split as Security Hub takes them) is saved as it came,
 * name ending in .zip. Returns the name saved.
 */
export async function fetchDownload(url: string, name: string, type = "application/json;charset=utf-8"): Promise<string> {
  const response = await fetch(url, {cache: "no-store"});
  if (response.ok && response.headers.get("Content-Type")?.startsWith("application/zip")) {
    const zipName = name.replace(/\.[^.]*$/, "") + ".zip";
    download(zipName, await response.blob());
    return zipName;
  }
  const text = await response.text();
  if (!response.ok) {
    let message = `내려받지 못했습니다 (HTTP ${response.status}).`;
    try {
      const e = (JSON.parse(text) as {error?: {message?: unknown}}).error;
      if (typeof e?.message === "string") message = e.message;
    } catch {
      // not JSON: keep the generic message
    }
    throw new Error(message);
  }
  download(name, text, type);
  return name;
}

/** The toast after a download; a split ASFF says why it is a zip and what is in it. */
export function downloadedMessage(name: string): string {
  if (!name.endsWith(".zip")) return `${name} 파일을 내려받았습니다.`;
  return `${name} 파일을 내려받았습니다. Security Hub는 한 번에 100건까지 받으므로 100건씩 나눈 파일과 올리는 명령(upload.txt)을 묶었습니다.`;
}

export function assetsCSV(assets: Asset[], statusOf: (type: string) => string): string {
  return csv([
    ["kind", "namespace", "name", "uid", "api_version", "labels", "owners", "collection_status"],
    ...assets.map(a => [a.kind, a.namespace ?? "", a.name, a.uid, a.api_version, Object.entries(a.labels).map(([k, v]) => `${k}=${v}`).join(";"), a.owners.map(o => `${o.kind}/${o.name}`).join(";"), statusOf(a.type)]),
  ]);
}

/** File name stamp from the local clock: 2026-12-07T17-02-45. */
export function stamp(d = new Date()): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}-${two(d.getMinutes())}-${two(d.getSeconds())}`;
}
