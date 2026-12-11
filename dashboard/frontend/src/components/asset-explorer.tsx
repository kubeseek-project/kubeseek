// Asset structure graph and asset detail sheet, ported from the old
// dashboard's asset explorer onto the evaluation's snapshot (GET .../assets).
import {useEffect, useId, useMemo, useRef, useState, type PointerEvent} from "react";
import {PageNotice} from "@/components/notices";
import {ContextMenu} from "radix-ui";
import {Box, Boxes, ChevronRight, Database, Eye, Info, Layers, Maximize, Minus, Move, Network, Plus, RotateCcw, Search, Server, Shield} from "lucide-react";
import {Select, SelectContent, SelectItem, SelectTrigger, SelectValue} from "@/components/ui/select";
import {Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle} from "@/components/ui/sheet";
import {api, type DigestPath, type Project} from "@/api";
import {
  ancestors, attachedServices, branchIds, edgePath, foldedParent, foldedReplicaSets, foldStructure, inProject, KIND_GROUP, kindGroupOf, kindStacks, nameLines, neighborhood, podWorkload, startNamespace,
  SATELLITE_SCALE, satellitePoint, serviceAnchors, STRUCTURE_KINDS, structureLayout, type StructureView,
  type AssetEdge, type AssetGraph, type AssetNode, type Point,
} from "@/lib/assets";
import {containView, fitView, glyphScale} from "@/lib/graph";
import {FAMILY_LABEL, kindFamily, kindTint} from "@/lib/kind-color";
import {KindLegend} from "@/components/kind-legend";
import {useGraphFullscreen} from "@/lib/use-graph-fullscreen";
import {useLoad} from "@/lib/use-load";
import {href} from "@/lib/route";
import {FieldSelect, PageIntro, ValueBadge} from "@/components/common";
import {pick, SEVERITY_LABEL} from "@/lib/checks";

const SYSTEM_NAMESPACES = ["kube-system", "kube-public", "kube-node-lease", "calico-system", "calico-apiserver", "tigera-operator"];
const LIMIT = 120;
/** The smallest view scale at which a whole tree is still shown at once. */
const WHOLE_MIN_SCALE = 0.4;
/** A Service attached beside its workload is drawn smaller than the tree's own nodes. */

const tint = kindTint;

export function AssetIcon({kind, size = 32}: {kind: string; size?: number}) {
  const Icon = kind === "Namespace" ? Layers : kind === "Node" ? Server
    : kind.includes("Role") || kind === "ServiceAccount" ? Shield
      : kind === "Secret" || kind === "ConfigMap" || kind.includes("Volume") ? Database
        : kindFamily(kind) === "network" ? Network : kind === "Pod" ? Box : Boxes;
  return <Icon size={size} />;
}

/** Under a neighbour: its kind, and its namespace only when it is not the selected asset's. */
function nodeScope(node: AssetNode, namespace?: string): string {
  return node.namespace && node.namespace !== namespace ? `${node.kind} · ${node.namespace}` : node.kind;
}

function ContextGraph({graph, selectedId, onSelect}: {graph: AssetGraph; selectedId: string; onSelect: (id: string) => void}) {
  const n = useMemo(() => neighborhood(graph, selectedId), [graph, selectedId]);
  const scroll = useRef<HTMLDivElement>(null);
  const rows = [n.upper, n.selected ? [n.selected] : [], n.lower];
  const width = Math.max(680, ...rows.map(row => row.length * 220 + 80));
  const positions = new Map<string, Point>();
  rows.forEach((row, depth) => row.forEach((node, index) => positions.set(node.id, {x: width / 2 + (index - (row.length - 1) / 2) * 220, y: 80 + depth * 220})));
  useEffect(() => {
    const target = scroll.current;
    if (target) target.scrollLeft = (target.scrollWidth - target.clientWidth) / 2;
  }, [selectedId, width]);
  return (
    <section className="asset-context-card">
      <div className="asset-context-heading"><h3>상위 → 선택 자산 → 하위</h3><span>상위 {n.upper.length}개 / 하위 {n.lower.length}개</span></div>
      <div className="asset-context-scroll" ref={scroll} tabIndex={0} aria-label="자산 주변 그래프 좌우 스크롤">
        <svg width={width} height="660" style={{width: `min(100%, ${width * 0.75}px)`, minWidth: Math.min(width, Math.max(680, width * 0.6)) * 0.75, height: "auto"}} viewBox={`0 0 ${width} 660`} role="group" aria-label="선택 자산의 상위와 하위 자산 그래프">
          {["상위 자산", "선택 자산", "하위 자산"].map((label, index) => <text key={label} x="18" y={30 + index * 220} fill="var(--graph-muted,#9eb1c7)" fontSize="12">{label}{!rows[index].length ? " 없음" : ""}</text>)}
          {n.edges.map(edge => {
            const a = positions.get(edge.source);
            const b = positions.get(edge.target);
            if (!a || !b) return null;
            return (
              <path key={edge.id} className="asset-context-edge" d={edgePath(a, b)} fill="none" stroke="var(--graph-line,#7ba6d0)" strokeWidth="2" strokeDasharray={edge.label === "SELECTS_POD" ? "5 5" : undefined}>
                <title>{edge.label === "SELECTS_POD" ? "Service가 선택한 Pod" : "소속 구조"}</title>
              </path>
            );
          })}
          {rows.flat().map(node => {
            const point = positions.get(node.id)!;
            const lines = nameLines(node.name, node.kind);
            const chosen = node.id === selectedId;
            return (
              <g key={node.id} className="structure-node asset-context-node" transform={`translate(${point.x},${point.y})`} role="button" tabIndex={0} aria-label={`${node.kind} ${node.name} 주변 보기`} aria-pressed={chosen}
                onClick={() => onSelect(node.id)}
                onKeyDown={event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onSelect(node.id); } }}>
                {chosen && <circle r="57" fill="none" stroke="var(--graph-selected,#85ddbd)" strokeWidth="3" />}
                <circle r="48" fill="var(--graph-station,#151d26)" stroke={tint(node.kind)} strokeWidth="6" opacity={node.asset ? 1 : 0.55} />
                <foreignObject x="-19" y="-19" width="38" height="38" style={{pointerEvents: "none"}}><div className="structure-icon" style={{color: tint(node.kind)}}><AssetIcon kind={node.kind} /></div></foreignObject>
                <text textAnchor="middle" fill="var(--graph-text,#dce7f3)" fontSize="18">{lines.map((line, index) => <tspan key={index} x="0" y={76 + index * 22}>{line}</tspan>)}</text>
                <text y={lines.length > 1 ? 120 : 100} textAnchor="middle" fill="var(--graph-muted,#9eb1c7)" fontSize="16">{nodeScope(node, n.selected?.namespace ?? (n.selected?.kind === "Namespace" ? n.selected.name : undefined))}</text>
                <title>{node.name}</title>
              </g>
            );
          })}
        </svg>
      </div>
      <p className="asset-context-note">직접 연결된 1단계 관계입니다. 실선은 소속 관계(소유자·네임스페이스)이고 점선은 Service 선택 관계입니다. 좌우로 스크롤하거나 자산을 선택해 이어 탐색하세요.</p>
    </section>
  );
}

type SheetProps = {
  graph: AssetGraph;
  evaluation: string;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  paths: Map<string, DigestPath[]>;
  settingsAvailable: boolean;
  statusOf: (type: string) => string;
  portal?: HTMLElement | null;
  modal?: boolean;
  onClosed?: () => void;
};

/** Asset detail: neighborhood graph, meta, related paths, settings and relations. */
export function AssetSheet({graph, evaluation, selectedId, onSelect, paths, settingsAvailable, statusOf, portal, modal = true, onClosed}: SheetProps) {
  const selected = selectedId ? graph.byId.get(selectedId) : undefined;
  const [tab, setTab] = useState("overview");
  useEffect(() => { setTab("overview"); }, [selectedId]);
  const uid = selected?.asset?.uid;
  // the object's detail: its settings (when allowed) and the posture checks it fails
  const detail = useLoad(signal => (uid ? api.asset(evaluation, uid, signal) : Promise.resolve(null)), [evaluation, uid ?? ""]);
  const failures = detail.data?.check_failures;
  const related = selected ? paths.get(selected.id) ?? [] : [];
  const relations: {label: string; node: AssetNode}[] = [];
  if (selected) {
    const p = graph.parent.get(selected.id);
    if (p) relations.push({label: selected.asset?.owners.some(o => o.uid === p) ? "OWNED_BY" : "CONTAINED_IN", node: graph.byId.get(p)!});
    for (const c of graph.children.get(selected.id) ?? []) relations.push({label: graph.byId.get(c)?.asset?.owners.some(o => o.uid === selected.id) ? "OWNS" : "CONTAINS", node: graph.byId.get(c)!});
    for (const e of graph.selects) {
      if (e.source === selected.id) relations.push({label: "SELECTS_POD", node: graph.byId.get(e.target)!});
      if (e.target === selected.id) relations.push({label: "SELECTED_BY", node: graph.byId.get(e.source)!});
    }
    const a = selected.asset;
    if (a?.service_account && a.namespace) {
      const sa = graph.nodes.find(x => x.kind === "ServiceAccount" && x.namespace === a.namespace && x.name === a.service_account);
      if (sa) relations.push({label: "USES_SERVICE_ACCOUNT", node: sa});
    }
    if (a?.node) {
      const node = graph.nodes.find(x => x.kind === "Node" && x.name === a.node);
      if (node) relations.push({label: "RUNS_ON", node});
    }
  }
  const a = selected?.asset;
  return (
    <Sheet modal={modal} open={!!selected} onOpenChange={open => { if (!open) onSelect(null); }}>
      <SheetContent portalContainer={portal ?? undefined} className="asset-detail-sheet" onCloseAutoFocus={event => { if (onClosed) { event.preventDefault(); onClosed(); } }}>
        {selected && (
          <>
            <SheetHeader className="asset-sheet-header">
              <span>자산 상세</span>
              <SheetTitle>{selected.name}</SheetTitle>
              <SheetDescription>{selected.kind} / {selected.namespace || "클러스터 범위"}</SheetDescription>
            </SheetHeader>
            <div className="asset-sheet-body">
              <ContextGraph graph={graph} selectedId={selected.id} onSelect={onSelect} />
              <aside className="explorer-detail asset-sheet-detail">
                <div className="asset-detail-meta">
                  <div><span>네임스페이스</span><b>{selected.namespace || "클러스터 범위"}</b></div>
                  <div><span>API 버전</span><b>{a?.api_version ?? "—"}</b></div>
                  <div><span>수집 상태</span><b>{a ? statusOf(a.type) : "참조만 있음"}</b></div>
                  <div><span>관련 경로</span><b>{related.length}개</b></div>
                </div>
                <div className="asset-detail-subtabs">
                  {[["overview", "요약"], ["configuration", "설정"], ["relations", "관계"]].map(([id, label]) => <button key={id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>{label}</button>)}
                </div>
                {tab === "overview" ? (
                  <div className="asset-detail-content">
                    <h3>이 자산을 지나는 시나리오 경로</h3>
                    {related.length ? related.map(p => (
                      <a key={`${p.scenario}/${p.path}`} className="asset-relation-button" href={href({name: "path", id: evaluation, scenario: p.scenario, path: p.path, filter: {}})}>
                        <small><ValueBadge value={p.value} /></small>
                        <b>{p.name}</b>
                        <span className="mono">{p.scenario}/{p.path}<ChevronRight size={13} /></span>
                      </a>
                    )) : <p>이 평가의 경로 연결에 이 자산이 없습니다. 경로가 없다는 것이 모든 점검을 통과했다는 뜻은 아닙니다.</p>}
                    {failures && (
                      <>
                        <h3>취약한 설정 점검</h3>
                        {failures.length ? (
                          <ul className="ck-asset-list">
                            {failures.map(f => (
                              <li key={f.id}>
                                <a href={href({name: "checks", id: evaluation, filter: {}, check: f.id})}>
                                  <span className={`ck-result ${f.result.toLowerCase()}`}>{f.result === "FAIL" ? "취약" : "판단 불가"}</span>
                                  {f.exceptions?.length ? <span className="ks-acceptance accepted" title={`승인된 예외 ${f.exceptions.join(", ")}`}>수용됨</span> : null}
                                  <span className={`ck-sev ${f.severity.toLowerCase()}`}>{SEVERITY_LABEL[f.severity] ?? f.severity}</span>
                                  <b>{pick(f.title)}</b>
                                  <small title="이 객체의 취약한 설정이 한 단계로 들어간 성립 경로 수">{f.via ? `${f.via.kind} ${f.via.name} 기준` : ""}{f.paths > 0 ? `${f.via ? " · " : ""}성립 경로 ${f.paths}개에 걸림` : ""}</small>
                                </a>
                              </li>
                            ))}
                          </ul>
                        ) : <p>이 자산(또는 판정 대상인 소유 워크로드)에 취약하거나 판단 불가인 설정 점검이 없습니다.</p>}
                      </>
                    )}
                    <h3>소속 경로</h3>
                    <p>{[...ancestors(selected.id, graph.parent).reverse().map(id => graph.byId.get(id)?.name), selected.name].filter(Boolean).join(" / ")}</p>
                    {a && Object.keys(a.labels).length > 0 && <><h3>라벨</h3><pre>{Object.entries(a.labels).map(([k, v]) => `${k}=${v}`).join("\n")}</pre></>}
                    {a?.uid && <><h3>UID</h3><p className="mono">{a.uid}</p></>}
                  </div>
                ) : tab === "configuration" ? (
                  <div className="asset-detail-content">
                    <h3>수집한 상세 설정</h3>
                    {!a ? <p>실제 수집된 객체가 아닌 구조 표시용 가상 노드입니다.</p>
                      : !settingsAvailable ? <p>설정 본문은 “스냅샷 다운로드 허용”이 켜진 설치에서만 보입니다(서버 설정 allow_snapshot_download). 목록의 이름·라벨·소유자·관계는 그대로 볼 수 있습니다.</p>
                        : detail.error ? <p className="ks-error">{detail.error.message}</p>
                          : !detail.data ? <p className="ks-muted">불러오는 중…</p>
                            : <>
                              <p className="subtle">수집기가 허용 목록 기준으로 선별 추출한 값입니다. 원본 YAML과 구조가 다를 수 있으며, Secret 본문·ConfigMap 값·환경변수 값은 수집하지 않습니다.</p>
                              <pre className="config-json">{JSON.stringify(detail.data.properties ?? {}, null, 2)}</pre>
                            </>}
                  </div>
                ) : (
                  <div className="asset-detail-content">
                    <p className="relation-explainer">소유자 참조·네임스페이스·selector·spec 참조를 기반으로 확인한 선언적 관계입니다. 실제 공격 가능성을 뜻하지 않습니다.</p>
                    {relations.length ? relations.map((r, i) => (
                      <button key={i} className="asset-relation-button" onClick={() => onSelect(r.node.id)}>
                        <small>{r.label}</small><b>{r.node.name}</b><span>{r.node.kind}<ChevronRight size={13} /></span>
                      </button>
                    )) : <p>선언 관계가 없습니다.</p>}
                  </div>
                )}
              </aside>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

type ExplorerProps = {
  graph: AssetGraph;
  evaluation: string;
  projects: Project[];
  paths: Map<string, DigestPath[]>;
  settingsAvailable: boolean;
  statusOf: (type: string) => string;
  focusUid?: string;
  onRefresh: () => void;
};

/**
 * The view last left on the structure, kept in memory: moving to another screen and
 * back shows it again, a page reload starts fresh. One, for the evaluation it was of.
 */
type SavedView = {
  evaluation: string; projectId: string; namespace: string; kind: string; query: string; showCommon: boolean; showSelection: boolean;
  visibility: Map<string, "hidden" | "dimmed">; expanded: Set<string>; openPods: Set<string>; overrides: Record<string, Point>;
  viewport: {x: number; y: number; scale: number}; W: number; H: number;
};
let savedView: SavedView | undefined;

export function AssetExplorer({graph, evaluation, projects, paths, settingsAvailable, statusOf, focusUid, onRefresh}: ExplorerProps) {
  const namespaceOptions = useMemo(() => graph.nodes.filter(n => n.kind === "Namespace").map(n => n.name).sort(), [graph]);
  // "자산에서 보기" asks for a given asset, so it starts over
  const [saved] = useState(() => (savedView?.evaluation === evaluation && !focusUid ? savedView : undefined));
  const restoring = useRef(!!saved);
  const [projectId, setProjectId] = useState(saved?.projectId ?? "all");
  // Start where the most TRUE paths pass (the whole cluster rarely fits the 120 limit).
  // The paths may arrive after the assets: until someone picks a namespace, the start follows them.
  const start = useMemo(() => startNamespace(graph.nodes, paths, SYSTEM_NAMESPACES), [graph, paths]);
  const [picked, setPicked] = useState<string | null>(saved?.namespace ?? null);
  const namespace = picked ?? start.namespace;
  const setNamespace = (ns: string) => setPicked(ns);
  // Say why it opened here in the notice corner, until closed, a namespace is picked or
  // the screen is left. The paths come after the assets and can move the start, so it
  // waits for the start to settle.
  const [why, setWhy] = useState<"waiting" | "shown" | "closed">(saved ? "closed" : "waiting");
  useEffect(() => {
    if (why !== "waiting" || picked !== null || focusUid || !start.reason) return;
    const timer = window.setTimeout(() => setWhy("shown"), 800);
    return () => window.clearTimeout(timer);
  }, [why, start, picked, focusUid]);
  const [kind, setKind] = useState(saved?.kind ?? "all");
  const [query, setQuery] = useState(saved?.query ?? "");
  // Paths run through ServiceAccounts, bindings and roles: when the start is where they pass, those show from the start.
  const [commonSet, setShowCommon] = useState<boolean | null>(saved?.showCommon ?? null);
  const showCommon = commonSet ?? start.basis === "paths";
  const [showSelection, setShowSelection] = useState(saved?.showSelection ?? true);
  const [W, setW] = useState(saved?.W ?? 800);
  const [H, setH] = useState(saved?.H ?? 720);
  const commonBeforeKind = useRef<boolean | null>(null);
  const [visibility, setVisibility] = useState<Map<string, "hidden" | "dimmed">>(saved?.visibility ?? new Map());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(saved?.expanded ?? new Set());
  /** Workloads whose Pods are shown one by one instead of as one group node. */
  const [openPods, setOpenPods] = useState<Set<string>>(saved?.openPods ?? new Set());
  const [viewport, setViewport] = useState(saved?.viewport ?? {x: 20, y: 100, scale: 0.82});
  const [overrides, setOverrides] = useState<Record<string, Point>>(saved?.overrides ?? {});
  useEffect(() => {
    savedView = {evaluation, projectId, namespace, kind, query, showCommon, showSelection, visibility, expanded, openPods, overrides, viewport, W, H};
  }, [evaluation, projectId, namespace, kind, query, showCommon, showSelection, visibility, expanded, openPods, overrides, viewport, W, H]);
  const canvas = useRef<HTMLDivElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{id?: string; x: number; y: number; point: Point; pan: Point; moved: boolean} | null>(null);
  const lastNode = useRef<SVGGElement | null>(null);
  const {fullscreen, toggle} = useGraphFullscreen(canvas);
  const prefix = useId().replaceAll(":", "");

  function selectKind(value: string) {
    if (value !== "all" && !STRUCTURE_KINDS.includes(value)) {
      if (commonBeforeKind.current === null) commonBeforeKind.current = showCommon;
      setShowCommon(true);
    } else if (commonBeforeKind.current !== null) {
      setShowCommon(commonBeforeKind.current);
      commonBeforeKind.current = null;
    }
    setKind(value);
  }

  useEffect(() => {
    const target = svg.current;
    if (!target) return;
    const observer = new ResizeObserver(entries => {
      const {width, height} = entries[0].contentRect;
      setW(Math.max(320, width));
      setH(Math.max(1, height));
    });
    observer.observe(target);
    return () => observer.disconnect();
  }, []);

  const project = projects.find(x => x.id === projectId);
  const scoped = useMemo(() => {
    const ids = new Set<string>();
    for (const n of graph.nodes) {
      const nsOf = n.kind === "Namespace" ? n.name : n.namespace;
      if (namespace !== "all" && nsOf !== namespace) continue;
      if (project && !(n.asset && inProject(n.asset, project))) continue;
      ids.add(n.id);
      // Ancestors (namespace, owners) are context even outside a label scope.
      for (const a of ancestors(n.id, graph.parent)) ids.add(a);
    }
    return graph.nodes.filter(n => ids.has(n.id));
  }, [graph, project, namespace]);
  const scopedIds = useMemo(() => new Set(scoped.map(n => n.id)), [scoped]);
  const kindCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const n of scoped) counts.set(n.kind, (counts.get(n.kind) ?? 0) + 1);
    return [...counts].sort(([a], [b]) => a.localeCompare(b));
  }, [scoped]);
  useEffect(() => { if (kind !== "all" && !kindCounts.some(([k]) => k === kind)) selectKind("all"); }, [kind, kindCounts]); // eslint-disable-line react-hooks/exhaustive-deps

  const branchChildren = useMemo(() => {
    const out = new Map([...graph.children].map(([id, ids]) => [id, [...ids]]));
    if (showSelection) for (const e of graph.selects) out.set(e.source, [...(out.get(e.source) ?? []), e.target]);
    return out;
  }, [graph, showSelection]);
  function setBranch(node: AssetNode, mode: "hidden" | "dimmed") {
    const ids = node.members ? new Set(node.members) : branchIds(node.id, branchChildren);
    setVisibility(old => {
      const next = new Map(old);
      for (const x of ids) next.set(x, mode);
      return next;
    });
    if (mode === "hidden" && selectedId && ids.has(selectedId)) setSelectedId(null);
  }

  useEffect(() => {
    if (restoring.current) { restoring.current = false; return; } // the saved view keeps its folds, hidden assets and positions
    setExpanded(new Set(scoped.map(n => n.id)));
    setOpenPods(new Set());
    setOverrides({});
    setVisibility(new Map());
  }, [evaluation, namespace, projectId]); // eslint-disable-line react-hooks/exhaustive-deps

  // A search or a kind filter asks for assets one by one: nothing is folded then.
  const search = query.trim().toLowerCase();
  const filtering = !!search || kind !== "all";
  const shown = useMemo(() => {
    const matching = scoped.filter(n => (showCommon || STRUCTURE_KINDS.includes(n.kind)) && (kind === "all" || n.kind === kind) && [n.name, n.kind, n.namespace ?? ""].join(" ").toLowerCase().includes(search));
    const ids = new Set(matching.map(n => n.id));
    if (filtering) for (const n of matching) for (const a of ancestors(n.id, graph.parent)) ids.add(a);
    return scoped.filter(n => {
      if (visibility.get(n.id) === "hidden" || !ids.has(n.id)) return false;
      if (filtering) return true;
      return ancestors(n.id, graph.parent).every(a => !scopedIds.has(a) || expanded.has(a));
    });
  }, [scoped, graph.parent, expanded, search, kind, filtering, scopedIds, showCommon, visibility]);
  const foldParent = useMemo(() => foldedParent(shown, graph), [shown, graph]);
  // the selected Pod or common asset (from the detail's relations or "자산에서 보기") shows out of its group
  const selectedWorkload = useMemo(() => {
    const node = selectedId ? graph.byId.get(selectedId) : undefined;
    if (!node) return undefined;
    return node.kind === "Pod" ? podWorkload(node.id, graph.parent, graph.byId) : kindGroupOf(node, foldParent);
  }, [selectedId, graph, foldParent]);
  const view: StructureView = useMemo(() => {
    if (filtering) return {nodes: shown, parent: graph.parent, selects: graph.selects};
    return foldStructure(shown, graph, selectedWorkload ? new Set([...openPods, selectedWorkload]) : openPods);
  }, [filtering, shown, graph, openPods, selectedWorkload]);
  const visible = useMemo(() => view.nodes.slice(0, LIMIT), [view]);
  // what the +/− of a node folds: its children as the view draws them (ReplicaSets stepped over)
  const childCount = useMemo(() => {
    const skipped = filtering ? new Set<string>() : foldedReplicaSets(scoped, graph.parent, graph.byId);
    const out = new Map<string, number>();
    for (const n of scoped) {
      if (skipped.has(n.id)) continue;
      const p = ancestors(n.id, graph.parent).find(a => !skipped.has(a));
      if (p) out.set(p, (out.get(p) ?? 0) + 1);
    }
    return out;
  }, [scoped, graph, filtering]);
  function togglePods(workload: string) {
    setOpenPods(old => {
      const next = new Set(old);
      if (next.has(workload)) next.delete(workload);
      else next.add(workload);
      return next;
    });
  }

  const anchors = useMemo(() => serviceAnchors(visible, view.parent, view.selects), [visible, view]);
  const base = useMemo(() => structureLayout(visible, view.parent, anchors), [visible, view.parent, anchors]);
  // Zoomed out, nodes shrink with the layout instead of keeping a floor size,
  // so they never grow past the spacing between them and overlap.
  const glyph = Math.min(1, glyphScale(viewport.scale, visible.length));
  const satellites = useMemo(() => attachedServices(visible, anchors), [visible, anchors]);
  const positions = useMemo(() => {
    const out = new Map(visible.map(n => [n.id, overrides[n.id] || base.get(n.id)!]));
    // a satellite follows its workload (dragged or not) and the glyph size
    for (const [workload, ids] of satellites) {
      const at = out.get(workload);
      if (at) ids.forEach((id, index) => { if (!overrides[id]) out.set(id, satellitePoint(at, index, glyph)); });
    }
    return out;
  }, [visible, overrides, base, satellites, glyph]);
  // A stack is siblings, not a chain: one frame holds them and only its first takes the namespace's edge.
  const stacks = useMemo(() => [...kindStacks(visible, view.parent, anchors)].map(([first, rest]) => [first, ...rest]), [visible, view.parent, anchors]);
  const stacked = useMemo(() => new Set(stacks.flatMap(ids => ids.slice(1))), [stacks]);
  const edges = useMemo(() => {
    const out: AssetEdge[] = [];
    for (const n of visible) {
      // a satellite Service sits on its workload; its namespace edge would cross the tree
      if (anchors.has(n.id) || stacked.has(n.id)) continue;
      const p = ancestors(n.id, view.parent).find(id => positions.has(id));
      if (p) out.push({id: `parent:${p}:${n.id}`, source: p, target: n.id, label: "PARENT"});
    }
    if (showSelection) out.push(...view.selects.filter(e => positions.has(e.source) && positions.has(e.target)));
    return out;
  }, [visible, view, positions, showSelection, anchors, stacked]);

  function fit() {
    if (!positions.size) return;
    const values = [...positions.values()];
    const bounds = {left: Math.min(...values.map(p => p.x)) - 110, right: Math.max(...values.map(p => p.x)) + 110, top: Math.min(...values.map(p => p.y)) - 70, bottom: Math.max(...values.map(p => p.y)) + 140};
    // the zoom controls sit at the left edge; leave them their column
    const box = {...bounds, left: bounds.left - 60};
    // A tree that fits whole at a still legible size is shown whole (a namespace with
    // its permission assets is taller than the box at the readable floor); a larger
    // one opens at its top within the readable band and is panned.
    const whole = containView(box, W, H, positions.size);
    setViewport(whole.scale >= WHOLE_MIN_SCALE ? whole : fitView(box, W, H, false, positions.size));
  }
  const revision = visible.map(n => n.id).join("|");
  // a reset asks for a fit once its state has drawn (fit reads the positions of the render it runs in)
  const [refit, setRefit] = useState(0);
  // A saved view keeps its zoom and pan: while what it draws is unchanged, a new box
  // size keeps its centre instead of fitting again. Any other change fits as before.
  const kept = useRef<string | null>(saved ? "" : null);
  const size = useRef(saved ? {W: saved.W, H: saved.H} : {W, H});
  useEffect(() => {
    const key = `${revision}|${refit}`;
    const before = size.current;
    size.current = {W, H};
    if (kept.current !== null) {
      if (kept.current === "") kept.current = key;
      if (kept.current === key) {
        if (before.W !== W || before.H !== H) setViewport(v => ({...v, x: v.x + (W - before.W) / 2, y: v.y + (H - before.H) / 2}));
        return;
      }
      kept.current = null;
    }
    fit();
  }, [revision, W, H, refit]); // eslint-disable-line react-hooks/exhaustive-deps
  /** Back to how the scope opened: moved nodes, hidden or dimmed ones, folds and opened Pod groups. */
  function resetView() {
    setOverrides({});
    setVisibility(new Map());
    setExpanded(new Set(scoped.map(n => n.id)));
    setOpenPods(new Set());
    setRefit(n => n + 1);
  }
  function zoom(factor: number, center = {x: W / 2, y: H / 2}) {
    setViewport(v => {
      const scale = Math.max(0.18, Math.min(3, v.scale * factor));
      return {scale, x: center.x - ((center.x - v.x) * scale) / v.scale, y: center.y - ((center.y - v.y) * scale) / v.scale};
    });
  }
  useEffect(() => {
    const target = svg.current;
    if (!target) return;
    const wheel = (event: WheelEvent) => {
      event.preventDefault();
      const rect = target.getBoundingClientRect();
      zoom(Math.exp(-event.deltaY * 0.0018), {x: ((event.clientX - rect.left) * W) / rect.width, y: ((event.clientY - rect.top) * H) / rect.height});
    };
    target.addEventListener("wheel", wheel, {passive: false});
    return () => target.removeEventListener("wheel", wheel);
  }, [W, H]); // eslint-disable-line react-hooks/exhaustive-deps
  function pointerDown(event: PointerEvent<SVGSVGElement>, id?: string) {
    if (event.button !== 0 || !svg.current?.contains(event.target as Node)) return;
    drag.current = {id, x: event.clientX, y: event.clientY, point: id ? positions.get(id)! : {x: 0, y: 0}, pan: {x: viewport.x, y: viewport.y}, moved: false};
    svg.current.setPointerCapture(event.pointerId);
  }
  function pointerMove(event: PointerEvent<SVGSVGElement>) {
    const start = drag.current;
    if (!start || !svg.current) return;
    const rect = svg.current.getBoundingClientRect();
    const dx = ((event.clientX - start.x) * W) / rect.width;
    const dy = ((event.clientY - start.y) * H) / rect.height;
    if (Math.hypot(dx, dy) > 4) start.moved = true;
    if (start.id) {
      const id = start.id;
      setOverrides(old => ({...old, [id]: {x: start.point.x + dx / viewport.scale, y: start.point.y + dy / viewport.scale}}));
    } else setViewport(v => ({...v, x: start.pan.x + dx, y: start.pan.y + dy}));
  }
  function pointerUp() {
    const start = drag.current;
    if (start?.id && !start.moved) activate(start.id);
    drag.current = null;
  }
  /** A click on a node: a group opens into its members (a Pod group by its workload, a kind group by its own id), any other node opens its detail. */
  function activate(id: string) {
    const group = visible.find(n => n.id === id && n.members);
    if (group) togglePods(group.id.startsWith(KIND_GROUP) ? group.id : view.parent.get(group.id)!);
    else setSelectedId(id);
  }
  function expand(id: string) {
    setExpanded(old => {
      const next = new Set(old);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  // "자산에서 보기": find the asset, widen the scope so it shows, open it.
  useEffect(() => {
    if (!focusUid) return;
    const node = graph.byId.get(focusUid);
    if (!node) return;
    commonBeforeKind.current = null;
    setProjectId("all");
    setNamespace(node.kind === "Namespace" ? node.name : node.namespace ?? "all");
    setKind("all");
    setQuery("");
    if (!STRUCTURE_KINDS.includes(node.kind)) setShowCommon(true);
    setExpanded(new Set(graph.nodes.map(n => n.id)));
    setSelectedId(node.id);
  }, [focusUid, graph]);

  const selected = selectedId ? graph.byId.get(selectedId) : undefined;
  // a Pod group counts each path once, however many of its Pods it passes
  const truePaths = (node: AssetNode) =>
    new Set((node.members ?? [node.id]).flatMap(id => (paths.get(id) ?? []).filter(p => p.value === "TRUE").map(p => `${p.scenario}/${p.path}`))).size;

  return (
    <div className="asset-explorer">
      {why === "shown" && picked === null && (
        <PageNotice tone="info" onClose={() => setWhy("closed")}>
          <Info size={16} /><span>{start.namespace} 네임스페이스로 열었습니다<small>{start.reason}</small></span>
        </PageNotice>
      )}
      {/* the title on its own line as on the other screens, the scope controls under it */}
      <PageIntro title="자산 구조">수집한 자산의 소속과 관계를 따라갑니다.</PageIntro>
      <div className="explorer-bar">
        <div className="explorer-scope">
          <FieldSelect label="그래프 프로젝트" className="explorer-project" value={projectId} disabled={!projects.length}
            title={projects.length ? "프로젝트" : "프로젝트는 프로젝트·운영 화면에서 네임스페이스·라벨로 등록합니다."}
            onChange={v => { setProjectId(v); setNamespace("all"); }}
            options={[{value: "all", label: projects.length ? "모든 프로젝트" : "프로젝트 없음"}, ...projects.map(x => ({value: x.id, label: x.name}))]} />
          <FieldSelect label="그래프 네임스페이스" className="explorer-namespace" title="네임스페이스" value={namespace} onChange={setNamespace}
            options={[{value: "all", label: "전체 네임스페이스"}, ...namespaceOptions.map(ns => ({value: ns, label: ns}))]} />
          <div className="asset-kind-picker">
          <Select value={kind} onValueChange={selectKind}>
            <SelectTrigger aria-label="그래프 자산 유형" className="asset-kind-trigger"><SelectValue /></SelectTrigger>
            <SelectContent className="asset-kind-menu" position="popper" align="start" sideOffset={6}>
              <div className="asset-kind-menu-heading"><span>자산 유형</span><span>자산 수</span></div>
              <SelectItem value="all"><span className="asset-kind-option"><span>모든 유형</span><span className="asset-kind-count">{scoped.length}</span></span></SelectItem>
              {kindCounts.map(([type, count]) => <SelectItem key={type} value={type}><span className="asset-kind-option"><span>{type}</span><span className="asset-kind-count">{count}</span></span></SelectItem>)}
              <div className="asset-kind-menu-note">현재 프로젝트와 네임스페이스 범위 기준</div>
            </SelectContent>
          </Select>
          </div>
          <label className="explorer-search"><Search size={15} /><input aria-label="그래프 자산 검색" value={query} onChange={e => setQuery(e.target.value)} placeholder="이름 · 유형 · 네임스페이스 검색" /></label>
          <button className="ex-button explorer-refresh" aria-label="자산 새로고침" title="자산 새로고침" onClick={onRefresh}><RotateCcw size={15} /></button>
        </div>
      </div>
      <div className="explorer-workspace asset-workspace">
        <section className="structure-canvas" data-expanded={fullscreen} data-detail-open={fullscreen && !!selected} ref={canvas}>
          <div className="structure-heading">
            <div><b>{project?.name || (namespace === "all" ? "전체 네임스페이스" : namespace)}</b><span>{visible.length}개 표시 / 범위 내 {scoped.length}개 자산</span></div>
            <div className="structure-options">
              <label><input type="checkbox" checked={showSelection} onChange={e => setShowSelection(e.target.checked)} />Service → Pod 선택</label>
              <label><input type="checkbox" checked={showCommon} onChange={e => setShowCommon(e.target.checked)} />권한·구성·공통 자산</label>
              <button className="ex-button" onClick={() => setExpanded(new Set(scoped.map(n => n.id)))}><Layers size={15} />전체 펼치기</button>
            </div>
          </div>
          {/* zero-height anchor: the controls start at the top of the graph however tall the heading wraps */}
          <div className="structure-controls-anchor">
            <div className="structure-controls">
              <button aria-label="그래프 확대" onClick={() => zoom(1.25)}><Plus size={18} /></button>
              <button aria-label="그래프 축소" onClick={() => zoom(0.8)}><Minus size={18} /></button>
              <button aria-label="그래프 화면 맞춤" onClick={() => fit()}><Maximize size={17} /></button>
              <button aria-label="그래프 보기 초기화" title="처음 보기로: 배치·숨김·흐림·펼침 모두 되돌림" onClick={resetView}><RotateCcw size={17} /></button>
              <button aria-label="그래프 전체화면" aria-pressed={fullscreen} onClick={() => void toggle()}><Move size={17} /></button>
              {visibility.size > 0 && (
                <div className="asset-visibility-reset">
                  <button aria-label="숨김/흐림 초기화" title="숨김/흐림 초기화" onClick={() => setVisibility(new Map())}><Eye size={17} /></button>
                  <span className="asset-visibility-notice" role="status" aria-label="숨김 또는 흐림이 적용된 자산이 있습니다" />
                </div>
              )}
            </div>
          </div>
          <svg ref={svg} viewBox={`0 0 ${W} ${H}`} role="group" aria-label="위에서 아래로 펼치는 자산 구조 그래프. 휠로 확대, 배경 드래그로 이동, 자산 드래그로 배치." tabIndex={0}
            onPointerDown={e => pointerDown(e)} onPointerMove={pointerMove} onPointerUp={pointerUp}
            onPointerCancel={() => { drag.current = null; }} onLostPointerCapture={() => { drag.current = null; }}
            onKeyDown={e => {
              if (e.target !== e.currentTarget) return;
              if (e.key === "+" || e.key === "=") { e.preventDefault(); zoom(1.2); }
              if (e.key === "-") { e.preventDefault(); zoom(1 / 1.2); }
              if (e.key === "0") { e.preventDefault(); fit(); }
              if (e.key === "Escape") setSelectedId(null);
            }}>
            <defs>
              <pattern id={prefix + "dots"} width="30" height="30" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1.1" fill="var(--graph-grid,#293a4e)" /></pattern>
              <marker id={prefix + "arrow"} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0 L8 4 L0 8Z" fill="var(--graph-line,#6886a8)" /></marker>
            </defs>
            <rect width={W} height={H} fill={`url(#${prefix}dots)`} />
            <g transform={`translate(${viewport.x},${viewport.y}) scale(${viewport.scale})`}>
              {stacks.map(ids => {
                const points = ids.map(id => positions.get(id)).filter((p): p is Point => !!p);
                const first = graph.byId.get(ids[0]);
                if (!points.length || !first) return null;
                const family = kindFamily(first.kind);
                const left = Math.min(...points.map(p => p.x)) - 88 * glyph;
                const top = Math.min(...points.map(p => p.y)) - 84 * glyph;
                const width = Math.max(...points.map(p => p.x)) + 88 * glyph - left;
                const height = Math.max(...points.map(p => p.y)) + 136 * glyph - top;
                return (
                  <g key={`stack:${ids[0]}`} className="structure-stack" opacity={ids.every(id => visibility.get(id) === "dimmed") ? 0.1 : 1}>
                    <rect x={left} y={top} width={width} height={height} rx={18 * glyph} fill={kindTint(first.kind)} fillOpacity="0.06" stroke={kindTint(first.kind)} strokeOpacity="0.35" strokeWidth="1.5" />
                    <text x={left + 14 * glyph} y={top + 22 * glyph} fontSize={14 * glyph} fill="var(--graph-muted,#9eb1c7)">{FAMILY_LABEL[family]} {ids.length}</text>
                    <title>{`${FAMILY_LABEL[family]} ${ids.length}개: 같은 네임스페이스에 함께 있는 자산이며, 서로 소속 관계는 아닙니다`}</title>
                  </g>
                );
              })}
              {edges.map(edge => {
                const a = positions.get(edge.source)!;
                const b = positions.get(edge.target)!;
                const selection = edge.label === "SELECTS_POD";
                const near = selected && (edge.source === selected.id || edge.target === selected.id);
                return (
                  <g key={edge.id} className="structure-edge" opacity={visibility.get(edge.source) === "dimmed" || visibility.get(edge.target) === "dimmed" ? 0.1 : 1}>
                    <path d={edgePath(a, b, glyph, anchors.has(edge.source) ? 26 * glyph : undefined)} fill="none" stroke={near ? "var(--graph-selected,#84c7ff)" : selection ? "var(--graph-line,#6886a8)" : "var(--graph-line,#6f9fd0)"} strokeWidth={selection ? 1.4 : 1.9} strokeDasharray={selection ? "5 5" : undefined} markerEnd={selection ? `url(#${prefix}arrow)` : undefined} />
                    <title>{selection ? "Service가 선택한 Pod" : "소속 구조"}</title>
                  </g>
                );
              })}
              {visible.map(node => {
                const satellite = anchors.has(node.id);
                const lines = satellite ? [] : nameLines(node.name, node.kind);
                const point = positions.get(node.id)!;
                const size = satellite ? glyph * SATELLITE_SCALE : glyph;
                const chosen = node.id === selectedId;
                const found = truePaths(node);
                const group = node.members;
                const count = group ? group.length : childCount.get(node.id) ?? 0;
                // the group this node was opened out of, to fold it back: its workload's Pods, or its kind under its parent
                const workload = group ? undefined : node.kind === "Pod" ? podWorkload(node.id, graph.parent, graph.byId) : kindGroupOf(node, foldParent);
                const label = group ? `${node.name} 묶음, 눌러서 하나씩 보기` : `${node.kind} ${node.name} 상세`;
                return (
                  <ContextMenu.Root key={node.id}>
                    <ContextMenu.Trigger asChild>
                      <g opacity={visibility.get(node.id) === "dimmed" || (group && group.every(id => visibility.get(id) === "dimmed")) ? 0.1 : 1} transform={`translate(${point.x},${point.y}) scale(${size})`} role="button" tabIndex={0} aria-label={label} aria-pressed={group ? undefined : chosen} className="structure-node"
                        onPointerDown={e => { lastNode.current = e.currentTarget; e.stopPropagation(); pointerDown(e as unknown as PointerEvent<SVGSVGElement>, node.id); }}
                        onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); lastNode.current = e.currentTarget; activate(node.id); } }}>
                        {chosen && <circle r="57" fill="none" stroke="var(--graph-selected,#84c7ff)" strokeWidth="3" />}
                        {/* a group is a stack of circles: the ones behind say there is more than one */}
                        {group && <circle cx="14" cy="-12" r="48" fill="var(--graph-station,#151d26)" stroke={tint(node.kind)} strokeWidth="4" opacity="0.45" />}
                        {group && <circle cx="7" cy="-6" r="48" fill="var(--graph-station,#151d26)" stroke={tint(node.kind)} strokeWidth="4" opacity="0.7" />}
                        <circle r="48" fill="var(--graph-station,#151d26)" stroke={tint(node.kind)} strokeWidth="6" opacity={node.asset || group ? 1 : 0.55} />
                        <foreignObject x="-19" y="-19" width="38" height="38" style={{pointerEvents: "none"}}><div className="structure-icon" style={{color: tint(node.kind)}}><AssetIcon kind={node.kind} /></div></foreignObject>
                        {/* a satellite Service has no label: its name is in the tooltip and the detail */}
                        {!satellite && <text textAnchor="middle" fill="var(--graph-text,#dce7f3)" fontSize="18" fontWeight="600">{lines.map((line, index) => <tspan key={index} x="0" y={78 + index * 22}>{line}</tspan>)}</text>}
                        {/* the tree shows the namespace above; under the node, the kind is enough */}
                        {!satellite && <text y={lines.length > 1 ? 122 : 102} textAnchor="middle" fill="var(--graph-muted,#9eb1c7)" fontSize="16">{group ? "눌러서 펼치기" : node.kind}</text>}
                        {found > 0 && (satellite
                          ? <g><circle cx="44" cy="-44" r="26" fill="var(--graph-danger,#f06562)" stroke="var(--graph-station,#fff)" strokeWidth="5" /><text x="44" y="-35" fontSize="26" fontWeight="700" textAnchor="middle" fill="var(--graph-on-danger,#fff)">{found}</text><title>{`성립 경로 ${found}개가 이 자산을 지남`}</title></g>
                          : <g><circle cx="36" cy="-36" r="13" fill="var(--graph-danger,#f06562)" stroke="var(--graph-station,#fff)" strokeWidth="3" /><text x="36" y="-31.5" fontSize="12" fontWeight="700" textAnchor="middle" fill="var(--graph-on-danger,#fff)">{found}</text><title>{`성립 경로 ${found}개가 이 자산을 지남`}</title></g>)}
                        {count > 0 && !satellite && (
                          <g role="button" tabIndex={0} aria-label={group ? `${node.name} 하나씩 보기` : `${node.name} ${expanded.has(node.id) ? "접기" : "펼치기"}`}
                            onPointerDown={e => e.stopPropagation()}
                            onClick={e => { e.stopPropagation(); if (group) activate(node.id); else expand(node.id); }}
                            onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); if (group) activate(node.id); else expand(node.id); } }}>
                            <circle cx="57" cy="30" r="11" fill="var(--graph-control-bg,#223247)" stroke="var(--graph-control-border,#49617b)" />
                            <text x="57" y="34" textAnchor="middle" fill="var(--graph-control-text,#c2d5e9)" fontSize="13">{group || !expanded.has(node.id) ? "+" : "−"}</text>
                            <title>{group ? `${node.name}를 하나씩 보기` : `${count}개 하위 자산`}</title>
                          </g>
                        )}
                        <title>{satellite ? `${node.kind} ${node.name}${node.kind === "Service" ? " · 이 워크로드의 Pod를 선택" : " · 이 워크로드를 선택하는 Service 소속"}` : `${node.namespace || "클러스터 범위"} / ${node.name}`}</title>
                      </g>
                    </ContextMenu.Trigger>
                    <ContextMenu.Portal container={fullscreen ? canvas.current : undefined}>
                      <ContextMenu.Content className="asset-visibility-menu">
                        <ContextMenu.Label className="asset-visibility-name">{node.name}</ContextMenu.Label>
                        <ContextMenu.Item onSelect={() => setBranch(node, "hidden")}>숨기기</ContextMenu.Item>
                        <ContextMenu.Item onSelect={() => setBranch(node, "dimmed")}>흐리게</ContextMenu.Item>
                        {workload && openPods.has(workload) && <ContextMenu.Item onSelect={() => { if (selectedId === node.id) setSelectedId(null); togglePods(workload); }}>{node.kind === "Pod" ? "Pod" : node.kind} 다시 묶기</ContextMenu.Item>}
                      </ContextMenu.Content>
                    </ContextMenu.Portal>
                  </ContextMenu.Root>
                );
              })}
            </g>
            {!visible.length && <text x={W / 2} y={H / 2} textAnchor="middle" fill="var(--graph-muted,#9eb1c7)">선택한 범위에 표시할 자산이 없습니다.</text>}
          </svg>
          {/* the colour key reads with the graph; how to use it closes the panel */}
          <KindLegend kinds={visible.map(n => n.kind)} />
          <div className="structure-footer">
            <span><Move size={13} />휠로 확대 · 배경 이동 · 노드 드래그</span>
            <span>실선 소속 · 점선 Service 선택 · 빨간 배지 성립 경로 수 · {Math.round(viewport.scale * 100)}%</span>
          </div>
          {visible.length === LIMIT && <div className="structure-limit">표시 한도 {LIMIT}개. 프로젝트·네임스페이스를 선택해 더 자세히 확인하세요.</div>}
        </section>
      </div>
      <AssetSheet
        graph={graph}
        evaluation={evaluation}
        selectedId={selectedId}
        onSelect={setSelectedId}
        paths={paths}
        settingsAvailable={settingsAvailable}
        statusOf={statusOf}
        portal={fullscreen ? canvas.current : undefined}
        modal={!fullscreen}
        onClosed={() => { if (lastNode.current?.isConnected) lastNode.current.focus(); else svg.current?.focus(); }}
      />
    </div>
  );
}
