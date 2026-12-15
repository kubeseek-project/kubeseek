import {useEffect, useId, useMemo, useRef, useState, type PointerEvent, type ReactNode} from "react";
import {Box, Bug, ChevronRight, Database, FileText, Globe2, HardDrive, KeyRound, Layers, LockKeyhole, Maximize, Minus, Move, Network, Plus, RotateCcw, Server, Shield, X, Zap} from "lucide-react";
import {useGraphFullscreen} from "@/lib/use-graph-fullscreen";
import {kindTint} from "@/lib/kind-color";
import {effectLabel} from "@/lib/effects";
import {KindLegend} from "@/components/kind-legend";
import {assumptionText} from "@/lib/assumptions";
import {containView, edgeKey, glyphScale, pathBounds, pathLayoutFor, traceThrough, type GraphNode, type PathGraph, type Point} from "@/lib/graph";

export function iconFor(node: Pick<GraphNode, "kind" | "effect">) {
  const kind = node.kind;
  if (node.effect) return Zap;
  if (/internet|external/i.test(kind) || kind === "클러스터 외부") return Globe2;
  if (/attacker/i.test(kind)) return Bug;
  if (/^Pod/.test(kind)) return Box;
  if (/Service$|Endpoint|Receiver/.test(kind)) return Network;
  if (kind === "Secret") return LockKeyhole;
  if (/Token|Credential|Key/i.test(kind)) return KeyRound;
  if (kind === "Node") return Server;
  if (/Host|Volume|Path/i.test(kind)) return HardDrive;
  if (/File|ConfigMap/i.test(kind)) return FileText;
  if (kind === "ServiceAccount" || kind === "CloudIdentity" || kind === "사용자" || /Role|Binding|User|Group/.test(kind)) return Shield;
  if (/DB|Database/i.test(kind)) return Database;
  return Layers;
}

/** The station's ring colour: where the path starts, where it ends, else the asset's family. */
function nodeColor(node: GraphNode, start: boolean) {
  const kind = node.kind;
  if (start) return "var(--graph-start,#ff9b54)";
  if (node.effect) return "var(--graph-danger,#ff4858)";
  return kindTint(kind);
}

const short = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/** Where a group's members live, in a few words. */
export function groupSpace(members: GraphNode[]): string {
  const spaces = new Set(members.map(n => n.namespace ?? ""));
  if (spaces.size === 1) return [...spaces][0] || "클러스터 범위";
  return `네임스페이스 ${[...spaces].filter(Boolean).length}개${spaces.has("") ? " 외" : ""}`;
}

/**
 * The path graph: grid background, layered nodes, arrows in step order.
 * Wheel zooms, dragging the background pans, dragging a node moves it,
 * clicking a node selects it. The aside is the panel next to the canvas.
 */
export function PathGraphCanvas({graph, selectedId, onSelect, aside, detail, toolbar, marked}: {
  graph: PathGraph;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  aside: ReactNode;
  detail: ReactNode;
  /** Over the canvas; gets the element menus must open in while fullscreen. */
  toolbar?: (portal: HTMLElement | null | undefined) => ReactNode;
  /** Nodes to ring as recommended. */
  marked?: Set<string>;
}) {
  const prefix = useId().replaceAll(":", "");
  const [width, setWidth] = useState(800);
  const [H, setHeight] = useState(320);
  const [view, setView] = useState({x: 24, y: 30, scale: 0.9});
  const [overrides, setOverrides] = useState<Record<string, Point>>({});
  const svg = useRef<SVGSVGElement | null>(null);
  const canvas = useRef<HTMLElement>(null);
  const drag = useRef<{id?: string; x: number; y: number; point: Point; pan: Point; moved: boolean} | null>(null);
  const {fullscreen, toggle} = useGraphFullscreen(canvas);
  const [element, setElement] = useState<SVGSVGElement | null>(null);
  const observe = useMemo(() => (el: SVGSVGElement | null) => { svg.current = el; setElement(el); }, []);
  useEffect(() => {
    if (!element) return;
    const observer = new ResizeObserver(entries => {
      const {width, height} = entries[0].contentRect;
      setWidth(Math.max(320, width));
      setHeight(Math.max(1, height));
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [element]);

  const base = useMemo(() => pathLayoutFor(graph, width, H), [graph, width, H]);
  const positions = useMemo(() => new Map(graph.nodes.map(n => [n.id, overrides[n.id] ?? base.get(n.id)!])), [graph, overrides, base]);
  const starts = useMemo(() => new Set(graph.starts.map(n => n.id)), [graph]);
  const effects = useMemo(() => new Set(graph.nodes.filter(n => n.effect).map(n => n.id)), [graph]);
  // When every labelled edge says the same effect, say it once in the legend.
  const labels = new Set(graph.edges.filter(e => !effects.has(e.target)).map(e => e.effects.map(effectLabel).join(", ")).filter(Boolean));
  const shared = labels.size === 1 ? [...labels][0] : "";
  // Pointing at or choosing a node brings out only what runs through it;
  // those edges are drawn last, over the rest.
  const [hover, setHover] = useState<string | null>(null);
  const focus = hover && graph.nodes.some(n => n.id === hover) ? hover : selectedId && graph.nodes.some(n => n.id === selectedId) ? selectedId : null;
  const trace = useMemo(() => (focus ? traceThrough(graph, focus) : null), [graph, focus]);
  // Never wider than the layout's own spacing, so labels of a path fitted
  // whole do not run into each other.
  const glyph = Math.min(1, glyphScale(view.scale, graph.nodes.length));
  const edges = graph.edges
    .filter(e => positions.has(e.source) && positions.has(e.target))
    .map((e, i) => ({e, i, on: !trace || trace.edges.has(edgeKey(e))}))
    .sort((a, b) => Number(a.on) - Number(b.on));

  function fit(layout = positions) {
    if (!layout.size) return;
    setView(containView(pathBounds(layout), width, H, layout.size));
  }
  const revision = JSON.stringify([graph.nodes.map(n => n.id), graph.edges.map(e => [e.source, e.target])]);
  const fitted = useRef("");
  useEffect(() => {
    const changed = fitted.current !== revision;
    fitted.current = revision;
    if (changed) setOverrides({});
    fit(changed ? base : positions);
  }, [revision, width, H]); // eslint-disable-line react-hooks/exhaustive-deps

  function zoom(factor: number, center = {x: width / 2, y: H / 2}) {
    setView(v => {
      const scale = Math.max(0.1, Math.min(3, v.scale * factor));
      return {scale, x: center.x - (center.x - v.x) * scale / v.scale, y: center.y - (center.y - v.y) * scale / v.scale};
    });
  }
  useEffect(() => {
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      event.preventDefault();
      const rect = element.getBoundingClientRect();
      zoom(Math.exp(-event.deltaY * 0.0016), {x: (event.clientX - rect.left) * width / rect.width, y: (event.clientY - rect.top) * H / rect.height});
    };
    element.addEventListener("wheel", wheel, {passive: false});
    return () => element.removeEventListener("wheel", wheel);
  }, [width, H, element]); // eslint-disable-line react-hooks/exhaustive-deps

  function pointerDown(event: PointerEvent<SVGElement>, id?: string) {
    if (event.button !== 0) return;
    drag.current = {id, x: event.clientX, y: event.clientY, point: id ? positions.get(id)! : {x: 0, y: 0}, pan: {x: view.x, y: view.y}, moved: false};
    svg.current?.setPointerCapture(event.pointerId);
  }
  function pointerMove(event: PointerEvent<SVGSVGElement>) {
    const start = drag.current;
    if (!start || !svg.current) return;
    const rect = svg.current.getBoundingClientRect();
    const dx = (event.clientX - start.x) * width / rect.width, dy = (event.clientY - start.y) * H / rect.height;
    if (Math.hypot(dx, dy) > 4) start.moved = true;
    if (start.id) {
      const id = start.id;
      setOverrides(old => ({...old, [id]: {x: start.point.x + dx / view.scale, y: start.point.y + dy / view.scale}}));
    } else setView(v => ({...v, x: start.pan.x + dx, y: start.pan.y + dy}));
  }
  function pointerUp() {
    const start = drag.current;
    // a click (not a drag) picks a node, or on the background clears the pick
    if (start && !start.moved) onSelect(start.id ?? null);
    drag.current = null;
  }

  const selected = graph.nodes.find(n => n.id === selectedId) ?? null;
  return (
    <div className="explorer-workspace">
      <section className="attack-canvas" data-grouped={graph.nodes.length > 6} data-expanded={fullscreen} data-detail-open={fullscreen && !!selected} ref={canvas}>
        {toolbar?.(fullscreen ? canvas.current : undefined)}
        <svg
          ref={observe}
          viewBox={`0 0 ${width} ${H}`}
          role="group"
          aria-label="경로 단계 순서. 휠 확대, 배경 이동, 노드 드래그 가능."
          tabIndex={0}
          onPointerDown={e => pointerDown(e)}
          onPointerMove={pointerMove}
          onPointerUp={pointerUp}
          onPointerCancel={() => { drag.current = null; }}
          onLostPointerCapture={() => { drag.current = null; }}
          onKeyDown={e => {
            if (e.target !== e.currentTarget) return;
            if (e.key === "+" || e.key === "=") { e.preventDefault(); zoom(1.2); }
            if (e.key === "-") { e.preventDefault(); zoom(1 / 1.2); }
            if (e.key === "0") { e.preventDefault(); fit(); }
            if (e.key === "Escape") onSelect(null);
          }}
        >
          <defs>
            <pattern id={prefix + "grid"} width="38" height="38" patternUnits="userSpaceOnUse"><path d="M 38 0 L 0 0 0 38" fill="none" stroke="var(--graph-grid,#344252)" strokeWidth=".7" /></pattern>
            <marker id={prefix + "blueArrow"} viewBox="0 0 9 9" refX="8" refY="4.5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 0 L 9 4.5 L 0 9 Z" fill="var(--graph-line,#65a7e7)" /></marker>
            <marker id={prefix + "redArrow"} viewBox="0 0 9 9" refX="8" refY="4.5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 0 L 9 4.5 L 0 9 Z" fill="var(--graph-danger,#ff4858)" /></marker>
          </defs>
          <rect width={width} height={H} fill={`url(#${prefix}grid)`} />
          <g transform={`translate(${view.x},${view.y}) scale(${view.scale})`}>
            {edges.map(({e: edge, i, on}) => {
              const a = positions.get(edge.source)!, b = positions.get(edge.target)!;
              const dir = Math.sign(b.x - a.x) || 1, x1 = a.x + dir * 46 * glyph, x2 = b.x - dir * 50 * glyph, middle = (x1 + x2) / 2 + (i % 4 - 1.5) * 6;
              const d = `M ${x1} ${a.y} C ${middle} ${a.y},${middle} ${b.y},${x2} ${b.y}`;
              const hot = starts.has(edge.source);
              // an edge into an effect node: the node already names the effect
              const label = effects.has(edge.target) || shared ? "" : edge.effects.map(effectLabel).join(", ");
              return (
                <g key={`${edge.source}:${edge.target}`} className="attack-edge" data-dim={!on || undefined}>
                  <path d={d} fill="none" stroke={hot ? "var(--graph-danger,#ff4858)" : "var(--graph-line,#68a6df)"} strokeWidth={hot ? 5 : 3.5} strokeLinecap="round" strokeDasharray={edge.identity ? "7 4" : undefined} markerEnd={`url(#${prefix + (hot ? "redArrow" : "blueArrow")})`} />
                  {label && <text x={(x1 + x2) / 2} y={(a.y + b.y) / 2 - 10} textAnchor="middle" fill="var(--graph-muted,#9ab0c9)" fontSize="12">{short(label, 30)}</text>}
                  <title>{`${edge.identity ? "신원 사용" : edge.effects.map(effectLabel).join(", ") || "연결"} · 증인 ${edge.witnesses}개`}</title>
                </g>
              );
            })}
            {graph.nodes.map(node => {
              const point = positions.get(node.id)!;
              const Icon = iconFor(node);
              const chosen = node.id === selectedId;
              const first = starts.has(node.id);
              const ring = !!marked?.has(node.id);
              return (
                <g
                  key={node.id}
                  className="attack-node"
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.members ? `${node.name} 묶음` : `${node.kind} ${node.name}`}${node.assumed ? " · 가정한 자산" : ""}${ring ? " · 추천 자산" : ""} 경로 자산 상세`}
                  aria-pressed={chosen}
                  data-dim={(trace && !trace.nodes.has(node.id)) || undefined}
                  transform={`translate(${point.x},${point.y}) scale(${glyph})`}
                  onPointerEnter={() => { if (!drag.current) setHover(node.id); }}
                  onPointerLeave={() => setHover(h => (h === node.id ? null : h))}
                  onPointerDown={e => { e.stopPropagation(); pointerDown(e, node.id); }}
                  onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(node.id); } }}
                >
                  {/* A station: a ring in the node's colour around its icon; the end of the path is filled. */}
                  {node.members && [12, 6].map(d => <circle key={d} cx={d} cy={-d} r="40" fill="var(--graph-station,#151d26)" stroke={nodeColor(node, first)} strokeWidth="5" opacity={d === 12 ? 0.4 : 0.7} />)}
                  {ring && <circle className="attack-choke-ring" r="50" fill="none" stroke="var(--graph-danger,#ff4959)" strokeWidth="3" strokeDasharray="6 5" />}
                  {/* the chosen node lights up in its own colour: a soft halo behind it, its face tinted */}
                  {chosen && <circle className="attack-node-halo" r="47" style={{fill: nodeColor(node, first)}} />}
                  {/* an object the engine supplied rather than observed: a broken ring */}
                  <circle className="attack-node-face" r="40" fill={node.effect ? nodeColor(node, first) : "var(--graph-station,#151d26)"} style={chosen ? {filter: `drop-shadow(0 0 4px ${nodeColor(node, first)})`, ...(node.effect ? {} : {fill: `color-mix(in srgb, ${nodeColor(node, first)} 28%, var(--graph-station,#151d26))`})} : undefined} stroke={nodeColor(node, first)} strokeWidth="6" strokeDasharray={node.assumed ? "11 7" : undefined} />
                  <foreignObject x="-17" y="-17" width="34" height="34" style={{pointerEvents: "none"}}><div className="attack-node-icon" style={{color: node.effect ? "var(--graph-on-danger,#fff)" : nodeColor(node, first)}}><Icon size={30} /></div></foreignObject>
                  {ring && <g className="attack-choke-badge" transform="translate(31,-32)"><circle r="12" fill="var(--graph-danger,#ff4959)" stroke="var(--graph-station,#fff)" strokeWidth="3" /><text y="6" textAnchor="middle" fill="var(--graph-on-danger,#fff)" fontSize="18" fontWeight="800">!</text></g>}
                  {node.assumed && <g className="attack-assumed-tag" transform="translate(0,-55)"><rect x="-25" y="-13" width="50" height="25" rx="12.5" fill="var(--graph-station,#151d26)" stroke="var(--graph-assumed,#e8c45c)" strokeWidth="2" /><text y="5.5" textAnchor="middle" fill="var(--graph-assumed,#e8c45c)" fontSize="15" fontWeight="700">가정</text></g>}
                  <text y="70" textAnchor="middle" fill="var(--graph-text,#edf5ff)" fontSize="18" fontWeight={chosen ? 800 : 600}>{short(node.name, 20)}</text>
                  {/* the kind, and under it the namespace: on one line the namespace was cut off */}
                  <text y="92" textAnchor="middle" fill="var(--graph-muted,#9ab0c9)" fontSize="14">{node.members ? short(`묶음 · ${groupSpace(node.members)}`, 26) : node.kind}</text>
                  {!node.members && node.namespace && <text y="110" textAnchor="middle" fill="var(--graph-muted,#9ab0c9)" fontSize="13">{short(node.namespace, 24)}</text>}
                  <title>{node.label}{node.assumed ? ` · 가정: ${assumptionText(node.assumed)}` : ""}{ring ? " · 추천 자산" : ""}{node.members ? " · 눌러서 목록 보기" : ""}</title>
                </g>
              );
            })}
          </g>
        </svg>
        <div className="attack-controls">
          <button aria-label="보안 그래프 확대" onClick={() => zoom(1.25)}><Plus size={17} /></button>
          <button aria-label="보안 그래프 축소" onClick={() => zoom(0.8)}><Minus size={17} /></button>
          <button aria-label="보안 그래프 화면 맞춤" onClick={() => fit()}><Maximize size={17} /></button>
          <button aria-label="보안 그래프 배치 초기화" onClick={() => { setOverrides({}); fit(base); }}><RotateCcw size={17} /></button>
          <button aria-label="보안 그래프 전체화면" aria-pressed={fullscreen} onClick={() => void toggle()}><Move size={17} /></button>
        </div>
        <div className="attack-legend">
          <span>화살표: 경로 단계 순서 · 점선은 ServiceAccount 신원 사용 · 노드를 가리키면 지나는 연결만 강조</span>
          {shared && <span>실선 효과 <b>{shared}</b></span>}
          {graph.nodes.some(n => n.assumed) && <span>끊긴 테두리 <b className="attack-assumed-key">가정</b>: 관측되지 않아 엔진이 있다고 가정한 자산</span>}
          <span>휠 확대 · 드래그 이동 · {Math.round(view.scale * 100)}%</span>
          {/* start (orange) and effect (red) stations take their own colour, so they are left out */}
          <KindLegend kinds={graph.nodes.filter(n => !n.effect && !starts.has(n.id)).map(n => n.kind)} />
        </div>
        {fullscreen && selected && (
          <aside className="graph-fullscreen-detail" aria-label="선택한 경로 자산 상세">
            <button className="sheet-edge-close" aria-label="상세 패널 닫기" title="상세 패널 닫기" onClick={() => onSelect(null)}><ChevronRight size={22} /></button>
            <button className="graph-fullscreen-close" aria-label="자산 상세 닫기" onClick={() => onSelect(null)}><X size={18} /></button>
            <div className="graph-fullscreen-detail-scroll">{detail}</div>
          </aside>
        )}
      </section>
      <aside className="explorer-detail attack-sidebar">
        {aside}
        {!fullscreen && detail}
      </aside>
    </div>
  );
}
