import {useEffect, useMemo, useState, type ReactNode} from "react";
import {ChevronDown, ChevronRight, Crown, KeyRound, Link2, MapPin, Search, X} from "lucide-react";
import {api, ApiError, type Evaluation} from "@/api";
import {useLoad} from "@/lib/use-load";
import {href} from "@/lib/route";
import {ErrorNote, Loading} from "@/components/common";
import {
  adminChain, adminMap, chainModels, DEFAULT_MODEL, definitionScenario, edgeTag, fixedRule, grantText, incompleteReason, modelLabel,
  parseChains, reachedStates, reachRows, ROLE_LABEL, scenarioNumber, shortLabel, SOURCE_USE, splitPathRef, stateLabel, stateParts, stateRole,
  type AdminMap, type ChainEdge, type ChainReach, type ChainState, type IdentityChains, type MapNode, type StateRole,
} from "@/lib/chains";

async function loadChains(id: string, signal: AbortSignal): Promise<IdentityChains | null> {
  try {
    return parseChains(await api.identityChains(id, signal));
  } catch (error) {
    if (error instanceof ApiError && error.code === "no_identity_chains") return null;
    throw error;
  }
}

const ROLE_ICON: Record<StateRole, typeof KeyRound> = {admin: Crown, identity: KeyRound, position: MapPin, virtual: Link2};
const unknownState = (id: string): ChainState => ({id, kind: "", label: id, uid: null});

/** A state as its own name, with what and where it is on a quieter line. */
function StateName({state, id, compact}: {state?: ChainState; id: string; compact?: boolean}) {
  const s = state ?? unknownState(id);
  const role = stateRole(s.kind);
  const Icon = ROLE_ICON[role];
  const {name, sub} = stateParts(s);
  return (
    <span className="ks-chain-name" data-role={role} title={`${ROLE_LABEL[role]} · ${stateLabel(s)}`}>
      <Icon size={compact ? 13 : 14} aria-hidden="true" />
      <span className="ks-chain-name-text">
        <span className="ks-chain-name-main">{name}</span>
        {sub && <small>{sub}</small>}
      </span>
    </span>
  );
}

type PathNames = Map<string, {scenario: string; name: string}>;

function pathName(paths: PathNames, ref: string) {
  const known = paths.get(ref);
  const scenario = known?.scenario ?? definitionScenario(ref);
  return {scenario, name: known?.name ?? scenario};
}

/** One model per view; each button says how many starts reach the admin under it. */
function ModelSwitch({models, model, counts, onPick}: {models: string[]; model: string; counts: Map<string, number>; onPick: (m: string) => void}) {
  return (
    <div className="ks-chain-models" role="group" aria-label="신원 연결 모델">
      {models.map(m => (
        <button key={m} type="button" aria-pressed={m === model} data-assumed={m !== DEFAULT_MODEL ? "" : undefined} onClick={() => onPick(m)}>
          <span>{m === DEFAULT_MODEL ? modelLabel(m) : "취약 환경 가정 포함"}</span>
          <b>관리자 도달 {counts.get(m) ?? 0}곳</b>
        </button>
      ))}
    </div>
  );
}

const MAP = {w: 236, minW: 150, h: 52, gapX: 100, minGapX: 76, gapY: 14};

/** The width the map may take: a box narrows before the map scrolls, so the admin stays in view. */
function useWidth<T extends HTMLElement>(): [(el: T | null) => void, number | undefined] {
  const [width, setWidth] = useState<number>();
  const [el, setEl] = useState<T | null>(null);
  useEffect(() => {
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, [el]);
  return [setEl, width];
}

function mapSize(cols: number, room: number | undefined) {
  if (!room || cols < 2) return {w: MAP.w, gapX: MAP.gapX};
  const fit = (gap: number) => Math.floor((room - (cols - 1) * gap) / cols);
  if (fit(MAP.gapX) >= MAP.w) return {w: MAP.w, gapX: MAP.gapX};
  return {w: Math.max(MAP.minW, Math.min(MAP.w, fit(MAP.minGapX))), gapX: MAP.minGapX};
}

/** Where an edge's word sits: half a gap after its box, so a long arrow keeps its word near where it starts. */
function tagPoint(x1: number, y1: number, x2: number, y2: number, gapX: number) {
  const c = (x2 - x1) / 2;
  const bx = (t: number) => (1 - t) ** 3 * x1 + 3 * (1 - t) ** 2 * t * (x1 + c) + 3 * (1 - t) * t ** 2 * (x2 - c) + t ** 3 * x2;
  const by = (t: number) => (1 - t) ** 3 * y1 + 3 * (1 - t) ** 2 * t * y1 + 3 * (1 - t) * t ** 2 * y2 + t ** 3 * y2;
  const goal = Math.min(x1 + gapX / 2, (x1 + x2) / 2);
  let lo = 0, hi = 1;
  for (let i = 0; i < 24; i++) { const m = (lo + hi) / 2; if (bx(m) < goal) lo = m; else hi = m; }
  return {x: goal, y: by(lo)};
}

function mapNodeName(n: MapNode, byId: Map<string, ChainState>): {name: string; sub: string; title: string; state?: ChainState} {
  if (n.id.startsWith("group:")) {
    const states = n.members.map(m => byId.get(m));
    const pods = states.every(s => s?.kind === "Pod");
    const first = states[0];
    const node = pods && states.every(s => s?.node && s.node === first?.node) ? first?.node : undefined;
    return {
      name: `${pods ? "Pod" : "시작점"} ${n.members.length}곳`,
      sub: `같은 경로${node ? ` · 노드 ${node}` : ""}`,
      title: n.members.map(m => (byId.get(m) ? stateLabel(byId.get(m)!) : m)).join("\n"),
    };
  }
  const s = byId.get(n.id) ?? unknownState(n.id);
  return {...stateParts(s), title: stateLabel(s), state: s};
}

/**
 * Every shortest chain to the admin under one model, drawn once: the farthest starts on the left,
 * the admin on the right. A box picks the starts that pass through it; picking it again lets go.
 */
function AdminMapView({map, byId, paths, focus, selected, onFocus, room}: {
  map: AdminMap; byId: Map<string, ChainState>; paths: PathNames; focus?: string; selected?: string; onFocus: (id?: string) => void; room?: number;
}) {
  const {w, gapX} = mapSize(map.columns.length, room);
  const place = new Map<string, {x: number; y: number}>();
  const tallest = Math.max(...map.columns.map(c => c.length));
  const height = tallest * MAP.h + (tallest - 1) * MAP.gapY;
  map.columns.forEach((col, ci) => {
    const top = (height - (col.length * MAP.h + (col.length - 1) * MAP.gapY)) / 2;
    col.forEach((n, i) => place.set(n.id, {x: ci * (w + gapX), y: top + i * (MAP.h + MAP.gapY)}));
  });
  const width = map.columns.length * w + (map.columns.length - 1) * gapX;
  const lit = focus ? new Set(map.through.get(focus) ?? []) : undefined;
  const on = (starts: string[]) => !lit || starts.some(s => lit.has(s));
  const admins = map.through.get("admin")?.length ?? 0;

  return (
    <div className="ks-chain-map" style={{width, height}}>
      <svg width={width} height={height} aria-hidden="true">
        <defs>
          <marker id="ks-chain-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0,0 L8,4 L0,8 z" className="ks-chain-arrowhead" />
          </marker>
        </defs>
        {map.edges.map(e => {
          const a = place.get(e.from), b = place.get(e.to);
          if (!a || !b) return null;
          const x1 = a.x + w, y1 = a.y + MAP.h / 2, x2 = b.x - 2, y2 = b.y + MAP.h / 2;
          const c = (x2 - x1) / 2;
          return (
            <path key={e.id} d={`M${x1},${y1} C${x1 + c},${y1} ${x2 - c},${y2} ${x2},${y2}`} className="ks-chain-wire"
              data-fixed={fixedRule(e.via.kind) ? "" : undefined} data-dim={on(e.starts) ? undefined : ""} markerEnd="url(#ks-chain-arrow)" />
          );
        })}
      </svg>
      {map.edges.map(e => {
        const a = place.get(e.from), b = place.get(e.to);
        if (!a || !b) return null;
        const p = tagPoint(a.x + w, a.y + MAP.h / 2, b.x, b.y + MAP.h / 2, gapX);
        const title = e.via.kind === "RELATION" && e.via.definition_ref ? pathName(paths, e.via.definition_ref).name : fixedRule(e.via.kind) ?? (e.via.grant ? grantText(e.via.grant) : e.via.kind);
        return (
          <span key={e.id} className="ks-chain-tag" style={{left: p.x, top: p.y}} title={title}
            data-fixed={fixedRule(e.via.kind) ? "" : undefined} data-dim={on(e.starts) ? undefined : ""}>
            {edgeTag(e.via)}
          </span>
        );
      })}
      {map.columns.flat().map(n => {
        const at = place.get(n.id)!;
        const admin = n.id === "admin";
        const shown = mapNodeName(n, byId);
        const role = admin ? "admin" : shown.state ? stateRole(shown.state.kind) : "position";
        const Icon = ROLE_ICON[role];
        const picked = focus === n.id;
        return (
          <button key={n.id} type="button" className="ks-chain-box" style={{left: at.x, top: at.y, width: w, height: MAP.h}}
            data-role={role} data-start={n.start ? "" : undefined} data-dim={on(map.through.get(n.id) ?? []) ? undefined : ""}
            data-selected={!admin && n.members.includes(selected ?? "") ? "" : undefined}
            aria-pressed={admin ? undefined : picked} title={shown.title}
            aria-label={admin ? `클러스터 관리자, ${admins}곳에서 도달, 고른 칸 풀기` : `${shown.title}, 이 칸을 지나는 시작점만 보기`}
            onClick={() => onFocus(admin || picked ? undefined : n.id)}>
            <Icon size={14} aria-hidden="true" />
            <span className="ks-chain-name-text">
              <span className="ks-chain-name-main">{shown.name}</span>
              <small>{admin ? `${admins}곳에서 도달` : shown.sub}</small>
            </span>
          </button>
        );
      })}
    </div>
  );
}

/** The scenario numbers the map shows, with their names, once each. */
function MapLegend({map, paths}: {map: AdminMap; paths: PathNames}) {
  const refs = [...new Set(map.edges.flatMap(e => (e.via.kind === "RELATION" && e.via.definition_ref ? [e.via.definition_ref] : [])))]
    .sort((a, b) => scenarioNumber(a).localeCompare(scenarioNumber(b)));
  const fixed = map.edges.some(e => fixedRule(e.via.kind));
  return (
    <ul className="ks-chain-legend">
      <li><i className="ks-chain-key" />참 경로</li>
      {fixed && <li><i className="ks-chain-key" data-fixed="" />정해진 규칙(토큰 읽기, Pod 진입 등)</li>}
      {refs.map(r => <li key={r}><b>{scenarioNumber(r)}</b>{pathName(paths, r).name}</li>)}
    </ul>
  );
}

/** One edge of the picked chain: its number and name, the paths behind it, the rule's sentence. */
function FlowEdge({edge, evaluation, paths}: {edge: ChainEdge; evaluation: string; paths: PathNames}) {
  const v = edge.via;
  const fixed = fixedRule(v.kind);
  if (v.kind === "RELATION" && v.definition_ref) {
    const {scenario, name} = pathName(paths, v.definition_ref);
    const rel = v.relation;
    const title = rel ? `${SOURCE_USE[v.source_use ?? ""] ?? ""} 성립 관계: ${shortLabel(rel.source).full} → ${rel.target ?? "목표를 정하지 못함"}` : undefined;
    return (
      <span className="ks-chain-flow-edge" title={title}>
        <span className="ks-chain-flow-what"><b>{scenarioNumber(v.definition_ref)}</b> {name}</span>
        <span className="ks-chain-flow-line" aria-hidden="true" />
        <span className="ks-chain-flow-links">
          {(v.path_ids ?? []).map(p => (
            <a key={p} className="table-link" href={href({name: "path", id: evaluation, scenario, path: p, filter: {}})} aria-label={`${name} ${p} 경로 상세`}>{p}</a>
          ))}
        </span>
      </span>
    );
  }
  const text = fixed ?? (v.grant ? grantText(v.grant) : v.kind);
  return (
    <span className="ks-chain-flow-edge" data-fixed="" title={text}>
      <span className="ks-chain-flow-what">{edgeTag(v)}</span>
      <span className="ks-chain-flow-line" aria-hidden="true" />
    </span>
  );
}

/** The picked chain one step a line, read left to right: where it stands, how it moves, where it lands. */
function ChainFlow({doc, row, byId, evaluation, paths}: {doc: IdentityChains; row: ChainReach; byId: Map<string, ChainState>; evaluation: string; paths: PathNames}) {
  const chain = adminChain(doc, row);
  if (!chain.length) return <p className="ks-muted">이 시작점의 체인 목록을 읽지 못했습니다.</p>;
  return (
    <ol className="ks-chain-flow" aria-label="관리자까지 가장 짧은 체인">
      {chain.map((e, i) => (
        <li key={i}>
          <span className="ks-chain-flow-node" data-again={i > 0 ? "" : undefined}><StateName id={e.from} state={byId.get(e.from)} compact /></span>
          <FlowEdge edge={e} evaluation={evaluation} paths={paths} />
          <span className="ks-chain-flow-node" data-admin={e.to === "admin" ? "" : undefined}><StateName id={e.to} state={byId.get(e.to)} compact /></span>
        </li>
      ))}
    </ol>
  );
}

const ROLE_ORDER: StateRole[] = ["admin", "identity", "virtual", "position"];

function StartDetail({doc, row, model, byId, evaluation, paths}: {
  doc: IdentityChains; row: ChainReach; model: string; byId: Map<string, ChainState>; evaluation: string; paths: PathNames;
}) {
  const reached = useMemo(() => reachedStates(doc, row.start, model), [doc, row.start, model]);
  const groups = ROLE_ORDER.map(role => ({role, items: reached.filter(r => stateRole(byId.get(r.id)?.kind ?? "") === role)})).filter(g => g.items.length);
  return (
    <div className="ks-chain-detail">
      <h3><StateName id={row.start} state={byId.get(row.start)} /></h3>
      <p className="ks-chain-verdict" data-admin={row.admin ? "" : undefined}>
        {row.admin ? <>클러스터 관리자에 닿습니다 · 참 경로 <b>{row.admin_depth}개</b>를 거칩니다</> : "클러스터 관리자에는 닿지 않습니다"}
      </p>
      {row.admin && <ChainFlow doc={doc} row={row} byId={byId} evaluation={evaluation} paths={paths} />}
      {!row.complete && <p className="ks-muted ks-chain-note">이 시작점의 체인이 모두 나열되지는 않았습니다.</p>}
      {row.chain_only_paths.length > 0 && (
        <section>
          <h4>체인으로만 닿는 경로 {row.chain_only_paths.length}개</h4>
          <p className="ks-muted ks-chain-note">이 시작점이 직접 시작하지는 않지만, 체인으로 얻은 신원·위치에서 시작하는 참 경로입니다.</p>
          <ul className="ks-lines">
            {row.chain_only_paths.map(ref => {
              const {definition, path} = splitPathRef(ref);
              const {scenario, name} = pathName(paths, definition);
              return (
                <li key={ref}>
                  <a className="table-link" href={href({name: "path", id: evaluation, scenario, path, filter: {}})}>{name}</a>
                  <span className="ks-muted"> {scenario} {path}</span>
                </li>
              );
            })}
          </ul>
        </section>
      )}
      <details className="ks-chain-more">
        <summary>연결로 닿는 상태 {reached.length}개</summary>
        {groups.length ? groups.map(g => (
          <div key={g.role} className="ks-chain-group">
            <span className="ks-chain-group-head">{ROLE_LABEL[g.role]} {g.items.length}</span>
            <ul className="ks-chain-reached">
              {g.items.map(r => <li key={r.id}><StateName id={r.id} state={byId.get(r.id)} compact /><small>{r.depth}단계</small></li>)}
            </ul>
          </div>
        )) : <p className="ks-muted">이 모델에서는 연결로 닿는 상태가 없습니다.</p>}
      </details>
    </div>
  );
}

function StartRow({row, byId, picked, onPick}: {row: ChainReach; byId: Map<string, ChainState>; picked: boolean; onPick: () => void}) {
  const s = byId.get(row.start) ?? unknownState(row.start);
  return (
    <tr className={picked ? "selected" : undefined} onClick={onPick}>
      <td>
        <button className="attack-path-open" aria-label={`${stateLabel(s)} 체인 보기`} onClick={ev => { ev.stopPropagation(); onPick(); }}>
          <StateName id={row.start} state={s} />
        </button>
      </td>
      <td>{row.admin ? <b className="ks-chain-admin-yes">참 경로 {row.admin_depth}개</b> : <span className="ks-muted">닿지 않음</span>}</td>
      <td>{row.chain_only_paths.length ? `${row.chain_only_paths.length}개` : <span className="ks-muted">—</span>}</td>
    </tr>
  );
}

/**
 * The identity chains of one evaluation: which starts reach the cluster admin through the true
 * paths, drawn as one map, and per start its shortest chain and what it reaches. The default model
 * first; another model is picked, not mixed.
 */
export function ChainsView({evaluation: e, picker}: {evaluation: Evaluation; picker: ReactNode}) {
  const chains = useLoad(signal => loadChains(e.id, signal), [e.id]);
  const list = useLoad(signal => api.paths(e.id, {value: "TRUE"}, signal), [e.id]);
  const doc = chains.data;
  const models = useMemo(() => (doc ? chainModels(doc) : []), [doc]);
  const [picked, setPicked] = useState<string>(DEFAULT_MODEL);
  const model = models.includes(picked) ? picked : models.includes(DEFAULT_MODEL) || !models.length ? DEFAULT_MODEL : models[0];
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | undefined>();
  const [focus, setFocus] = useState<string | undefined>();
  const [rest, setRest] = useState(false);
  const [mapRoom, mapWidth] = useWidth<HTMLDivElement>();
  const paths = useMemo<PathNames>(() => {
    const m: PathNames = new Map();
    for (const p of list.data?.paths ?? []) if (p.definition_ref && !m.has(p.definition_ref)) m.set(p.definition_ref, {scenario: p.scenario, name: p.name});
    return m;
  }, [list.data]);
  const byId = useMemo(() => new Map((doc?.states ?? []).map(s => [s.id, s])), [doc]);
  const counts = useMemo(() => new Map(models.map(m => [m, doc ? reachRows(doc, m).filter(r => r.admin).length : 0])), [doc, models]);
  const rows = useMemo(() => (doc ? reachRows(doc, model) : []), [doc, model]);
  const map = useMemo(() => (doc ? adminMap(doc, model) : undefined), [doc, model]);
  const focusStarts = focus ? new Set(map?.through.get(focus) ?? []) : undefined;
  const shown = rows.filter(r => (!focusStarts || focusStarts.has(r.start)) &&
    (!q || `${r.start} ${byId.get(r.start)?.label ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const reaching = shown.filter(r => r.admin);
  const others = shown.filter(r => !r.admin);
  const showOthers = rest || !!q || !reaching.length;
  const visible = showOthers ? shown : reaching;
  const current = visible.find(r => r.start === open) ?? visible[0];
  const admins = rows.filter(r => r.admin);
  const deep = admins.filter(r => (r.admin_depth ?? 0) >= 2).length;
  const pickModel = (m: string) => { setPicked(m); setFocus(undefined); setOpen(undefined); setRest(false); };
  const pickFocus = (id?: string) => {
    setFocus(id);
    const node = id ? map?.columns.flat().find(n => n.id === id) : undefined;
    if (node?.start && node.members.length === 1) setOpen(node.members[0]);
  };
  const focusName = focus && map ? (() => { const n = map.columns.flat().find(x => x.id === focus); return n ? mapNodeName(n, byId).name : focus; })() : undefined;

  return (
    <>
      <div className="attack-filters">
        {picker}
        <label>
          검색
          <input className="ks-filter-input" type="search" placeholder="시작점 이름" value={q} onChange={ev => setQ(ev.target.value)} aria-label="시작점 검색" />
        </label>
        {doc && <div className="attack-result-count"><Search size={16} />시작점 <b>{shown.length}</b>개</div>}
      </div>
      <ErrorNote error={chains.error}>신원 연결을 읽지 못했습니다.</ErrorNote>
      {chains.loading && chains.data === undefined && <Loading />}
      {chains.data === null && (
        <div className="attack-list-empty">
          <Link2 size={32} />
          <h3>이 평가에는 신원 연결이 없습니다</h3>
          <p>신원 연결을 계산하는 엔진으로 평가한 결과부터 나옵니다. 새로 평가하면 볼 수 있습니다.</p>
        </div>
      )}
      {doc && (
        <>
          <div className="ks-chain-head">
            {models.length > 0 && <ModelSwitch models={models} model={model} counts={counts} onPick={pickModel} />}
            <div className="ks-chain-lede">
              <p className="ks-chain-headline">
                {admins.length ? <>시작점 <b>{admins.length}곳</b>에서 클러스터 관리자에 닿습니다{deep > 0 && <> · 그중 <b>{deep}곳</b>은 참 경로를 둘 이상 이어야 닿습니다</>}</> : "클러스터 관리자에 닿는 시작점이 없습니다"}
              </p>
              <p className="ks-muted">참 경로를 이어 다른 신원(토큰·kubelet 자격 증명)이나 위치(Pod 안, 노드 root)를 얻어 가는 체인입니다.</p>
              {model !== DEFAULT_MODEL && <p className="ks-chain-assumed">이 모델의 체인은 취약 환경 가정(수집하지 않은 호스트 파일이 있고 읽힌다 등) 위에서 성립합니다.</p>}
              {!doc.complete && (
                <details className="ks-chain-incomplete">
                  <summary>나열되지 않은 체인이 있을 수 있습니다 · 사유 {doc.incomplete_reasons.length}개</summary>
                  <ul>{doc.incomplete_reasons.map(r => <li key={r}>{incompleteReason(r)} <code>{r}</code></li>)}</ul>
                </details>
              )}
            </div>
          </div>
          {map && map.columns.length > 0 && (
            <section className="ks-chain-map-panel" aria-label="관리자 도달 지도">
              <div className="ks-chain-map-head">
                <h3>관리자 도달 지도</h3>
                <span className="ks-muted">칸을 누르면 그 칸을 지나는 시작점만 아래에 남습니다</span>
              </div>
              <div className="ks-chain-map-scroll" ref={mapRoom}>
                <AdminMapView map={map} byId={byId} paths={paths} focus={focus} selected={current?.start} onFocus={pickFocus} room={mapWidth} />
              </div>
              <MapLegend map={map} paths={paths} />
            </section>
          )}
          {!rows.length ? (
            <div className="attack-list-empty">
              <Link2 size={32} />
              <h3>{modelLabel(model)}에서 이어지는 체인이 없습니다</h3>
              <p>참 경로로 다른 신원이나 위치를 얻는 시작점이 이 모델에는 없습니다.{models.length > 1 && " 다른 모델을 골라 볼 수 있습니다."}</p>
            </div>
          ) : (
            <div className="ks-chain-layout">
              <div>
                {focus && (
                  <div className="ks-chain-focus">
                    <span><b>{focusName}</b>을(를) 지나는 시작점 {focusStarts?.size ?? 0}곳</span>
                    <button type="button" onClick={() => setFocus(undefined)} aria-label="지도에서 고른 칸 풀기"><X size={14} aria-hidden="true" />풀기</button>
                  </div>
                )}
                <div className="attack-table-scroll" role="region" aria-label="체인 시작점 목록" tabIndex={0}>
                  <table className="attack-path-table ks-chain-table" aria-label="체인 시작점 목록">
                    <colgroup><col style={{width: "52%"}} /><col style={{width: "21%"}} /><col style={{width: "27%"}} /></colgroup>
                    <thead>
                      <tr><th>시작점</th><th>관리자까지</th><th title="체인으로 얻은 신원·위치에서만 시작하는 참 경로">체인으로만 닿는 경로</th></tr>
                    </thead>
                    <tbody>
                      {reaching.map(r => <StartRow key={r.start} row={r} byId={byId} picked={current?.start === r.start} onPick={() => setOpen(r.start)} />)}
                      {reaching.length > 0 && others.length > 0 && !q && (
                        <tr className="ks-chain-fold">
                          <td colSpan={3}>
                            <button type="button" aria-expanded={rest} onClick={() => setRest(!rest)}>
                              {rest ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
                              관리자에 닿지 않는 시작점 {others.length}곳
                            </button>
                          </td>
                        </tr>
                      )}
                      {showOthers && others.map(r => <StartRow key={r.start} row={r} byId={byId} picked={current?.start === r.start} onPick={() => setOpen(r.start)} />)}
                    </tbody>
                  </table>
                  {!shown.length && <p className="ks-muted ks-chain-none">조건에 맞는 시작점이 없습니다.</p>}
                </div>
              </div>
              {current && <StartDetail doc={doc} row={current} model={model} byId={byId} evaluation={e.id} paths={paths} />}
            </div>
          )}
        </>
      )}
    </>
  );
}
