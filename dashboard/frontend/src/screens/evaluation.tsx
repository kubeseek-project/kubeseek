import {useEffect, useId, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode} from "react";
import {Activity, Boxes, ChevronDown, FileDown, RotateCcw, Trash2, Waypoints, Wrench, X} from "lucide-react";
import {ErrorNotice} from "@/components/notices";
import {Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle} from "@/components/ui/sheet";
import {Select, SelectContent, SelectItem, SelectTrigger, SelectValue} from "@/components/ui/select";
import {api, type DigestPath, type Evaluation, type Names, type PathAcceptance} from "@/api";
import {refreshAll, useLoad} from "@/lib/use-load";
import {dateTime, finished, REMEDIATION_LABEL, VALUE_LABEL, VALUES} from "@/lib/format";
import {pathReason, reasonText} from "@/lib/selection";
import {InfraGroup, RiskReasons, splitDetail, WholeNames} from "@/components/recommendation-parts";
import {countValues, searchPaths, sortPaths} from "@/lib/paths";
import {effectLabel} from "@/lib/effects";
import {groupGraph, groupMarks, pathGraph, recommendationMarks, type GraphNode, type Mark, type PathGraph} from "@/lib/graph";
import {candidateIndex, criterionResult, infraPaths, pathResult, severityLine, STATUS_LABEL, targetLabel, type Candidate, type PathResult, type Recommendations} from "@/lib/recommend";
import {RecommendationControl, RecommendationDetails} from "@/components/graph-recommendation";
import {href, type PathFilter} from "@/lib/route";
import {pathStory} from "@/lib/story";
import {EffectName, ErrorNote, FieldSelect, Loading, useTopOnPage, ValueBadge} from "@/components/common";
import {RunDetails} from "@/screens/record";
import {groupSpace, PathGraphCanvas} from "@/components/path-graph";
import {loadRecommendations, PathEvidence} from "@/components/path-evidence";
import {cancelEvaluation, DeleteDialog} from "@/screens/evaluations";
import {AcceptanceBadge, PathException, REMEDIATION_NOTE, RemediationControl, useRemediations, type ConnectionDraft} from "@/components/manage";
import {acceptanceOf, countAcceptance} from "@/lib/exceptions";
import {csv, download, inProject, stamp} from "@/lib/assets";
import {assumedSentence, assumptionText, byCategory, categoryLabel, pathAssumptions, restsOnVulnerable} from "@/lib/assumptions";
import {recordExport} from "@/screens/assets";
import {ChainsView} from "@/screens/chains";

const RISKS = ["critical", "high", "medium", "low"];

function Risk({result}: {result?: PathResult}) {
  const severity = result?.impact?.severity;
  const level = severity && RISKS.includes(severity.toLowerCase()) ? severity.toLowerCase() : "unrated";
  const text = severity ? severity.charAt(0).toUpperCase() + severity.slice(1).toLowerCase() : "미평가";
  return <span className={`attack-risk ${level}`} title={typeof result?.risk?.score === "number" ? `위험 점수 ${result.risk.score}` : undefined}>{text}</span>;
}

/** infra: the path starts in node infrastructure; left out of the list unless asked for, and folded below it. */
type Row = {path: DigestPath; key: string; graph: PathGraph; risk?: PathResult; namespaces: string; acceptance?: PathAcceptance; infra?: boolean};
type SortKey = "value" | "scenario" | "source" | "target" | "namespace" | "steps" | "risk";
type Sort = {key: SortKey; direction: "asc" | "desc"} | null;

const pathKey = (p: Pick<DigestPath, "scenario" | "path">) => `${p.scenario}/${p.path}`;
const endpoint = (nodes: GraphNode[]) => nodes[0];
const more = (items: readonly unknown[]) => (items.length > 1 ? ` 외 ${items.length - 1}` : "");

function sortValue(row: Row, key: SortKey): string | number | null {
  switch (key) {
    case "value": return VALUES.indexOf(row.path.value);
    case "scenario": return `${row.path.scenario} ${row.path.path}`;
    case "source": return endpoint(row.graph.starts)?.name ?? null;
    case "target": return endpoint(row.graph.ends)?.name ?? null;
    case "namespace": return row.namespaces || null;
    case "steps": return row.graph.steps || null;
    case "risk": return riskOrder(row.risk);
  }
}

/** The column shows the grade, so the grade orders it first and the score only breaks ties
 *  within a grade; a path with neither sorts last. */
function riskOrder(result?: PathResult): number | null {
  const severity = result?.impact?.severity?.toLowerCase();
  const score = typeof result?.risk?.score === "number" ? result.risk.score : null;
  const rank = severity && RISKS.includes(severity) ? RISKS.indexOf(severity) : null;
  if (rank === null && score === null) return null;
  return (rank ?? RISKS.length) * 1e9 - (score ?? 0);
}

function sortRows(rows: Row[], sort: Sort): Row[] {
  if (!sort) return rows;
  return [...rows].sort((a, b) => {
    const l = sortValue(a, sort.key), r = sortValue(b, sort.key);
    if (l === null && r !== null) return 1;
    if (r === null && l !== null) return -1;
    const c = l === null || r === null ? 0 : typeof l === "number" && typeof r === "number" ? l - r : String(l).localeCompare(String(r), "ko", {numeric: true});
    return c * (sort.direction === "asc" ? 1 : -1) || a.key.localeCompare(b.key, "en", {numeric: true});
  });
}

/**
 * The list's mark on a path that rests on assumptions, as its details say: one that holds only under a
 * vulnerable-environment assumption stands out, the rest (general environment, attacker) are muted.
 */
function AssumedMark({path}: {path: DigestPath}) {
  const list = pathAssumptions(path);
  if (!list.length) return null;
  const vulnerable = restsOnVulnerable(path);
  const title = vulnerable
    ? `취약 환경 가정으로 성립: ${list.filter(a => a.category === "VULNERABLE").map(a => assumptionText(a.name)).join(" · ")}`
    : `가정하고 판정: ${byCategory(list).map(g => `${categoryLabel(g.category)} — ${g.names.map(assumptionText).join(" · ")}`).join(" / ")}`;
  return <span className="path-assumed-badge" data-mild={vulnerable ? undefined : true} title={title}>가정</span>;
}

/** What a decided path rests on, from the digest; nothing when it rests on none. */
function PathAssumptions({path}: {path: DigestPath}) {
  const list = pathAssumptions(path);
  if (!list.length) return null;
  const vulnerable = restsOnVulnerable(path);
  return (
    <div className="path-assumptions" data-vulnerable={vulnerable || undefined}>
      <p className="path-assumptions-lead">
        <b>가정</b>
        {vulnerable ? "취약 환경 가정으로 성립한 경로입니다. 관측하지 못한 아래 조건이 맞을 때만 성립합니다."
          : path.value === "TRUE" ? "아래 조건을 가정하고 성립을 판정했습니다." : "아래 조건을 가정하고 판정했습니다."}
      </p>
      {byCategory(list).map(g => (
        <div key={g.category} className="path-assumptions-group">
          <span>{categoryLabel(g.category)}</span>
          <ul>{g.names.map(n => <li key={n}>{assumptionText(n)} <code>{n}</code></li>)}</ul>
        </div>
      ))}
    </div>
  );
}

function NodeDetails({node, graph, evaluation, onClear, onUngroup, recommended, children}: {
  node: GraphNode | null;
  graph: PathGraph;
  evaluation: string;
  onClear: () => void;
  onUngroup: () => void;
  /** Member ids that carry a shown recommendation. */
  recommended?: Set<string>;
  children?: ReactNode;
}) {
  if (node?.members) {
    const into = graph.edges.filter(e => e.target === node.id);
    const out = graph.edges.filter(e => e.source === node.id);
    const name = (id: string) => graph.nodes.find(n => n.id === id)?.name ?? id;
    return (
      <div className="attack-path-detail attack-selected-asset">
        <h3>선택한 묶음</h3>
        {children}
        <p>경로에서 같은 역할을 하는 {node.kind} {node.members.length}개를 한 노드로 묶었습니다. 모두 같은 앞뒤 자산과, 같은 효과로 연결됩니다.</p>
        {node.assumed && <p>모두 관측된 자산이 아닙니다. {assumedSentence(node.assumed)} <code>{node.assumed}</code></p>}
        <dl>
          <div><dt>유형</dt><dd>{node.kind}</dd></div>
          <div><dt>위치</dt><dd>{groupSpace(node.members)}</dd></div>
          <div><dt>앞</dt><dd>{into.length ? into.map(e => name(e.source)).join(", ") : "경로 시작"}</dd></div>
          <div><dt>뒤</dt><dd>{out.length ? out.map(e => name(e.target)).join(", ") : "경로 끝"}</dd></div>
        </dl>
        <ul className="graph-group-members" aria-label={`${node.name} 목록`}>
          {node.members.map(m => (
            <li key={m.id}>
              <span title={m.label}>{m.name}<small>{m.namespace || "클러스터 범위"}{recommended?.has(m.id) ? " · 추천 자산" : ""}</small></span>
              {m.uid && <a href={href({name: "assets", evaluation, uid: m.uid})} aria-label={`${m.name} 자산에서 보기`}><Boxes size={13} /></a>}
            </li>
          ))}
        </ul>
        <button onClick={onUngroup}>묶음 풀고 모두 보기</button>
        <button onClick={onClear}>전체 경로 근거 보기</button>
      </div>
    );
  }
  if (!node) {
    return (
      <div className="attack-path-detail attack-selected-asset">
        <h3>선택한 자산</h3>
        <p>그래프의 자산을 선택하면 해당 자산의 상세 정보를 확인할 수 있습니다.</p>
      </div>
    );
  }
  const into = graph.edges.filter(e => e.target === node.id);
  const out = graph.edges.filter(e => e.source === node.id);
  return (
    <div className="attack-path-detail attack-selected-asset">
      <h3>선택한 경로 자산</h3>
      {children}
      <dl>
        <div><dt>이름</dt><dd>{node.name}</dd></div>
        <div><dt>유형</dt><dd>{node.kind}</dd></div>
        <div><dt>네임스페이스</dt><dd>{node.namespace || (node.effect ? "—" : "클러스터 범위")}</dd></div>
        {node.uid && <div><dt>UID</dt><dd style={{overflowWrap: "anywhere"}}>{node.uid}</dd></div>}
        <div><dt>전체 표기</dt><dd style={{overflowWrap: "anywhere"}}>{node.label}</dd></div>
        {node.assumed && <div><dt>가정</dt><dd>관측된 자산이 아닙니다. {assumedSentence(node.assumed)} <code>{node.assumed}</code></dd></div>}
        <div><dt>연결</dt><dd>들어옴 {into.length}개 · 나감 {out.length}개{node.effect ? " · 연결의 효과" : ""}</dd></div>
      </dl>
      {node.uid && <a className="ex-button" href={href({name: "assets", evaluation, uid: node.uid})}><Boxes size={13} />자산에서 보기</a>}
      <button onClick={onClear}>전체 경로 근거 보기</button>
    </div>
  );
}

function PathSheet({evaluation, row, names, recs, recsError, onClose, restoreFocus}: {
  evaluation: Evaluation;
  row: Row | undefined;
  names: Names;
  recs: Recommendations | null | undefined;
  recsError?: Error;
  onClose: () => void;
  restoreFocus: () => void;
}) {
  const prefix = useId().replaceAll(":", "");
  const [tab, setTab] = useState("graph");
  const [selected, setSelected] = useState<string | null>(null);
  const key = row?.key;
  useEffect(() => {
    setSelected(null);
    setTab(row?.path.value === "TRUE" && row.graph.nodes.length ? "graph" : "evidence");
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  const tabs: [string, string][] = [["graph", "경로 그래프"], ["evidence", "분석 근거"], ["assets", "관련 자산"]];
  const p = row?.path;
  const full = row?.graph;
  // Objects that play the same part are shown as one node until unfolded.
  const [folding, setFolding] = useState(true);
  const folded = useMemo(() => (full ? groupGraph(full) : undefined), [full]);
  const grouping = folding && !!folded?.groups;
  const g = grouping ? folded!.graph : full;
  const node = g?.nodes.find(n => n.id === selected) ?? null;
  function fold(on: boolean) {
    setFolding(on);
    setSelected(id => (!id ? id : on ? folded?.groupOf.get(id) ?? id : id.startsWith("group:") ? null : id));
  }

  // The recommendation shown over the graph: off until asked for, as before.
  const [criterion, setCriterion] = useState<string>();
  const [showing, setShowing] = useState(false);
  useEffect(() => setShowing(false), [key]);
  const criteria = recs?.criteria ?? [];
  const chosen = criterion && criteria.some(c => c.criterion === criterion) ? criterion : criteria[0]?.criterion;
  const result = recs && p && chosen ? pathResult(recs, p.scenario, p.path) : undefined;
  // the 경로 요약 in words: this path's method, outcome, route and holders
  const impact = recs && p ? pathResult(recs, p.scenario, p.path)?.impact : undefined;
  const story = useMemo(() => (p ? pathStory(p, full, names, impact) : undefined), [p, full, names, impact]);
  const picked = result && chosen ? criterionResult(result, chosen) : undefined;
  const index = useMemo(() => (recs ? candidateIndex(recs) : new Map<string, Candidate>()), [recs]);
  const tops = (picked?.top_candidates ?? []).map(k => index.get(k)).filter((c): c is Candidate => !!c);
  const found = useMemo(() => (full ? recommendationMarks(full, tops) : {marks: new Map<string, Mark[]>(), outside: [] as string[]}), [full, tops.map(c => c.key).join("\n")]); // eslint-disable-line react-hooks/exhaustive-deps
  const landing = useMemo(() => (grouping ? {...found, marks: groupMarks(found.marks, folded!.groupOf)} : found), [found, grouping, folded]);
  const marked = showing ? new Set(landing.marks.keys()) : undefined;
  const label = criteria.find(c => c.criterion === chosen)?.label ?? chosen ?? "";
  const status = !showing ? "경로만 표시 중"
    : recsError ? "조치 추천을 읽지 못했습니다"
    : recs === undefined ? "추천 계산 결과 조회 중"
    : recs === null ? "이 평가에는 조치 추천이 없습니다"
    : !tops.length ? "이 경로의 확정 추천 없음"
    : `추천 자산 ${found.marks.size}개${landing.outside.length ? ` · 그래프 밖 대상 ${landing.outside.length}개` : ""}${picked?.selection_reason?.status === "TIED_TOP" ? " / 동순위 포함" : ""}`;
  const nodeMarks = node ? landing.marks.get(node.id) : undefined;
  const remediations = useRemediations();
  // A connection row of the evidence asks for an exception on that connection only.
  const [draft, setDraft] = useState<ConnectionDraft | null>(null);
  useEffect(() => setDraft(null), [key]);

  return (
    <Sheet open={!!row} onOpenChange={open => { if (!open) onClose(); }}>
      <SheetContent className="attack-detail-sheet" onCloseAutoFocus={event => { event.preventDefault(); restoreFocus(); }}>
        <SheetHeader className="attack-detail-header">
          <span>경로 상세</span>
          <SheetTitle>{p && <>{p.scenario} · {p.name} <ValueBadge value={p.value} /><AssumedMark path={p} /> {p.value === "TRUE" && <Risk result={row?.risk} />} <AcceptanceBadge acceptance={row?.acceptance} /></>}</SheetTitle>
          <SheetDescription>{p && `${p.scenario}/${p.path} · ${p.definition_ref}`}</SheetDescription>
          {row && full && full.nodes.length > 0 && (
            <div className="attack-detail-meta">
              <span>{row.namespaces || "클러스터 범위"}{full.starts.length > 0 && ` / ${endpoint(full.starts)!.name}${more(full.starts)} → ${endpoint(full.ends)?.name ?? "—"}${more(full.ends)}`}</span>
              <span>{full.nodes.length}개 자산 · {full.edges.length}개 연결 · 최대 {full.steps}단계 · 증인 {full.witnesses}개</span>
            </div>
          )}
        </SheetHeader>
        <div className="attack-detail-tabs" role="tablist" aria-label="경로 상세 정보">
          {tabs.map(([id, title]) => (
            <button
              key={id}
              id={prefix + id}
              role="tab"
              aria-controls={prefix + id + "-panel"}
              aria-selected={tab === id}
              tabIndex={tab === id ? 0 : -1}
              onKeyDown={event => {
                const ids = tabs.map(t => t[0]);
                const i = ids.indexOf(id);
                const next = event.key === "ArrowRight" ? ids[(i + 1) % 3] : event.key === "ArrowLeft" ? ids[(i + 2) % 3] : event.key === "Home" ? ids[0] : event.key === "End" ? ids[2] : null;
                if (next) {
                  event.preventDefault();
                  setTab(next);
                  document.getElementById(prefix + next)?.focus();
                }
              }}
              onClick={() => setTab(id)}
            >
              {title}
            </button>
          ))}
        </div>
        <div className="attack-detail-body" role="tabpanel" id={prefix + tab + "-panel"} aria-labelledby={prefix + tab}>
          {p && g && tab === "graph" && (g.nodes.length ? (
            <PathGraphCanvas
              graph={g}
              selectedId={selected}
              onSelect={setSelected}
              marked={marked}
              toolbar={portal => criteria.length > 0 && chosen && (
                <RecommendationControl
                  criteria={criteria}
                  criterion={chosen}
                  onCriterion={v => { setCriterion(v); setShowing(true); }}
                  onActivate={() => setShowing(true)}
                  status={status}
                  portalContainer={portal}
                />
              )}
              aside={(
                <>
                  {showing && recs && picked && tops.length > 0 && (
                    <div className="attack-choke-card">
                      <span>{label} · 추천 조치</span>
                      {/* what the card's candidates are and are not, before them */}
                      <small className="ks-rec-note">{STATUS_LABEL[picked.selection_reason?.status ?? ""] ?? picked.selection_reason?.status ?? "—"} · {REMEDIATION_NOTE}</small>
                      {/* several first-ranked candidates: why they tie, said once above them */}
                      {tops.length > 1 && (() => {
                        const why = pathReason(picked, tops[0].key);
                        return <p className="ks-rec-tie"><b>1순위 {tops.length}개</b>{why && ` · ${reasonText(why)}`}</p>;
                      })()}
                      {/* each candidate a line; its graph link and status buttons open under it, the first one open */}
                      {tops.map((c, i) => {
                        const on = [...landing.marks].filter(([, ms]) => ms.some((m: Mark) => m.key === c.key)).map(([id]) => g.nodes.find(n => n.id === id)!);
                        const state = remediations.data?.get(c.key)?.status;
                        const title = splitDetail(c.description ?? c.fix ?? c.key);
                        return (
                          <details key={c.key} className="ks-rec-item" open={i === 0 || undefined}>
                            <summary>
                              <h3><i>!</i><span><WholeNames text={title.main} />{title.detail && <small className="ks-rec-detail"><WholeNames text={title.detail} /></small>}</span><ChevronDown size={14} className="ks-rec-chevron" aria-hidden /></h3>
                              <p>{on.length ? `그래프 표시: ${on.slice(0, 3).map(n => n.name).join(", ")}${on.length > 3 ? ` 외 ${on.length - 3}` : ""}` : `그래프 밖 대상: ${(c.targets ?? []).map(targetLabel).join(", ") || "—"}`}{state && state !== "OPEN" && <span className="workflow-badge">{REMEDIATION_LABEL[state]}</span>}</p>
                            </summary>
                            <div className="ks-rec-body">
                              {on.length > 0 && <button onClick={() => setSelected(on[0].id)}>그래프에서 자산 정보 보기</button>}
                              {picked.criterion === "RISK" && <RiskReasons doc={recs} candidate={c} />}
                              <RemediationControl candidate={c} remediations={remediations} note={false} />
                            </div>
                          </details>
                        );
                      })}
                    </div>
                  )}
                  <div className="attack-path-detail attack-path-summary">
                    <h3>경로 요약</h3>
                    <p className="path-story-lead">{story!.lead}</p>
                    {story!.impact && <p className="path-story-reach">{story!.impact}</p>}
                    {story!.route.length > 0 && (
                      <ol className="path-story-route" aria-label="경로의 연결">
                        {story!.route.map((s, i) => (
                          <li key={i}><span>{s.role}</span><b>{s.kind}</b><code title={s.label}>{s.name}{s.more > 0 ? ` 외 ${s.more}` : ""}</code></li>
                        ))}
                      </ol>
                    )}
                    {story!.reach && <p className="path-story-reach">{story!.reach}</p>}
                    {story!.holders.length > 0 && (
                      <div className="path-story-hold">
                        <p><span>차단하려면</span> 아래 항목 중 하나를 수정합니다.</p>
                        <ul>
                          {story!.holders.slice(0, 4).map(h => <li key={h} title={h}>{h}</li>)}
                          {story!.holders.length > 4 && <li className="more">외 {story!.holders.length - 4}개</li>}
                        </ul>
                        <p>지점 {story!.points}곳의 대안은 분석 근거 탭에 있습니다.</p>
                      </div>
                    )}
                    <PathAssumptions path={p} />
                    <small className="path-story-foot"><span className="nowrap">효과 <EffectName code={p.effect} /></span> · <span className="nowrap">수집 {dateTime(evaluation.collected_at)} 기준</span></small>
                    {!!folded?.groups && (
                      <div className="graph-group-note">
                        <p>{grouping
                          ? `앞뒤 연결이 같은 자산 ${folded.grouped}개를 ${folded.groups}개 묶음으로 표시 중입니다. 묶음을 누르면 목록이 보입니다.`
                          : `자산 ${full!.nodes.length}개를 모두 표시 중입니다. 묶으면 노드 ${folded.graph.nodes.length}개로 줄어듭니다.`}</p>
                        <button aria-pressed={grouping} onClick={() => fold(!grouping)}>{grouping ? "묶음 풀고 모두 보기" : "같은 연결 묶어 보기"}</button>
                      </div>
                    )}
                  </div>
                </>
              )}
              detail={(
                <NodeDetails node={node} graph={g} evaluation={evaluation.id} onClear={() => setSelected(null)} onUngroup={() => fold(false)} recommended={showing ? new Set(found.marks.keys()) : undefined}>
                  {showing && recs && picked && nodeMarks && (
                    <RecommendationDetails doc={recs} result={picked} label={label} marks={nodeMarks} candidates={tops.filter(c => nodeMarks.some((m: Mark) => m.key === c.key))} />
                  )}
                </NodeDetails>
              )}
            />
          ) : (
            <div className="attack-empty">
              <Waypoints size={49} />
              <h3>{p.value === "TRUE" ? "그릴 연결이 없습니다" : `${VALUE_LABEL[p.value]} 경로입니다`}</h3>
              <p>{p.value === "TRUE" ? "엔진 결과에 이 경로의 연결 정보가 없습니다." : "그래프는 성립한 경로의 연결로 그립니다."}</p>
              <span>판정 이유는 분석 근거에서 확인할 수 있습니다.</span>
            </div>
          ))}
          {p && row && tab === "evidence" && (
            <>
              <PathEvidence path={p} names={names} recs={recs} recsError={recsError} onException={p.value === "TRUE" ? setDraft : undefined}>
                <PathException pathKey={row.key} name={`${p.scenario} · ${p.name}`} acceptance={row.acceptance} draft={draft} onDraft={setDraft} />
              </PathEvidence>
            </>
          )}
          {g && tab === "assets" && (
            <div className="attack-related-assets">
              {g.nodes.length === 0 && <p>관련 자산이 없습니다.</p>}
              {g.nodes.map(n => (
                <article key={n.id}>
                  <h3>{n.name}</h3>
                  <p>{n.kind} / {n.namespace || (n.effect ? "연결의 효과" : "클러스터 범위")}</p>
                  {n.uid && <small>UID {n.uid}</small>}
                  <small>{n.label}</small>
                  {n.uid && <a className="ex-button" href={href({name: "assets", evaluation: evaluation.id, uid: n.uid})}><Boxes size={13} />자산에서 보기</a>}
                </article>
              ))}
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

function EvaluationPicker({id, view}: {id: string; view?: string}) {
  const list = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const done = (list.data?.evaluations ?? []).filter(e => e.state === "SUCCEEDED");
  const ids = done.some(e => e.id === id) ? done : [{id, finished_at: undefined, collected_at: undefined} as Pick<Evaluation, "id" | "finished_at" | "collected_at">, ...done];
  // the same menu as the scenario picker beside it; a native select cannot cap how many it shows
  return (
    <div className="attack-scenario-picker attack-eval-picker">
      <span>평가</span>
      <Select value={id} onValueChange={v => { window.location.hash = href({name: "evaluation", id: v, filter: view ? {view} : {}}); }}>
        <SelectTrigger aria-label="보안 그래프 평가" className="attack-scenario-trigger"><SelectValue /></SelectTrigger>
        <SelectContent className="attack-scenario-menu attack-eval-menu" position="popper" align="start" sideOffset={6}>
          {ids.map(e => <SelectItem key={e.id} value={e.id}>{e.collected_at || e.finished_at ? `${dateTime(e.collected_at || e.finished_at)} · ${e.id.slice(-6)}` : e.id}</SelectItem>)}
        </SelectContent>
      </Select>
    </div>
  );
}

// Page size of the path list, kept in this browser.
const PREFS = "kubeseek.paths.prefs";
// Riskiest first ("asc" on risk is the highest grade first, then the highest score
// within it; see riskOrder). A picked order lasts while the app is open; a reload starts
// riskiest first again.
const RISK_FIRST: Sort = {key: "risk", direction: "asc"};
let sessionSort: Sort = RISK_FIRST;
function readPageSize(): number {
  try {
    const raw = JSON.parse(localStorage.getItem(PREFS) ?? "{}") as {pageSize?: unknown};
    return [10, 20, 30, 50].includes(raw.pageSize as number) ? (raw.pageSize as number) : 10;
  } catch {
    return 10;
  }
}

// The list holds paths that hold or could not be decided; a FALSE path is
// not a finding. "any" shows both, anything else (the default) only TRUE.
type Shown = "TRUE" | "UNKNOWN" | "any";
const shownOf = (value?: string): Shown => (value === "UNKNOWN" || value === "any" ? value : "TRUE");
function savePageSize(pageSize: number) {
  try {
    localStorage.setItem(PREFS, JSON.stringify({pageSize}));
  } catch {
    // storage refused (private mode): the choice lasts for this page only
  }
}

// Path table columns: shares of the table's width until someone drags a border,
// then pixel widths (kept in localStorage) and the table may scroll sideways.
const COLUMN_SHARE = [9, 28, 18, 18, 13, 7, 7]; // percent of the table width; a whole row opens the path
const COLUMN_MIN = [72, 140, 96, 96, 96, 60, 64];
const COLUMNS_KEY = "kubeseek.pathColumns";

function useColumnWidths(): [number[] | null, (w: number[] | null) => void] {
  const [widths, setWidths] = useState<number[] | null>(() => {
    try {
      const v: unknown = JSON.parse(localStorage.getItem(COLUMNS_KEY) ?? "null");
      return Array.isArray(v) && v.length === COLUMN_SHARE.length && v.every(n => typeof n === "number" && n > 0) ? v : null;
    } catch {
      return null;
    }
  });
  useEffect(() => {
    try {
      if (widths) localStorage.setItem(COLUMNS_KEY, JSON.stringify(widths));
      else localStorage.removeItem(COLUMNS_KEY);
    } catch {
      // storage refused: the widths last for this page only
    }
  }, [widths]);
  return [widths, setWidths];
}

/** One line that ends in "…" when it does not fit, with a count that always shows. */
function Clip({text, extra, title}: {text: string; extra?: string; title?: string}) {
  return <span className="attack-clip" title={title ?? (extra ? `${text}${extra}` : text)}><span>{text}</span>{extra && <b>{extra.trim()}</b>}</span>;
}

function PathTable({evaluation: e, filter, open}: {evaluation: Evaluation; filter: PathFilter; open?: {scenario: string; path: string}}) {
  const [widths, setWidths] = useColumnWidths();
  const table = useRef<HTMLTableElement>(null);
  /** Drags column i's right border; the first drag turns the shares into pixels. */
  function resize(i: number, ev: ReactPointerEvent) {
    ev.preventDefault();
    ev.stopPropagation();
    const heads = [...(table.current?.querySelectorAll<HTMLElement>("thead th") ?? [])].slice(0, COLUMN_SHARE.length);
    const base = widths ?? heads.map(th => Math.round(th.getBoundingClientRect().width));
    const x0 = ev.clientX;
    const move = (m: PointerEvent) => setWidths(base.map((w, j) => (j === i ? Math.max(COLUMN_MIN[i], Math.round(base[i] + m.clientX - x0)) : w)));
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      document.body.classList.remove("ks-col-resizing");
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    document.body.classList.add("ks-col-resizing");
  }
  function nudge(i: number, by: number) {
    const heads = [...(table.current?.querySelectorAll<HTMLElement>("thead th") ?? [])].slice(0, COLUMN_SHARE.length);
    const base = widths ?? heads.map(th => Math.round(th.getBoundingClientRect().width));
    setWidths(base.map((w, j) => (j === i ? Math.max(COLUMN_MIN[i], w + by) : w)));
  }
  const total = widths?.reduce((a, b) => a + b, 0);
  const list = useLoad(signal => api.paths(e.id, {}, signal), [e.id]);
  const recs = useLoad(signal => loadRecommendations(e.id, signal), [e.id]);
  const projects = useLoad(signal => api.projects(signal), []);
  const project = projects.data?.projects.find(p => p.id === filter.project);
  const labelled = !!project && Object.keys(project.labels).length > 0;
  const assets = useLoad(signal => (labelled ? api.assets(e.id, signal) : Promise.resolve(null)), [e.id, labelled]);
  const [q, setQ] = useState(filter.q ?? "");
  const [sort, setSort] = useState<Sort>(sessionSort);
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(readPageSize);
  useEffect(() => savePageSize(pageSize), [pageSize]);
  useEffect(() => { sessionSort = sort; }, [sort]);
  const rowButtons = useRef(new Map<string, HTMLButtonElement>());
  const scroller = useRef<HTMLDivElement>(null);
  useTopOnPage(scroller, `${page}/${pageSize}`);
  const names = list.data?.names ?? {};
  const shownValue = shownOf(filter.value);

  const infra = useMemo(() => infraPaths(recs.data), [recs.data]);
  const showInfra = filter.infra === "show";
  const every = useMemo<Row[]>(() => sortPaths(list.data?.paths ?? []).map(p => {
    const graph = pathGraph(p, list.data?.names ?? {});
    return {
      infra: infra.has(pathKey(p).toLowerCase()),
      path: p,
      key: pathKey(p),
      graph,
      risk: recs.data ? pathResult(recs.data, p.scenario, p.path) : undefined,
      namespaces: [...new Set(graph.nodes.map(n => n.namespace).filter(Boolean))].sort().join(", "),
      acceptance: p.value === "TRUE" ? acceptanceOf(list.data?.acceptance, pathKey(p)) : undefined,
    };
  }), [list.data, recs.data, infra]);
  const decided = useMemo(() => every.filter(r => r.path.value !== "FALSE"), [every]);
  // Paths an approved exception fully accepts are left out unless asked for: they stay on
  // 예외 관리 and in the detail. Partly accepted ones count as open and stay.
  const showAccepted = filter.accepted === "show";
  const acceptedRows = decided.filter(r => r.acceptance?.state === "accepted").length;
  const kept = useMemo(() => (showAccepted ? decided : decided.filter(r => r.acceptance?.state !== "accepted")), [decided, showAccepted]);
  // node infrastructure paths join the list only when asked for (drawn apart then); they are always folded below it
  const infraRows = kept.filter(r => r.infra).length;
  const all = useMemo(() => (showInfra ? kept : kept.filter(r => !r.infra)), [kept, showInfra]);
  const scenarios = useMemo(() => {
    const m = new Map<string, {name: string; n: number}>();
    for (const r of all) {
      const s = m.get(r.path.scenario);
      if (s) s.n++;
      else m.set(r.path.scenario, {name: r.path.name, n: 1});
    }
    return [...m].sort(([a], [b]) => a.localeCompare(b, "en", {numeric: true}));
  }, [all]);
  const namespaceOptions = useMemo(() => [...new Set(all.flatMap(r => r.graph.nodes.map(n => n.namespace).filter((x): x is string => !!x)))].sort(), [all]);
  const byUid = useMemo(() => new Map((assets.data?.assets ?? []).map(a => [a.uid, a])), [assets.data]);
  // A path is in a project or namespace when one of its objects is.
  const inProjectScope = (r: Row) => !project || r.graph.nodes.some(n => {
    if (n.effect) return false;
    const a = n.uid ? byUid.get(n.uid) : undefined;
    if (a) return inProject(a, project);
    return !labelled && inProject({kind: n.kind, name: n.name, namespace: n.namespace, labels: {}}, project);
  });
  const narrow = (from: Row[]) => {
    const scoped = from.filter(r => (!filter.ns || r.graph.nodes.some(n => n.namespace === filter.ns)) && inProjectScope(r));
    const inScenario = filter.scenario ? scoped.filter(r => r.path.scenario.toLowerCase() === filter.scenario!.toLowerCase()) : scoped;
    const searched = new Set(searchPaths(inScenario.map(r => r.path), q).map(pathKey));
    return inScenario.filter(r => searched.has(r.key));
  };
  const matching = narrow(all);
  const infraMatching = sortRows(narrow(kept.filter(r => r.infra)), RISK_FIRST);
  const counts = countValues(matching.map(r => r.path));
  // partly accepted ones count as open
  const partial = countAcceptance(matching.filter(r => r.path.value === "TRUE").map(r => r.acceptance)).partial;
  const rows = sortRows(shownValue === "any" ? matching : matching.filter(r => r.path.value === shownValue), sort);
  const pageCount = Math.max(1, Math.ceil(rows.length / pageSize));
  const current = Math.min(page, pageCount - 1);
  const shown = rows.slice(current * pageSize, (current + 1) * pageSize);
  useEffect(() => setPage(0), [filter.value, filter.scenario, filter.project, filter.ns, filter.accepted, filter.infra, q]);

  function exportCSV() {
    const name = `kubeseek-${e.id}-paths-${stamp()}.csv`;
    download(name, csv([
      ["scenario", "path", "name", "value", "acceptance", "severity", "risk_score", "effect", "start", "target", "namespaces", "steps"],
      ...rows.map(r => [r.path.scenario, r.path.path, r.path.name, r.path.value, r.acceptance?.state ?? "", r.risk?.impact?.severity ?? "", r.risk?.risk?.score ?? "", r.path.effect ?? "",
        r.graph.starts.map(n => n.label).join("; "), r.graph.ends.map(n => n.label).join("; "), r.namespaces, r.graph.steps || ""]),
    ]), "text/csv;charset=utf-8");
    recordExport(name, "CSV");
  }

  const keep = (next: PathFilter = {}): PathFilter => ({...filter, q: q || undefined, ...next});
  const go = (next: PathFilter) => { window.location.hash = href({name: "evaluation", id: e.id, filter: keep(next)}); };
  const typed = (text: string) => {
    setQ(text);
    const next = {...filter, q: text || undefined};
    history.replaceState(null, "", open ? href({name: "path", id: e.id, ...open, filter: next}) : href({name: "evaluation", id: e.id, filter: next}));
  };
  const openKey = open ? `${open.scenario}/${open.path}`.toLowerCase() : undefined;
  const openRow = openKey ? every.find(r => r.key.toLowerCase() === openKey) : undefined;
  const sortBy = (key: SortKey) => {
    setSort(prev => ({key, direction: prev?.key === key && prev.direction === "asc" ? "desc" : "asc"}));
    setPage(0);
  };
  const columns: [SortKey, string][] = [["risk", "위험도"], ["scenario", "시나리오 / 경로"], ["source", "시작 자산"], ["target", "대상 자산"], ["namespace", "네임스페이스"], ["steps", "단계"], ["value", "판정"]];

  return (
    <>
      <div className="attack-filters">
        <EvaluationPicker id={e.id} />
        <label>
          프로젝트
          <FieldSelect label="보안 그래프 프로젝트" value={project?.id ?? "all"} onChange={v => go({project: v === "all" ? undefined : v})}
            options={[{value: "all", label: "모든 프로젝트"}, ...(projects.data?.projects ?? []).map(p => ({value: p.id, label: p.name}))]} />
        </label>
        <label>
          네임스페이스
          <FieldSelect label="보안 그래프 네임스페이스" value={filter.ns ?? "all"} onChange={v => go({ns: v === "all" ? undefined : v})}
            options={[{value: "all", label: "전체 네임스페이스"}, ...namespaceOptions.map(ns => ({value: ns, label: ns}))]} />
        </label>
        <div className="attack-scenario-picker">
          <span>시나리오</span>
          <Select value={filter.scenario ?? "all"} onValueChange={v => go({scenario: v === "all" ? undefined : v})}>
            <SelectTrigger aria-label="보안 그래프 시나리오" className="attack-scenario-trigger"><SelectValue /></SelectTrigger>
            <SelectContent className="attack-scenario-menu" position="popper" align="start" sideOffset={6}>
              <div className="attack-scenario-menu-heading"><span>시나리오</span><span>경로 수</span></div>
              <SelectItem value="all"><span className="attack-scenario-option"><span>전체 시나리오</span><span className="attack-scenario-count">{all.length}</span></span></SelectItem>
              {scenarios.map(([id, s]) => (
                <SelectItem key={id} value={id}><span className="attack-scenario-option"><span title={id}>{s.name}</span><span className="attack-scenario-count">{s.n}</span></span></SelectItem>
              ))}
              <div className="attack-scenario-menu-note">이 평가의 결과 기준</div>
            </SelectContent>
          </Select>
        </div>
        <label>
          판정
          <FieldSelect label="보안 그래프 판정" value={shownValue} onChange={v => go({value: v === "TRUE" ? undefined : v})} options={[
            {value: "TRUE", label: `${VALUE_LABEL.TRUE} (${counts.TRUE})`},
            {value: "UNKNOWN", label: `${VALUE_LABEL.UNKNOWN} (${counts.UNKNOWN})`},
            {value: "any", label: `${VALUE_LABEL.TRUE} + ${VALUE_LABEL.UNKNOWN} (${counts.TRUE + counts.UNKNOWN})`},
          ]} />
        </label>
        <label>
          검색
          <input className="ks-filter-input" type="search" placeholder="이름, 효과, 사유" value={q} onChange={ev => typed(ev.target.value)} aria-label="경로 검색" />
        </label>
        <div className="attack-result-count"><Activity size={16} />경로 <b>{rows.length}</b>개</div>
        <button className="ex-button" onClick={exportCSV} disabled={!rows.length}><FileDown size={14} />경로 CSV</button>
      </div>
      {labelled && !assets.data && !assets.error && <p className="ks-muted">프로젝트 라벨 조건을 적용하기 위해 자산을 불러오는 중…</p>}
      <ErrorNote error={assets.error}>프로젝트 범위를 맞출 자산을 읽지 못했습니다.</ErrorNote>
      <ErrorNote error={list.error}>경로 결과를 읽지 못했습니다.</ErrorNote>
      <div className="attack-path-list">
        <div ref={scroller} className="attack-table-scroll" role="region" aria-label="보안 경로 목록" tabIndex={0}>
          <table ref={table} className="attack-path-table" aria-label="보안 경로 목록" style={total ? {width: `max(${total}px, 100%)`} : undefined}>
            <colgroup>
              {COLUMN_SHARE.map((share, i) => <col key={i} style={{width: widths ? `${widths[i]}px` : `${share}%`}} />)}
            </colgroup>
            <thead>
              <tr>
                {columns.map(([key, title], i) => (
                  <th key={key} aria-sort={sort?.key === key ? (sort.direction === "asc" ? "ascending" : "descending") : "none"}>
                    <button className="attack-sort-button" aria-label={title + " 정렬"} onClick={() => sortBy(key)}>{title}<span aria-hidden="true">{sort?.key === key ? (sort.direction === "asc" ? "↑" : "↓") : "↕"}</span></button>
                    <span
                      className="attack-col-resize"
                      role="separator"
                      aria-orientation="vertical"
                      aria-label={`${title} 열 폭 (좌우 화살표로 조절, 두 번 눌러 처음 폭)`}
                      tabIndex={0}
                      title="끌어서 열 폭 조절 · 두 번 눌러 처음 폭으로"
                      onPointerDown={ev => resize(i, ev)}
                      onDoubleClick={() => setWidths(null)}
                      onClick={ev => ev.stopPropagation()}
                      onKeyDown={ev => {
                        if (ev.key === "ArrowLeft" || ev.key === "ArrowRight") { ev.preventDefault(); nudge(i, ev.key === "ArrowLeft" ? -16 : 16); }
                        if (ev.key === "Enter") setWidths(null);
                      }}
                    />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {shown.map(r => {
                const start = endpoint(r.graph.starts), end = endpoint(r.graph.ends);
                const open = () => { window.location.hash = href({name: "path", id: e.id, scenario: r.path.scenario, path: r.path.path, filter: keep()}); };
                return (
                  <tr key={r.key} className={[openRow?.key === r.key ? "selected" : "", r.infra ? "infra-row" : ""].filter(Boolean).join(" ")} onClick={open}>
                    <td>{r.path.value === "TRUE" ? <Risk result={r.risk} /> : "—"}{r.infra && <small className="infra-tag" title="노드 인프라 구성 요소에서 시작하는 경로">노드 인프라</small>}</td>
                    <td>
                      <button
                        ref={el => { if (el) rowButtons.current.set(r.key, el); else rowButtons.current.delete(r.key); }}
                        className="attack-path-open"
                        aria-label={`${r.key} 경로 상세 열기`}
                        onClick={ev => { ev.stopPropagation(); open(); }}
                      >
                        <Clip text={r.path.name} />
                        {/* the scenario and path ids stay in the tooltip, the detail sheet and the CSV */}
                        {(() => {
                          const reasons = r.path.reasons ?? [];
                          const line = r.path.value === "TRUE" ? (r.path.effect ? effectLabel(r.path.effect) : undefined) : reasons.length ? `${reasons[0]}${more(reasons)}` : undefined;
                          return line ? <small title={`${line} (${r.path.scenario} ${r.path.path})`}>{line}</small> : null;
                        })()}
                      </button>
                    </td>
                    <td>{start ? <><Clip text={start.name} extra={more(r.graph.starts)} /><small>{start.kind}</small></> : "—"}</td>
                    <td>{end ? <><Clip text={end.name} extra={more(r.graph.ends)} /><small>{end.kind}</small></> : "—"}</td>
                    <td>{r.namespaces ? <Clip text={r.namespaces.split(", ")[0]} extra={more(r.namespaces.split(", "))} title={r.namespaces} /> : (r.graph.nodes.length ? "클러스터 범위" : "—")}</td>
                    <td>{r.graph.steps ? `${r.graph.steps}단계` : "—"}</td>
                    <td><ValueBadge value={r.path.value} /><AssumedMark path={r.path} /><AcceptanceBadge acceptance={r.acceptance} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {list.loading && !list.data && <Loading />}
        {list.data && !rows.length && (
          <div className="attack-list-empty">
            <Waypoints size={32} />
            <h3>표시할 경로가 없습니다</h3>
            <p>선택한 시나리오와 판정, 검색어에 맞는 경로가 없습니다.</p>
          </div>
        )}
      </div>
      <div className="attack-list-footer">
        <div className="attack-list-summary">
          <span>총 {rows.length}개 중 {rows.length ? current * pageSize + 1 : 0}–{Math.min((current + 1) * pageSize, rows.length)}개 표시</span>
          <span>이 평가 전체 {every.length}개 경로{every.length > all.length && ` · 불성립 ${every.length - all.length}개 제외`}</span>
          {acceptedRows > 0 && (
            <span className="attack-accepted-note" title="승인된 예외가 경로 전체에 적용된 경로입니다. 예외 관리에서도 볼 수 있습니다.">
              수용된 경로 {acceptedRows}개 {showAccepted ? "포함" : "제외"}
              <button className="text-button" aria-pressed={showAccepted} onClick={() => go({accepted: showAccepted ? undefined : "show"})}>{showAccepted ? "숨기기" : "보기"}</button>
            </span>
          )}
          {partial > 0 && <span title="일부 연결에만 예외가 적용되었거나 증인이 일부만 보존되어 미수용(열린) 경로로 집계합니다">일부 수용 {partial}개 포함</span>}
          {infraRows > 0 && (
            <span className="attack-accepted-note" title="노드 인프라 구성 요소(DaemonSet + 호스트 접근 설정, 또는 컨트롤 플레인)에서 시작하는 경로입니다. 목록 아래에도 따로 묶여 있습니다.">
              노드 인프라 경로 {infraRows}개 {showInfra ? "포함" : "제외"}
              <button className="text-button" aria-pressed={showInfra} aria-label={showInfra ? "노드 인프라 경로 숨기기" : "노드 인프라 경로 보기"} onClick={() => go({infra: showInfra ? undefined : "show"})}>{showInfra ? "숨기기" : "보기"}</button>
            </span>
          )}
          <label className="attack-page-size">
            <span className="sr-only">페이지당 경로 수</span>
            <FieldSelect label="페이지당 경로 수" value={String(pageSize)} onChange={v => { setPageSize(Number(v)); setPage(0); }}
              options={[10, 20, 30, 50].map(n => ({value: String(n), label: `${n}개`}))} />
          </label>
          {recs.error && <span>│ 위험도를 읽지 못했습니다</span>}
          {recs.data === null && <span>│ 이 평가에는 위험도(조치 추천)가 없습니다</span>}
        </div>
        <div>
          <button aria-label="이전 경로 페이지" disabled={current === 0} onClick={() => setPage(current - 1)}>‹</button>
          <span>{current + 1} / {pageCount}</span>
          <button aria-label="다음 경로 페이지" disabled={current + 1 === pageCount} onClick={() => setPage(current + 1)}>›</button>
        </div>
      </div>
      {infraMatching.length > 0 && (
        <InfraGroup count={infraMatching.length} grades={severityLine(infraMatching.flatMap(r => (r.risk ? [r.risk] : [])))}>
          <ul className="ks-infra-list">
            {infraMatching.map(r => {
              const start = endpoint(r.graph.starts);
              return (
                <li key={r.key}>
                  <a href={href({name: "path", id: e.id, scenario: r.path.scenario, path: r.path.path, filter: keep()})}>
                    <Risk result={r.risk} />
                    <b>{r.path.name}</b>
                    <span className="ks-infra-line">{start ? `${start.kind} ${start.name}${more(r.graph.starts)}` : ""}{r.path.effect ? ` → ${effectLabel(r.path.effect)}` : ""}</span>
                  </a>
                </li>
              );
            })}
          </ul>
        </InfraGroup>
      )}
      {list.data && open && !openRow && <ErrorNotice text={`이 평가에 ${open.scenario}/${open.path} 경로가 없습니다.`} />}
      <PathSheet
        evaluation={e}
        row={openRow}
        names={names}
        recs={recs.data}
        recsError={recs.error}
        onClose={() => { window.location.hash = href({name: "evaluation", id: e.id, filter: keep()}); }}
        restoreFocus={() => { if (openRow) rowButtons.current.get(openRow.key)?.focus(); }}
      />
    </>
  );
}

/**
 * The security graph of one evaluation: its paths, one path's detail when open. An
 * evaluation that has not succeeded has no graph: the address opens its run record.
 */
export function EvaluationView({id, filter, open}: {id: string; filter: PathFilter; open?: {scenario: string; path: string}}) {
  const [poll, setPoll] = useState(2000);
  const ev = useLoad(async signal => {
    const e = await api.evaluation(id, signal);
    setPoll(finished(e.state) ? 0 : 2000);
    return e;
  }, [id], poll);
  const [deleting, setDeleting] = useState<Evaluation | null>(null);
  const e = ev.data;
  const record = !!e && e.state !== "SUCCEEDED";
  const chains = filter.view === "chains";
  useEffect(() => { if (record) window.location.replace(href({name: "record", id})); }, [record, id]);

  return (
    <div className="attack-page">
      <div className="attack-page-header">
        <div className="page-intro">
          <div>
            <h1>보안 그래프</h1>
            <p>평가가 찾은 공격 경로와 그 근거입니다.{e && <> <span className="nowrap">수집 {dateTime(e.collected_at)} 기준.</span></>}</p>
          </div>
          <div className="ks-actions">
            {e?.state === "SUCCEEDED" && e.summary?.recommendations && <a className="ex-button" href={href({name: "recommendations", id})}><Wrench size={15} />조치 추천</a>}
            {e && !finished(e.state) && <button className="ex-button" onClick={async () => { if (await cancelEvaluation(id)) ev.reload(); }}><X size={15} />취소</button>}
            {e && finished(e.state) && <button className="ex-button" onClick={() => setDeleting(e)}><Trash2 size={15} />삭제</button>}
            <button className="ex-button" onClick={refreshAll}><RotateCcw size={15} />새로고침</button>
          </div>
        </div>
      </div>
      <ErrorNote error={ev.error}>평가를 읽지 못했습니다.</ErrorNote>
      {!e || record ? (ev.loading && <Loading />) : (
        <>
          <div className="ck-views" role="tablist" aria-label="보안 그래프 보기">
            <button role="tab" aria-selected={!chains} onClick={() => { window.location.hash = href({name: "evaluation", id, filter: {}}); }}>공격 경로</button>
            <button role="tab" aria-selected={chains} onClick={() => { window.location.hash = href({name: "evaluation", id, filter: {view: "chains"}}); }}>신원 연결</button>
          </div>
          {chains && !open ? <ChainsView evaluation={e} picker={<EvaluationPicker id={e.id} view="chains" />} /> : <PathTable evaluation={e} filter={filter} open={open} />}
          <details className="inventory-details">
            <summary>평가 정보 · 결과 파일</summary>
            <RunDetails e={e} />
          </details>
        </>
      )}
      <DeleteDialog target={deleting} onClose={() => setDeleting(null)} onDeleted={() => { window.location.hash = href({name: "evaluations"}); }} />
    </div>
  );
}
