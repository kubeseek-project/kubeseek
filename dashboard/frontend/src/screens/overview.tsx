import {useMemo, useState, type ReactNode} from "react";
import {ChevronDown, ChevronRight, ScanSearch} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle} from "@/components/ui/empty";
import {api, ApiError, type AssetList, type DigestPath, type Evaluation, type Names, type Status, type Summary} from "@/api";
import {useLoad} from "@/lib/use-load";
import {ago, ASSET_CHANGE_LABEL, dateTime, duration} from "@/lib/format";
import {LineTrend} from "@/components/charts";
import {pathGraph, routeOf} from "@/lib/graph";
import {fixPoints} from "@/lib/paths";
import {AssetHistory, incompleteText} from "@/screens/assets";
import {byRisk, candidateIndex, familyLabel, INFRA_TEXT, infraPaths, severityLine, targetLabel, topCounts, type PathResult, type Recommendations} from "@/lib/recommend";
import {href} from "@/lib/route";
import {CompareWarnings, ErrorNote, Loading, NoData, Panel} from "@/components/common";
import {loadRecommendations} from "@/components/path-evidence";
import {useRemediations} from "@/components/manage";
import {CLUSTER_SCOPE, composition, concentration, coverage, gains, pathTrend, remediationProgress, START_LABEL, starts} from "@/lib/posture";

const SOURCE_LABEL: Record<string, string> = {
  files: "파일 입력 (고정 스냅샷)",
  collect: "평가마다 수집",
  watch: "상주 관측",
};

export async function startEvaluation(): Promise<string | undefined> {
  try {
    const e = await api.start();
    toast.success("평가를 시작했습니다.");
    return e.id;
  } catch (error) {
    if (error instanceof ApiError && error.code === "evaluation_running") toast.error("이미 실행 중인 평가가 있습니다.");
    else toast.error(error instanceof Error ? error.message : "평가를 시작하지 못했습니다.");
    return undefined;
  }
}

function autoLine(status: Status): string {
  const s = status.settings;
  if (!s.auto) return "꺼짐";
  const min = Math.round(s.min_interval_seconds / 60);
  return `켜짐 · 대기 ${s.quiet_period_seconds}초 · 최소 ${min}분`;
}

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const severityOf = (r: PathResult) => {
  const s = r.impact?.severity?.toLowerCase();
  return SEVERITIES.find(x => x.toLowerCase() === s);
};

function RiskBadge({value}: {value?: string}) {
  return <span className={`severity ${value?.toLowerCase() ?? "unrated"}`}><span />{value ?? "미평가"}</span>;
}

/** The verdict totals that ask for work (성립, 판단 불가) and their split, each a way into the graph; a small card beside the cluster status. */
function Verdicts({done, paths}: {done?: Evaluation; paths?: Summary["paths"]}) {
  const total = paths ? paths.TRUE + paths.UNKNOWN : 0;
  const all = paths ? paths.TRUE + paths.UNKNOWN + paths.FALSE : 0;
  const items = [
    {value: "TRUE", label: "성립", n: paths?.TRUE},
    {value: "UNKNOWN", label: "판단 불가", n: paths?.UNKNOWN},
  ];
  return (
    <section className="panel ov-verdict-card" aria-labelledby="ov-verdict-title">
      <div className="panel-heading">
        <h2 id="ov-verdict-title">경로 판정</h2>
        {paths && <span className="ov-sub">{all.toLocaleString()}개 중</span>}
      </div>
      <div className="ov-verdicts">
        {items.map(v => (
          done && paths
            ? <a key={v.value} className={`ov-verdict ${v.value.toLowerCase()}`} href={href({name: "evaluation", id: done.id, filter: {value: v.value}})} aria-label={`${v.label} 경로 ${v.n}개 보기`}><span>{v.label}</span><strong>{v.n}</strong></a>
            : <div key={v.value} className={`ov-verdict ${v.value.toLowerCase()}`}><span>{v.label}</span><strong>—</strong></div>
        ))}
        {paths && total > 0 && (
          <div className="ov-split" role="img" aria-label={`경로 ${total}개 중 성립 ${paths.TRUE}개, 판단 불가 ${paths.UNKNOWN}개`}>
            {items.map(v => <i key={v.value} className={v.value.toLowerCase()} style={{flexGrow: v.n ?? 0}} />)}
          </div>
        )}
      </div>
    </section>
  );
}

/** A count with a bar scaled to the largest one in its list. */
function Bar({label, sub, n, max, hot, link}: {label: ReactNode; sub?: ReactNode; n: number; max: number; hot?: boolean; link?: string}) {
  const body = (
    <>
      <span className="ov-bar-label"><span className="ov-bar-name">{label}</span>{sub}</span>
      <b className="ov-bar-n">{n.toLocaleString()}</b>
      <span className="ov-bar-track" aria-hidden="true"><i className={hot ? "hot" : undefined} style={{width: `${Math.max(1, (n / Math.max(1, max)) * 100)}%`}} /></span>
    </>
  );
  return <li>{link ? <a className="ov-bar" href={link}>{body}</a> : <div className="ov-bar">{body}</div>}</li>;
}

/**
 * Where the TRUE paths gather: namespaces and objects, counted from the paths' connections; two cards.
 * Paths that start in node infrastructure are left out of the namespaces: they would
 * crowd the namespaces of the components above the ones a user can fix.
 */
function Concentration({done, paths, names, doc, assets}: {done: Evaluation; paths: DigestPath[]; names?: Names; doc: Recommendations; assets?: AssetList}) {
  const severity = useMemo(() => new Map(doc.path_results.map(r => [r.path_id.toLowerCase(), r.impact?.severity])), [doc]);
  const c = useMemo(() => concentration(paths, names, severity), [paths, names, severity]);
  const infra = useMemo(() => infraPaths(doc), [doc]);
  const workload = useMemo(() => (infra.size ? paths.filter(p => !infra.has(`${p.scenario}/${p.path}`.toLowerCase())) : paths), [paths, infra]);
  const ns = useMemo(() => (infra.size ? concentration(workload, names, severity).namespaces : c.namespaces), [infra, workload, names, severity, c]);
  const namespaces = assets?.assets.filter(a => a.kind === "Namespace").length;
  const nsTouched = ns.filter(n => n.namespace !== CLUSTER_SCOPE).length;
  const [lead, ...rest] = c.assets;
  const share = lead && paths.length ? Math.round((lead.paths / paths.length) * 100) : 0;
  const nsMax = ns[0]?.paths ?? 1;
  const assetMax = rest[0]?.paths ?? 1;
  return (
    <>
      <section className="panel ov-card" aria-labelledby="ov-ns-title">
        <div className="panel-heading">
          <h2 id="ov-ns-title">위험이 모인 네임스페이스</h2>
          <a className="text-button" href={href({name: "evaluation", id: done.id, filter: {value: "TRUE"}})}>경로 <ChevronRight size={14} /></a>
        </div>
        <div className="ov-pad">
          <p className="ov-hint">{namespaces ? `${namespaces}개 중 ${nsTouched}개에 성립 경로. ` : ""}한 경로가 여러 네임스페이스를 지나면 각각 셉니다.{infra.size > 0 && ` 노드 인프라에서 시작하는 경로 ${infra.size}개는 넣지 않았습니다.`}</p>
          <ul className="ov-bars">
            {ns.slice(0, 6).map((n, i) => (
              <Bar key={n.namespace} n={n.paths} max={nsMax} hot={i === 0 && n.critical > 0}
                label={n.namespace === CLUSTER_SCOPE ? "클러스터 범위 객체" : n.namespace}
                sub={n.critical > 0 ? <span className="ov-crit">Critical {n.critical}</span> : undefined}
                link={n.namespace === CLUSTER_SCOPE ? undefined : href({name: "evaluation", id: done.id, filter: {value: "TRUE", ns: n.namespace}})} />
            ))}
          </ul>
        </div>
      </section>
      <section className="panel ov-card" aria-labelledby="ov-asset-title">
        <div className="panel-heading">
          <h2 id="ov-asset-title">위험이 모인 자산</h2>
          <a className="text-button" href={href({name: "assets"})}>자산 <ChevronRight size={14} /></a>
        </div>
        <div className="ov-pad">
          {lead && (
            <a className={`ov-lead${share >= 50 ? " hot" : ""}`} href={href({name: "assets", uid: lead.uid})}>
              <b>{lead.kind} {lead.name}</b> 하나가 성립 경로 {paths.length}개 중 <b>{lead.paths}개({share}%)</b>에 들어 있습니다.
            </a>
          )}
          <ul className="ov-bars">
            {rest.slice(0, 5).map(a => (
              <Bar key={a.uid} n={a.paths} max={assetMax} label={<code>{a.name}</code>}
                sub={<span className="ov-kind">{a.kind}{a.namespace ? ` · ${a.namespace}` : ""}</span>}
                link={href({name: "assets", uid: a.uid})} />
            ))}
          </ul>
        </div>
      </section>
    </>
  );
}
const tone = (r: PathResult) => severityOf(r)?.toLowerCase() ?? "unrated";

/** The objects that hold a path up: those its fix points name (the detail sheet's "끊을 수 있는 지점"). */
function holders(path: DigestPath | undefined, names: Names | undefined): string[] {
  if (!path) return [];
  return [...new Set(fixPoints(path, names ?? {}).points.flatMap(p => p.alternatives.flatMap(a => a.objects)))];
}

/**
 * The top path as a route map of the engine's own connections: the objects from
 * the start to the effect, and under it the objects that hold the path up.
 */
function Route({result, path, names, id}: {result: PathResult; path?: DigestPath; names?: Names; id: string}) {
  const [scenario, p] = result.path_id.split("/");
  const graph = useMemo(() => (path ? pathGraph(path, names ?? {}) : undefined), [path, names]);
  const stops = graph ? routeOf(graph) : [];
  const hold = holders(path, names);
  return (
    <a className={`ov-route ${tone(result)}`} href={href({name: "path", id, scenario, path: p, filter: {}})}>
      <div className="ov-route-title">
        <RiskBadge value={severityOf(result)} />
        <b>{result.scenario_name ?? result.path_id}</b>
        {graph && <small>{graph.steps}단계</small>}
      </div>
      {stops.length > 1 && (
        <ol className="ov-line" style={{gridTemplateColumns: `repeat(${stops.length}, minmax(0, 1fr))`}} aria-label="경로의 연결">
          {stops.map(({node, more}) => (
            <li key={node.id}>
              <span className="ov-stop" aria-hidden="true" />
              <b>{node.effect ? (result.impact?.label ?? "도달 효과") : node.kind}</b>
              <code title={node.label}>{node.name}{more > 0 ? ` 외 ${more}` : ""}</code>
            </li>
          ))}
        </ol>
      )}
      {hold.length > 0 && (
        <p className="ov-route-hold" title={hold.join("\n")}>
          <span>경로 성립 핵심 객체</span><code>{hold.slice(0, 3).join(" · ")}{hold.length > 3 ? ` 외 ${hold.length - 3}` : ""}</code>
        </p>
      )}
    </a>
  );
}

/** The start object of a path, named, with how many others start it too. */
function startOf(path: DigestPath | undefined, names: Names | undefined): string {
  if (!path) return "";
  const g = pathGraph(path, names ?? {});
  const s = g.starts[0];
  return s ? `${s.name}${g.starts.length > 1 ? ` 외 ${g.starts.length - 1}` : ""}` : "";
}

/** A closed path's route map in small: one dot per stop of the same route, the last filled. */
function MiniRoute({path, names, tone: t}: {path?: DigestPath; names?: Names; tone: string}) {
  const stops = path ? routeOf(pathGraph(path, names ?? {})) : [];
  if (stops.length < 2) return <span />;
  return (
    <span className={`ov-mini ${t}`} role="img" aria-label={`${stops.length - 1}단계: ${stops.map(s => s.node.name).join(" → ")}`} title={stops.map(s => s.node.label).join(" → ")}>
      {stops.map(s => <i key={s.node.id} />)}
    </span>
  );
}
/**
 * The highest-risk TRUE paths (ordered by the risk score, which is not shown), one open as a route map at a time (the first at
 * the start); a closed one is a line (start → impact) that opens it in place.
 */
function Routes({done, doc, paths, names}: {done: Evaluation; doc: Recommendations; paths: Map<string, DigestPath>; names?: Names}) {
  // the grades and the list count the paths a user can fix; those that start in node infrastructure are counted beside them
  const infra = infraPaths(doc);
  const results = byRisk(doc.path_results.filter(r => !infra.has(r.path_id.toLowerCase())));
  const infraResults = doc.path_results.filter(r => infra.has(r.path_id.toLowerCase()));
  const counts = SEVERITIES.map(v => ({v, n: results.filter(r => severityOf(r) === v).length})).filter(x => x.n > 0);
  const pathOf = (r: PathResult) => paths.get(r.path_id.toLowerCase());
  const [open, setOpen] = useState(0);
  return (
    <section className="panel ov-routes" aria-labelledby="ov-routes-title">
      <div className="panel-heading">
        <h2 id="ov-routes-title">최우선 차단 대상 경로</h2>
        <span className="ov-counts">
          {counts.map(c => <span key={c.v} className={`ov-count ${c.v.toLowerCase()}`}>{c.v} <b>{c.n}</b></span>)}
          {infra.size > 0 && (
            <a className="ov-count infra" href={href({name: "evaluation", id: done.id, filter: {value: "TRUE", infra: "show"}})} title={`${INFRA_TEXT.title}: 위 개수와 목록에 넣지 않았습니다. 눌러서 보안 그래프에서 보기`}>
              노드 인프라 <b>{infra.size}</b>{severityLine(infraResults) && ` (${severityLine(infraResults)})`}
            </a>
          )}
        </span>
        <a className="text-button" href={href({name: "evaluation", id: done.id, filter: {value: "TRUE"}})}>{done.summary?.paths?.TRUE ?? results.length}개 모두 <ChevronRight size={14} /></a>
      </div>
      <ol className="ov-lines ov-accordion">
        {results.slice(0, 4).map((r, i) => {
          const path = pathOf(r);
          return (
            <li key={r.path_id} className={i === open ? "open" : undefined}>
              {i === open
                ? <div className="ov-route-wrap"><Route result={r} path={path} names={names} id={done.id} /></div>
                : (
                  <button type="button" aria-expanded={false} onClick={() => setOpen(i)}>
                    <RiskBadge value={severityOf(r)} />
                    <b>{r.scenario_name ?? r.path_id}</b>
                    <span className="ov-line-end"><code>{startOf(path, names)}</code> → {r.impact?.label ?? path?.effect ?? ""}</span>
                    <MiniRoute path={path} names={names} tone={tone(r)} />
                    <ChevronDown size={14} aria-hidden="true" />
                  </button>
                )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/** What the TRUE paths gain and where they start; two cards. */
function Reach({doc, paths, names}: {doc: Recommendations; paths: DigestPath[]; names?: Names}) {
  const g = useMemo(() => gains(doc.path_results), [doc]);
  const s = useMemo(() => starts(paths, names), [paths, names]);
  const max = g.named[0]?.n ?? 1;
  const coded = g.codes.reduce((n, c) => n + c.n, 0);
  return (
    <>
      <section className="panel ov-card" aria-labelledby="ov-gain-title">
        <div className="panel-heading">
          <h2 id="ov-gain-title">경로 도달 시 영향</h2>
          <span className="ov-sub">위험도를 매긴 {doc.path_results.length}개 기준</span>
        </div>
        <div className="ov-pad">
          <ul className="ov-bars">
            {g.named.map(x => <Bar key={x.label} label={x.label} n={x.n} max={max} hot={x.critical} />)}
          </ul>
          {coded > 0 && <p className="ov-hint after" title={g.codes.map(c => `${c.code} ${c.n}`).join(", ")}>그 밖에 {coded}개는 한글 이름 없이 코드로만 표시됩니다({g.codes.slice(0, 2).map(c => c.code).join(", ")}{g.codes.length > 2 ? " 등" : ""}).</p>}
        </div>
      </section>
      <section className="panel ov-card" aria-labelledby="ov-start-title">
        <div className="panel-heading">
          <h2 id="ov-start-title">경로 시작점</h2>
          <span className="ov-sub">성립 경로 {paths.length}개 기준</span>
        </div>
        <div className="ov-pad">
          <ul className="ov-starts">
            {s.map(x => (
              <li key={x.kind}><span>{START_LABEL[x.kind]?.label ?? x.kind}{START_LABEL[x.kind] && <small>{START_LABEL[x.kind].hint}</small>}</span><b>{x.n.toLocaleString()}</b></li>
            ))}
          </ul>
        </div>
      </section>
    </>
  );
}
function Fixes({done, doc}: {done: Evaluation; doc: Recommendations}) {
  const criterion = doc.criteria[0]?.criterion;
  const infra = infraPaths(doc);
  const index = candidateIndex(doc);
  const top = criterion
    ? [...topCounts(doc, criterion, r => !infra.has(r.path_id.toLowerCase()))].sort((a, b) => b[1] - a[1]).map(([key]) => index.get(key)).filter(c => !!c).slice(0, 3)
    : [];
  const cuts = (key: string) => (index.get(key)?.paths ?? []).filter(p => p.cut).length;
  const most = Math.max(1, ...top.map(c => cuts(c!.key)));
  return (
    <section className="panel ov-fixes" aria-labelledby="ov-fixes-title">
      <div className="panel-heading">
        <h2 id="ov-fixes-title">우선 차단 조치 상위 {top.length || 3}개</h2>
        <a className="text-button" href={href({name: "recommendations", id: done.id})}>{doc.candidates.length}개 모두 <ChevronRight size={14} /></a>
      </div>
      {top.length === 0 ? <p className="panel-note">이 평가에서 고른 조치 후보가 없습니다.</p> : (
        <ol className="ov-fix-list">
          {top.map(c => {
            const n = cuts(c!.key);
            return (
              <li key={c!.key}>
                <div className="ov-fix-top"><b>{familyLabel(doc, c!.family)}</b><strong aria-label={`${n}개 경로 차단`}>{n}</strong></div>
                <p><code>{(c!.targets ?? []).map(targetLabel).join(", ") || "—"}</code></p>
                <p>관여 경로 {(c!.paths ?? []).length}개 중 {n}개 단독 차단</p>
                <div className="ov-fix-bar" aria-hidden="true"><i style={{width: `${(n / most) * 100}%`}} /></div>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

/** How many of this evaluation's candidates someone started, and the TRUE paths no candidate cuts. */
function Progress({done, doc}: {done: Evaluation; doc: Recommendations}) {
  const states = useRemediations();
  const p = remediationProgress(doc.candidates.map(c => c.key), states.data);
  const total = doc.candidates.length;
  // path_results leaves out TRUE paths with no fix point, so the totals come from the summary
  const num = (k: string) => (typeof doc.summary?.[k] === "number" ? (doc.summary[k] as number) : undefined);
  const all = num("t_paths") ?? done.summary?.paths?.TRUE ?? doc.path_results.length;
  const covered = num("t_paths_with_candidates") ?? doc.path_results.filter(r => (r.candidate_keys ?? []).length > 0).length;
  const none = all - covered;
  return (
    <section className="panel ov-progress" aria-labelledby="ov-progress-title">
      <div className="panel-heading">
        <h2 id="ov-progress-title">조치 진행</h2>
        <a className="text-button" href={href({name: "recommendations", id: done.id})}>조치 추천 <ChevronRight size={14} /></a>
      </div>
      <div className="ov-pad">
        <p className="ov-big"><b>{(p.IN_PROGRESS + p.REPORTED_DONE).toLocaleString()}</b><span>/ {total.toLocaleString()}개 후보 진행</span></p>
        <div className="ov-stack" role="img" aria-label={`조치 대기 ${p.OPEN}, 조치 중 ${p.IN_PROGRESS}, 완료 보고 ${p.REPORTED_DONE}`}>
          {p.REPORTED_DONE > 0 && <i className="done" style={{flexGrow: p.REPORTED_DONE}} />}
          {p.IN_PROGRESS > 0 && <i className="doing" style={{flexGrow: p.IN_PROGRESS}} />}
          {p.OPEN > 0 && <i className="open" style={{flexGrow: p.OPEN}} />}
        </div>
        <p className="ov-legend"><span className="open">대기 {p.OPEN}</span><span className="doing">조치 중 {p.IN_PROGRESS}</span><span className="done">완료 보고 {p.REPORTED_DONE}</span></p>
        <dl className="ov-kv">
          <dt>후보가 있는 성립 경로</dt><dd>{covered.toLocaleString()} / {all.toLocaleString()}</dd>
          <dt>차단 후보가 없는 경로</dt><dd>{none.toLocaleString()}</dd>
        </dl>
      </div>
    </section>
  );
}

/** Is the input current and complete: the collector's kinds, the last collection, pending changes. */
function Observation({status, assets}: {status: Status; assets?: AssetList}) {
  const cov = assets ? coverage(assets.kinds) : undefined;
  const missing = cov?.incomplete ?? [];
  return (
    <section className="panel ov-observe" aria-labelledby="ov-observe-title">
      <div className="panel-heading">
        <h2 id="ov-observe-title">관측 상태</h2>
        <a className="text-button" href={href({name: "evaluations"})}>평가 기록 <ChevronRight size={14} /></a>
      </div>
      <div className="ov-pad">
        <dl className="ov-kv">
          <dt>입력</dt><dd>{SOURCE_LABEL[status.source] ?? status.source}</dd>
          <dt>리소스 종류</dt><dd>{cov ? `${cov.complete} / ${cov.total}종 수집 완료` : "—"}{cov && cov.unserved.length > 0 && <small className="ks-muted" title={cov.unserved.map(k => k.kind).join(", ")}> · 클러스터에 없는 API {cov.unserved.length}종 제외</small>}</dd>
          <dt>미반영 변경</dt><dd>{status.pending_changes.toLocaleString()}건</dd>
          <dt>자동 평가</dt><dd>{autoLine(status)}</dd>
        </dl>
        {missing.length > 0 && (
          <p className="ov-warn"><b>{missing.length}종 수집 불완전:</b> {missing.slice(0, 3).map(incompleteText).join(", ")}{missing.length > 3 ? " 등" : ""}. 이 종류를 거치는 경로는 판단 불가로 남습니다.</p>
        )}
      </div>
    </section>
  );
}

/** Changes between the two newest succeeded evaluations' snapshots; hidden until there are two. */
function RecentChanges({evaluations}: {evaluations: Evaluation[]}) {
  const succeeded = evaluations.filter(e => e.state === "SUCCEEDED");
  const [head, base] = succeeded;
  const cmp = useLoad(signal => (head && base ? api.comparison(base.id, head.id, signal) : Promise.resolve(null)), [head?.id ?? "", base?.id ?? ""]);
  if (!head || !base) return null;
  const counts = cmp.data?.assets.counts;
  const changes = cmp.data?.assets.changes ?? [];
  const feed = [...changes.filter(c => c.change === "ADDED"), ...changes.filter(c => c.change === "CHANGED" || c.change === "RECREATED"), ...changes.filter(c => c.change === "REMOVED")].slice(0, 4);
  return (
    <Panel title="최근 자산 변경" className="ov-card ov-changes" extra={<a className="text-button" href={href({name: "operations", tab: "compare"})}>재평가 비교 <ChevronRight size={14} /></a>}>
      <ErrorNote error={cmp.error}>비교하지 못했습니다.</ErrorNote>
      {!cmp.data ? <Loading /> : (
        <>
          <div className="change-numbers">
            {[{label: "추가", n: counts?.ADDED}, {label: "설정 변경", n: (counts?.CHANGED ?? 0) + (counts?.RECREATED ?? 0)}, {label: "삭제", n: counts?.REMOVED}].map(x => (
              <div key={x.label}><span>{x.label}</span><strong>{x.n ?? 0}</strong></div>
            ))}
          </div>
          <div className="change-feed">
            {feed.map(c => (
              <button key={`${c.change}:${c.uid}`} onClick={() => { window.location.hash = c.change === "REMOVED" ? href({name: "assets", evaluation: base.id, uid: c.uid}) : href({name: "assets", uid: c.uid}); }}>
                <span><b>{c.name}</b><small>{c.kind}{c.namespace ? ` · ${c.namespace}` : ""}{c.fields?.length ? ` · ${c.fields.slice(0, 2).join(", ")}` : ""}</small></span>
                <span className="added-label">{ASSET_CHANGE_LABEL[c.change] ?? c.change}</span>
              </button>
            ))}
            {!feed.length && <p className="panel-note">두 평가 사이에 바뀐 자산이 없습니다.</p>}
          </div>
          <CompareWarnings warnings={cmp.data.warnings} />
        </>
      )}
    </Panel>
  );
}

const signed = (n: number) => (n > 0 ? `+${n.toLocaleString()}` : n < 0 ? `−${(-n).toLocaleString()}` : "±0");

/** TRUE and UNKNOWN totals over the succeeded evaluations; a point opens that evaluation. */
function PathTrend({evaluations}: {evaluations: Evaluation[]}) {
  const points = pathTrend(evaluations);
  if (points.length < 2) return null;
  const [before, now] = points.slice(-2);
  return (
    <Panel title="경로 추이" className="ov-card" extra={<span className="ov-sub" title={`성공 평가 ${points.length}개`}>직전 대비 성립 {signed(now.TRUE - before.TRUE)} · 판단 불가 {signed(now.UNKNOWN - before.UNKNOWN)}</span>}>
      <div className="ov-pad">
        <LineTrend
          height={150}
          labels={points.map(p => p.label)}
          titles={points.map(p => p.title)}
          series={[
            {name: "성립", color: "var(--k-crit)", values: points.map(p => p.TRUE)},
            {name: "판단 불가", color: "var(--k-unk)", values: points.map(p => p.UNKNOWN)},
          ]}
          onPick={i => { window.location.hash = href({name: "evaluation", id: points[i].id, filter: {}}); }}
        />
      </div>
    </Panel>
  );
}

/**
 * The cluster in counts (each against the succeeded evaluation before, when there
 * is one) and how old the input is.
 */
function ClusterNow({done, assets, prev, before}: {done: Evaluation; assets?: AssetList; prev?: Evaluation; before?: AssetList}) {
  const rows = assets ? composition(assets, before) : undefined;
  return (
    <section className="panel ov-now" aria-labelledby="ov-now-title">
      <div className="panel-heading">
        <h2 id="ov-now-title">클러스터 현황</h2>
        <span className="ov-sub">{prev ? `증감은 직전 성공 평가(${dateTime(prev.finished_at ?? prev.created_at).slice(5, 16)} 완료) 대비` : "직전 성공 평가가 없어 증감은 없습니다"}</span>
        <a className="text-button" href={href({name: "assets", tab: "resources", evaluation: done.id})}>자산 <ChevronRight size={14} /></a>
      </div>
      {!rows ? <Loading /> : (
        <ul className="ov-tiles">
          {rows.map(r => (
            <li key={r.label}>
              <a href={href({name: "assets", tab: "resources", evaluation: done.id, kind: r.kinds.length === 1 ? r.kinds[0] : undefined})} title={`${r.kinds.join(", ")}${r.partial ? " · 일부만 수집되어 실제보다 적을 수 있습니다" : ""}`}>
                <span>{r.label}</span>
                <b>{r.n.toLocaleString()}{r.partial && <sup aria-label="일부만 수집">*</sup>}</b>
                <small className={r.delta ? "moved" : undefined}>{r.delta === undefined ? " " : r.delta === 0 ? "변화 없음" : signed(r.delta)}</small>
              </a>
            </li>
          ))}
        </ul>
      )}
      <dl className="ov-fresh">
        <div><dt>수집</dt><dd><b>{ago(done.collected_at)}</b> {dateTime(done.collected_at)}</dd></div>
        <div><dt>평가 완료</dt><dd><b>{ago(done.finished_at)}</b> {dateTime(done.finished_at)}</dd></div>
        <div><dt>평가 시간</dt><dd><b>{duration(done.started_at, done.finished_at)}</b></dd></div>
      </dl>
    </section>
  );
}

/** Only once there are two succeeded evaluations: path and asset count trends and what changed. */
function History({evaluations}: {evaluations: Evaluation[]}) {
  const succeeded = evaluations.filter(e => e.state === "SUCCEEDED");
  if (succeeded.length < 2) return null;
  const counted = succeeded.filter(e => e.summary?.assets != null).length >= 2;
  // the same card grid as the dashboard above
  return (
    <div className="ov-wrap">
      <div className="ov-main ov-history">
        <PathTrend evaluations={evaluations} />
        {counted && <Panel title="자산 개수 추이" className="ov-card"><div className="ov-pad"><AssetHistory evaluations={evaluations} height={150} /></div></Panel>}
        <RecentChanges evaluations={evaluations} />
      </div>
    </div>
  );
}

function FirstEvaluation({onStarted}: {onStarted: () => void}) {
  return (
    <section className="panel scan-empty-panel">
      <Empty className="scan-start-empty">
        <EmptyHeader>
          <EmptyMedia variant="icon"><ScanSearch /></EmptyMedia>
          <EmptyTitle>첫 평가를 시작하세요</EmptyTitle>
          <EmptyDescription>평가를 실행하면 클러스터 자산과 현재 설정 기준으로 성립하는 공격 경로를 확인할 수 있습니다.<br />“지금 평가”를 누르면 현재 입력으로 평가합니다.</EmptyDescription>
        </EmptyHeader>
        <div className="scan-empty-actions"><Button className="primary-button" onClick={() => void startEvaluation().then(id => { if (id) onStarted(); })}><ScanSearch size={16} /> 지금 평가</Button></div>
      </Empty>
    </section>
  );
}

export function Overview() {
  const status = useLoad(signal => api.status(signal), [], 3000);
  const s = status.data;
  const last = s?.last_finished;
  const recent = useLoad(signal => api.evaluations({limit: 30}, signal), [s?.running ?? "", last?.id ?? ""]);
  const evaluations = recent.data?.evaluations;
  // the last successful evaluation, as on every other screen: a later failed or
  // canceled one (the banner above says so) does not empty the dashboard
  const done = (last?.state === "SUCCEEDED" ? last : undefined) ?? evaluations?.find(e => e.state === "SUCCEEDED");
  const recs = useLoad(signal => (done?.summary?.recommendations ? loadRecommendations(done.id, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  const truePaths = useLoad(signal => (done ? api.paths(done.id, {value: "TRUE"}, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  const assets = useLoad(signal => (done ? api.assets(done.id, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  // the succeeded evaluation before it, for the counts' change
  const succeeded = evaluations?.filter(e => e.state === "SUCCEEDED") ?? [];
  const prev = done ? succeeded[succeeded.findIndex(e => e.id === done.id) + 1] : undefined;
  const before = useLoad(signal => (prev ? api.assets(prev.id, signal) : Promise.resolve(null)), [prev?.id ?? ""]);
  const pathList = truePaths.data?.paths ?? [];
  const byKey = useMemo(() => new Map(pathList.map(p => [`${p.scenario}/${p.path}`.toLowerCase(), p])), [pathList]);
  const paths = done?.summary?.paths;
  const empty = s && !last && !s.running && evaluations && evaluations.length === 0;
  const doc = recs.data;

  return (
    <>
      <div className="page-intro ov-intro">
        <div>
          <h1>대시보드</h1>
          <p>마지막 평가에서 확인된 위험 경로와 우선 조치 항목입니다.{done?.collected_at ? ` 수집 ${dateTime(done.collected_at)} 기준.` : ""}</p>
        </div>
      </div>
      <ErrorNote error={status.error}>서버 상태를 읽지 못했습니다.</ErrorNote>
      {empty ? <FirstEvaluation onStarted={status.reload} /> : !s ? (status.loading && <Loading />) : (
        <>
          {!done && !recent.data ? <Loading /> : !done ? <NoData title="완료된 평가가 없습니다">“지금 평가”를 누르면 현재 입력으로 공격 경로를 평가합니다.</NoData> : (
            <div className="ov-wrap"><div className="ov-main">
              <div className="ov-top">
                <ClusterNow done={done} assets={assets.data ?? undefined} prev={prev} before={before.data ?? undefined} />
                <Verdicts done={done} paths={paths} />
              </div>
              <ErrorNote error={recs.error}>조치 추천을 읽지 못했습니다.</ErrorNote>
              <ErrorNote error={truePaths.error}>경로를 읽지 못했습니다.</ErrorNote>
              {(recs.loading && !doc) || (truePaths.loading && !truePaths.data) ? <Loading /> : !doc || doc.path_results.length === 0 ? (
                <>
                  {!doc
                    ? <NoData title="위험도 정보가 없습니다">이 평가에는 조치 추천이 없어 경로의 위험도를 매기지 못했습니다. 성립 경로는 보안 그래프에서 볼 수 있습니다.</NoData>
                    : <NoData title="성립한 경로가 없습니다">마지막 평가에서 지금 구성으로 이어지는 공격 경로를 찾지 못했습니다.</NoData>}
                  <Observation status={s} assets={assets.data ?? undefined} />
                </>
              ) : (
                <>
                  {/* cards in a grid of 290px+ columns, 2-4 across; routes take two columns */}
                  <Concentration done={done} paths={pathList} names={truePaths.data?.names} doc={doc} assets={assets.data ?? undefined} />
                  <Fixes done={done} doc={doc} />
                  <Routes done={done} doc={doc} paths={byKey} names={truePaths.data?.names} />
                  {doc.candidates.length > 0 && <Progress done={done} doc={doc} />}
                  <Reach doc={doc} paths={pathList} names={truePaths.data?.names} />
                  <Observation status={s} assets={assets.data ?? undefined} />
                </>
              )}
            </div></div>
          )}
          {evaluations && <History evaluations={evaluations} />}
          {done && <p className="ov-footnote">관측된 설정을 바탕으로 계산한 결과이며, 실제 침해가 발생했다는 뜻은 아닙니다. 조치 효과 역시 관측된 설정 기준의 추정치입니다.</p>}
        </>
      )}
    </>
  );
}
