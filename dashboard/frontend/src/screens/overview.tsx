// The dashboard: the cluster's posture at a glance. Two charts carry it, the
// posture checks' results and the TRUE paths by risk, each with the few items
// to act on first; under them the fixes that cut the most paths, where the
// paths gather and how the totals moved. Every number comes from the engine's
// results or the server's tallies of them; nothing is judged here.
import {useMemo, type ReactNode} from "react";
import {ChevronRight, GitBranch, ScanSearch, TriangleAlert} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle} from "@/components/ui/empty";
import {api, ApiError, type AssetList, type ChecksList, type DigestPath, type Evaluation, type Names, type PathAcceptance} from "@/api";
import {useLoad} from "@/lib/use-load";
import {ago, dateTime} from "@/lib/format";
import {LineTrend} from "@/components/charts";
import {pathGraph} from "@/lib/graph";
import {byRisk, candidateIndex, familyLabel, infraPaths, targetLabel, topCounts, type PathResult, type Recommendations} from "@/lib/recommend";
import {checksToFix, infraChecks, linked, passRate, percent, pick, SEVERITY_LABEL, severityCounts} from "@/lib/checks";
import {usePrefs} from "@/lib/prefs";
import {href, type CheckFilter} from "@/lib/route";
import {ErrorNote, Loading, NoData, PeriodPicker} from "@/components/common";
import {evaluationsIn} from "@/lib/latest";
import {loadRecommendations} from "@/components/path-evidence";
import {AcceptanceBadge, useRemediations} from "@/components/manage";
import {acceptanceOf, countAcceptance} from "@/lib/exceptions";
import {CLUSTER_SCOPE, composition, concentration, coverage, pathTrend, remediationProgress, thinTrend} from "@/lib/posture";
import {incompleteText} from "@/screens/assets";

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

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const severityOf = (r: PathResult) => {
  const s = r.impact?.severity?.toLowerCase();
  return SEVERITIES.find(x => x.toLowerCase() === s);
};
const pathKey = (p: Pick<DigestPath, "scenario" | "path">) => `${p.scenario}/${p.path}`.toLowerCase();
const signed = (n: number) => (n > 0 ? `+${n.toLocaleString()}` : n < 0 ? `−${(-n).toLocaleString()}` : "±0");

function RiskBadge({value}: {value?: string}) {
  return <span className={`severity ${value?.toLowerCase() ?? "unrated"}`}><span />{value ?? "미평가"}</span>;
}

/** One slice of a ring and its legend line; key names the colour. */
type Part = {key: string; label: string; n: number; link?: string};

/** A ring of parts, clockwise from the top, with what it totals in the middle. */
function Ring({parts, label, children}: {parts: Part[]; label: string; children: ReactNode}) {
  const total = parts.reduce((n, p) => n + p.n, 0);
  const shown = parts.filter(p => p.n > 0);
  const gap = shown.length > 1 ? 0.8 : 0;
  let at = 0;
  return (
    <div className="db-ring" role="img" aria-label={`${label}: ${parts.map(p => `${p.label} ${p.n}`).join(", ")}`}>
      <svg viewBox="0 0 42 42" aria-hidden="true">
        <circle className="db-ring-track" cx="21" cy="21" r="15.9155" />
        {total > 0 && shown.map(p => {
          const len = (p.n / total) * 100;
          const dash = Math.max(0.01, len - gap);
          const seg = <circle key={p.key} className={`db-seg ${p.key}`} cx="21" cy="21" r="15.9155" strokeDasharray={`${dash} ${100 - dash}`} strokeDashoffset={25 - at} />;
          at += len;
          return seg;
        })}
      </svg>
      <div className="db-ring-center">{children}</div>
    </div>
  );
}

function Legend({parts}: {parts: Part[]}) {
  return (
    <ul className="db-legend">
      {parts.map(p => {
        const body = <><i className={p.key} /><span>{p.label}</span><b>{p.n.toLocaleString()}</b></>;
        return <li key={p.key} className={p.key === "infra" ? "db-legend-wide" : undefined}>{p.link ? <a href={p.link}>{body}</a> : <div>{body}</div>}</li>;
      })}
    </ul>
  );
}

/** The cluster's resources in one row, each against the succeeded evaluation before when it moved. */
function Cluster({done, assets, before}: {done: Evaluation; assets?: AssetList; before?: AssetList}) {
  const rows = assets ? composition(assets, before) : undefined;
  const missing = assets ? coverage(assets.kinds).incomplete : [];
  return (
    <section className="panel db-cluster" aria-label="클러스터 자원">
      <h2>클러스터</h2>
      {!rows ? <Loading /> : (
        <ul className="db-tiles">
          {rows.map(r => (
            <li key={r.label}>
              <a href={href({name: "assets", tab: "resources", evaluation: done.id, kind: r.kinds.length === 1 ? r.kinds[0] : undefined})} title={`${r.kinds.join(", ")}${r.partial ? " · 일부만 수집되어 실제보다 적을 수 있습니다" : ""}`}>
                <span>{r.label}</span>
                <b>{r.n.toLocaleString()}{r.partial && <sup aria-label="일부만 수집">*</sup>}{r.delta ? <small className={r.delta > 0 ? "up" : "down"}>{signed(r.delta)}</small> : null}</b>
              </a>
            </li>
          ))}
        </ul>
      )}
      {missing.length > 0 && (
        <a className="db-incomplete" href={href({name: "assets", tab: "resources", evaluation: done.id})} title={`${missing.map(incompleteText).join(", ")}. 이 종류를 거치는 경로와 점검은 판단 불가로 남습니다.`}>
          <TriangleAlert size={14} aria-hidden="true" />{missing.length}종 수집 불완전
        </a>
      )}
    </section>
  );
}

/** The posture checks: results by check, the failing ones by severity, and the first to fix. */
function Posture({id, data}: {id: string; data: ChecksList}) {
  const t = data.tallies.checks;
  // the settings default: shown, node infrastructure checks are 취약 like the rest; hidden (the default), the
  // checks failing on it only are a slice of their own, out of 취약, the pass rate and the list
  const [prefs] = usePrefs();
  const withInfra = prefs.infra === "show";
  const fix = useMemo(() => checksToFix(data.checks, withInfra), [data, withInfra]);
  const infra = useMemo(() => (withInfra ? 0 : infraChecks(data.checks).length), [data, withInfra]);
  const link = (filter: CheckFilter) => href({name: "checks", id, filter});
  const parts: Part[] = [
    {key: "fail", label: "취약", n: t.fail - infra, link: link({result: "FAIL"})},
    {key: "unknown", label: "판단 불가", n: t.unknown, link: link({result: "UNKNOWN"})},
    {key: "pass", label: "양호", n: t.pass, link: link({result: "PASS"})},
    ...(t.accepted ? [{key: "accepted", label: "예외 수용", n: t.accepted, link: link({accepted: "show"})}] : []),
    {key: "na", label: "해당 없음", n: data.summary.checks.not_applicable, link: link({result: "NOT_APPLICABLE"})},
    // last, so it stands on a line of its own under the others
    ...(infra ? [{key: "infra", label: "노드 인프라", n: infra, link: link({result: "FAIL", infra: "show"})}] : []),
  ];
  const onPath = fix.filter(linked).length;
  return (
    <section className="panel db-panel" aria-labelledby="db-checks-title">
      <div className="panel-heading">
        <h2 id="db-checks-title">설정 점검</h2>
        <a className="text-button" href={link({})}>점검 {data.checks.length}개 <ChevronRight size={14} /></a>
      </div>
      <div className="db-body">
      <div className="db-chart">
        <Ring parts={parts} label="설정 점검 결과"><b>{percent(passRate({pass: t.pass, fail: t.fail - infra}))}</b><small title={`양호 ÷ (양호 + 취약). 예외로 수용한 취약${infra ? "과 노드 인프라 점검" : ""}은 뺍니다.`}>양호율</small></Ring>
        <Legend parts={parts} />
          {fix.length > 0 && (
            <p className="db-facts">
              {severityCounts(fix).map(s => (
                <a key={s.severity} href={link({result: "FAIL", severity: s.severity})}><span className={`ck-sev ${s.severity.toLowerCase()}`}>{SEVERITY_LABEL[s.severity]}</span><b>{s.n}</b></a>
              ))}
              {onPath > 0 && <a href={link({linked: "1"})} title="취약한 객체가 성립 경로의 한 단계인 점검"><GitBranch size={13} aria-hidden="true" />경로에 걸림<b>{onPath}</b></a>}
            </p>
          )}
      </div>
      <div className="db-items">
      <div className="db-list-head"><h3>먼저 고칠 점검</h3></div>
      {fix.length === 0 ? <p className="db-empty">취약한 점검이 없습니다.</p> : (
        <ol className="db-list checks">
          {fix.slice(0, 5).map(r => (
            <li key={r.id}>
              <a href={href({name: "checks", id, filter: {}, check: r.id})}>
                <span className={`ck-sev ${r.severity.toLowerCase()}`}>{SEVERITY_LABEL[r.severity] ?? r.severity}</span>
                <b title={pick(r.title)}>{pick(r.title)}</b>
                {linked(r) ? <GitBranch size={13} className="db-on-path" aria-label="성립 경로에 걸림" /> : <span />}
                <span className="db-n" title={!withInfra && r.infrastructure ? `노드 인프라 객체 ${r.infrastructure}개는 뺐습니다` : undefined}>객체 {(r.counts.fail - (withInfra ? 0 : r.infrastructure)).toLocaleString()}</span>
              </a>
            </li>
          ))}
        </ol>
      )}
      </div>
      </div>
    </section>
  );
}

/** The start object of a path, named, with how many others start it too. */
function startOf(path: DigestPath | undefined, names: Names | undefined): string {
  if (!path) return "";
  const g = pathGraph(path, names ?? {});
  const s = g.starts[0];
  return s ? `${s.name}${g.starts.length > 1 ? ` 외 ${g.starts.length - 1}` : ""}` : "";
}

/**
 * The TRUE paths by risk and the first to cut. Paths that start in node
 * infrastructure are counted apart: they would crowd out the ones a user can fix.
 */
function Attack({done, doc, paths, names, acceptance}: {done: Evaluation; doc?: Recommendations | null; paths: Map<string, DigestPath>; names?: Names; acceptance?: Record<string, PathAcceptance>}) {
  const p = done.summary?.paths;
  const infra = useMemo(() => (doc ? infraPaths(doc) : new Set<string>()), [doc]);
  const accCounts = useMemo(
    () => countAcceptance([...paths.keys()].filter(k => !infra.has(k)).map(k => acceptanceOf(acceptance, k))),
    [paths, infra, acceptance],
  );
  const results = useMemo(
    () => (doc ? byRisk(doc.path_results.filter(r => !infra.has(r.path_id.toLowerCase()) && acceptanceOf(acceptance, r.path_id)?.state !== "accepted")) : []),
    [doc, infra, acceptance],
  );
  const all = Math.max(0, (p?.TRUE ?? 0) - infra.size - accCounts.accepted);
  const graph = (filter: {value?: string; infra?: string; accepted?: string}) => href({name: "evaluation", id: done.id, filter});
  const parts: Part[] = doc
    ? [
      ...SEVERITIES.map(v => ({key: v.toLowerCase(), label: v, n: results.filter(r => severityOf(r) === v).length, link: graph({value: "TRUE"})})),
      ...[{key: "unrated", label: "미평가", n: Math.max(0, all - results.filter(r => severityOf(r)).length), link: graph({value: "TRUE"})}].filter(x => x.n > 0),
    ]
    : [{key: "critical", label: "성립", n: all, link: graph({value: "TRUE"})}];
  return (
    <section className="panel db-panel" aria-labelledby="db-paths-title">
      <div className="panel-heading">
        <h2 id="db-paths-title">공격 경로</h2>
        <a className="text-button" href={graph({value: "TRUE"})}>보안 그래프 <ChevronRight size={14} /></a>
      </div>
      <div className="db-body">
      <div className="db-chart">
        <Ring parts={parts} label="성립 경로 위험도"><b>{all.toLocaleString()}</b><small>성립 경로</small></Ring>
        <Legend parts={parts} />
          <p className="db-facts">
            <a href={graph({value: "UNKNOWN"})} title="입력이 모자라 성립 여부를 정하지 못한 경로"><i className="db-dot unknown" />판단 불가<b>{(p?.UNKNOWN ?? 0).toLocaleString()}</b></a>
            {accCounts.accepted > 0 && <a href={graph({value: "TRUE", accepted: "show"})} title="승인된 예외가 경로 전체에 적용된 경로: 위 개수와 목록에 넣지 않았습니다"><i className="db-dot accepted" />수용됨<b>{accCounts.accepted.toLocaleString()}</b></a>}
            {accCounts.partial > 0 && <a href={graph({value: "TRUE"})} title="일부 연결에만 예외가 적용되었거나 증인이 일부만 보존되어 열린 경로로 집계합니다"><i className="db-dot partial" />일부 수용<b>{accCounts.partial.toLocaleString()}</b></a>}
            {infra.size > 0 && <a href={graph({value: "TRUE", infra: "show"})} title="노드 인프라에서 시작하는 성립 경로: 위 개수와 목록에 넣지 않았습니다"><i className="db-dot infra" />노드 인프라<b>{infra.size}</b></a>}
          </p>
      </div>
      <div className="db-items">
      <div className="db-list-head"><h3>먼저 막을 경로</h3></div>
      {!doc ? <p className="db-empty">이 평가에는 조치 추천이 없어 경로의 위험도를 매기지 못했습니다.</p>
        : results.length === 0 ? <p className="db-empty">{accCounts.accepted > 0 ? "수용되지 않은 성립 경로가 없습니다." : "성립한 경로가 없습니다."}</p> : (
          <ol className="db-list paths">
            {results.slice(0, 5).map(r => {
              const path = paths.get(r.path_id.toLowerCase());
              const [scenario, id] = r.path_id.split("/");
              const start = startOf(path, names);
              const acc = acceptanceOf(acceptance, r.path_id);
              return (
                <li key={r.path_id}>
                  <a href={href({name: "path", id: done.id, scenario, path: id, filter: {}})}>
                    <RiskBadge value={severityOf(r)} />
                    <span className="db-path-title">
                      <b title={`${r.scenario_name ?? r.path_id}${r.impact?.label ? ` · ${r.impact.label}` : ""}`}>{r.scenario_name ?? r.path_id}</b>
                      <AcceptanceBadge acceptance={acc} />
                    </span>
                    <code className="db-sub" title={`시작: ${start}`}>{start}</code>
                  </a>
                </li>
              );
            })}
          </ol>
        )}
      </div>
      </div>
    </section>
  );
}

/** The candidates that alone cut the most fixable paths, and how many someone took up. */
function Fixes({done, doc}: {done: Evaluation; doc: Recommendations}) {
  const states = useRemediations();
  const criterion = doc.criteria[0]?.criterion;
  const infra = infraPaths(doc);
  const index = candidateIndex(doc);
  const top = criterion
    ? [...topCounts(doc, criterion, r => !infra.has(r.path_id.toLowerCase()))].sort((a, b) => b[1] - a[1]).map(([key]) => index.get(key)).filter(c => !!c).slice(0, 4)
    : [];
  const cuts = (key: string) => (index.get(key)?.paths ?? []).filter(p => p.cut).length;
  const p = remediationProgress(doc.candidates.map(c => c.key), states.data);
  return (
    <section className="panel db-panel" aria-labelledby="db-fixes-title">
      <div className="panel-heading">
        <h2 id="db-fixes-title">우선 조치</h2>
        <a className="text-button" href={href({name: "recommendations", id: done.id})} title={`조치 대기 ${p.OPEN}, 조치 중 ${p.IN_PROGRESS}, 완료 보고 ${p.REPORTED_DONE}`}>진행 {(p.IN_PROGRESS + p.REPORTED_DONE).toLocaleString()} / {doc.candidates.length.toLocaleString()} <ChevronRight size={14} /></a>
      </div>
      {top.length === 0 ? <p className="db-empty">이 평가에서 고른 조치 후보가 없습니다.</p> : (
        <ol className="db-fixes">
          {top.map(c => (
            <li key={c!.key}>
              <a href={href({name: "recommendations", id: done.id})}>
                <span className="db-fix-name"><b>{familyLabel(doc, c!.family)}</b><code>{(c!.targets ?? []).map(targetLabel).join(", ") || "—"}</code></span>
                <span className="db-fix-n"><b>{cuts(c!.key)}</b><small>경로 차단</small></span>
              </a>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/** The namespaces the fixable TRUE paths pass through most; one path counts in each it passes. */
function Namespaces({done, doc, paths, names}: {done: Evaluation; doc: Recommendations; paths: DigestPath[]; names?: Names}) {
  const ns = useMemo(() => {
    const severity = new Map(doc.path_results.map(r => [r.path_id.toLowerCase(), r.impact?.severity]));
    const infra = infraPaths(doc);
    return concentration(paths.filter(p => !infra.has(pathKey(p))), names, severity).namespaces.slice(0, 5);
  }, [doc, paths, names]);
  const max = ns[0]?.paths ?? 1;
  return (
    <section className="panel db-panel" aria-labelledby="db-ns-title">
      <div className="panel-heading">
        <h2 id="db-ns-title">경로가 모인 네임스페이스</h2>
      </div>
      {ns.length === 0 ? <p className="db-empty">성립한 경로가 없습니다.</p> : (
        <ul className="db-bars">
          {ns.map(n => {
            const body = (
              <>
                <span className="db-bar-name">{n.namespace === CLUSTER_SCOPE ? "클러스터 범위 객체" : n.namespace}</span>
                <b>{n.paths.toLocaleString()}</b>
                <span className="db-bar-track" aria-hidden="true"><i className={n.critical > 0 ? "critical" : undefined} style={{width: `${Math.max(2, (n.paths / max) * 100)}%`}} /></span>
              </>
            );
            return (
              <li key={n.namespace} title={n.critical > 0 ? `Critical 경로 ${n.critical}개` : undefined}>
                {n.namespace === CLUSTER_SCOPE ? <div>{body}</div> : <a href={href({name: "evaluation", id: done.id, filter: {value: "TRUE", ns: n.namespace}})}>{body}</a>}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

/**
 * The TRUE paths, the objects failing a check and the failing checks over the
 * succeeded evaluations; a point opens that evaluation. A count an evaluation
 * lacks (no checks, or a server that did not count it) leaves a gap in its line.
 */
function Trend({refreshKey}: {refreshKey: string}) {
  const [prefs, setPrefs] = usePrefs();
  const period = prefs.period;
  const list = useLoad(signal => evaluationsIn(period, signal), [period, refreshKey]);
  const points = thinTrend(pathTrend(list.data ?? []));
  const heading = (delta?: string) => (
    <div className="panel-heading">
      <h2 id="db-trend-title">추이</h2>
      {delta && <span className="db-delta" title="직전 평가 대비">{delta}</span>}
      <PeriodPicker value={period} onChange={p => setPrefs({period: p})} label="추이 기간" />
    </div>
  );
  if (points.length < 2) {
    return (
      <section className="panel db-panel" aria-labelledby="db-trend-title">
        {heading()}
        {list.loading && !list.data ? <Loading /> : <p className="db-empty">이 기간에 완료된 평가가 2개보다 적습니다.</p>}
      </section>
    );
  }
  const [before, now] = points.slice(-2);
  const has = (k: "RISKY" | "FAIL") => points.some(p => p[k] !== undefined);
  const change = (k: "RISKY" | "FAIL") => (now[k] !== undefined && before[k] !== undefined ? signed(now[k] - before[k]) : undefined);
  const values = (k: "RISKY" | "FAIL") => points.map(p => p[k] ?? null);
  const delta = [
    `성립 ${signed(now.TRUE - before.TRUE)}`,
    change("RISKY") && `위험 자산 ${change("RISKY")}`,
    change("FAIL") && `취약 점검 ${change("FAIL")}`,
  ].filter(Boolean).join(" · ");
  return (
    <section className="panel db-panel" aria-labelledby="db-trend-title">
      {heading(delta)}
      <div className="db-trend">
        <LineTrend
          height={170}
          labels={points.map(p => p.label)}
          titles={points.map(p => p.title)}
          series={[
            {name: "성립 경로", color: "var(--k-crit)", values: points.map(p => p.TRUE)},
            ...(has("RISKY") ? [{name: "위험 자산", color: "var(--k-unk)", values: values("RISKY")}] : []),
            ...(has("FAIL") ? [{name: "취약 점검", color: "var(--k-high)", values: values("FAIL")}] : []),
          ]}
          onPick={i => { window.location.hash = href({name: "evaluation", id: points[i].id, filter: {}}); }}
        />
      </div>
    </section>
  );
}

function FirstEvaluation({onStarted}: {onStarted: () => void}) {
  return (
    <section className="panel scan-empty-panel">
      <Empty className="scan-start-empty">
        <EmptyHeader>
          <EmptyMedia variant="icon"><ScanSearch /></EmptyMedia>
          <EmptyTitle>첫 평가를 시작하세요</EmptyTitle>
          <EmptyDescription>평가를 실행하면 클러스터의 설정 점검 결과와 성립하는 공격 경로를 확인할 수 있습니다.</EmptyDescription>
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
  const checks = useLoad(signal => (done?.summary?.checks ? api.checks(done.id, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  const truePaths = useLoad(signal => (done ? api.paths(done.id, {value: "TRUE"}, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  const assets = useLoad(signal => (done ? api.assets(done.id, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  // the succeeded evaluation before it, for the resource counts' change
  const succeeded = evaluations?.filter(e => e.state === "SUCCEEDED") ?? [];
  const prev = done ? succeeded[succeeded.findIndex(e => e.id === done.id) + 1] : undefined;
  const before = useLoad(signal => (prev ? api.assets(prev.id, signal) : Promise.resolve(null)), [prev?.id ?? ""]);
  const pathList = truePaths.data?.paths ?? [];
  const byKey = useMemo(() => new Map(pathList.map(p => [pathKey(p), p])), [pathList]);
  const names = truePaths.data?.names;
  const empty = s && !last && !s.running && evaluations && evaluations.length === 0;
  const doc = recs.data;
  const trend = evaluations && pathTrend(evaluations).length >= 2;

  return (
    <div className="db">
      <div className="page-intro db-head">
        <h1>대시보드</h1>
        {done && (
          <p className="db-meta">
            <span title={dateTime(done.collected_at)}>수집 <b>{ago(done.collected_at)}</b></span>
            <span title={dateTime(done.finished_at)}>평가 <b>{ago(done.finished_at)}</b></span>
          </p>
        )}
      </div>
      <ErrorNote error={status.error}>서버 상태를 읽지 못했습니다.</ErrorNote>
      {empty ? <FirstEvaluation onStarted={status.reload} /> : !s ? (status.loading && <Loading />) : !done ? (
        !recent.data ? <Loading /> : <NoData title="완료된 평가가 없습니다">“지금 평가”를 누르면 현재 입력으로 평가합니다.</NoData>
      ) : (
        <>
          <Cluster done={done} assets={assets.data ?? undefined} before={before.data ?? undefined} />
          <ErrorNote error={checks.error}>설정 점검 결과를 읽지 못했습니다.</ErrorNote>
          <ErrorNote error={recs.error}>조치 추천을 읽지 못했습니다.</ErrorNote>
          <ErrorNote error={truePaths.error}>경로를 읽지 못했습니다.</ErrorNote>
          <div className="db-row">
            {checks.data ? <Posture id={done.id} data={checks.data} />
              : checks.loading ? <section className="panel db-panel"><Loading /></section>
                : <section className="panel db-panel db-none"><NoData title="설정 점검 결과가 없습니다">이 평가에는 설정 점검이 없습니다. 새로 평가하면 함께 점검합니다.</NoData></section>}
            {(recs.loading && !doc) || (truePaths.loading && !truePaths.data)
              ? <section className="panel db-panel"><Loading /></section>
              : <Attack done={done} doc={doc} paths={byKey} names={names} acceptance={truePaths.data?.acceptance} />}
          </div>
          {(doc || trend) && (
            <div className={`db-row${doc && trend ? " three" : ""}`}>
              {doc && <Fixes done={done} doc={doc} />}
              {doc && <Namespaces done={done} doc={doc} paths={pathList} names={names} />}
              {trend && <Trend refreshKey={last?.id ?? ""} />}
            </div>
          )}
        </>
      )}
    </div>
  );
}
