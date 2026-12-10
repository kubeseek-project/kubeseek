import {useMemo, useState, type ReactNode} from "react";
import {ChevronDown} from "lucide-react";
import {Select, SelectContent, SelectItem, SelectTrigger, SelectValue} from "@/components/ui/select";
import {Table, TableBody, TableCell, TableHead, TableHeader, TableRow} from "@/components/ui/table";
import {useLoad, type Load} from "@/lib/use-load";
import {byRisk, candidateIndex, criterionResult, familyLabel, infraPaths, note, riskBasis, severityLine, SCOPE_LABEL, STATUS_LABEL, targetLabel, topCounts, unrankedCandidates, type Candidate, type PathResult, type Recommendations, type RiskBasis, type SettingMatch} from "@/lib/recommend";
import {assumptionText} from "@/lib/assumptions";
import {comparisonRule, directionText, reasonsLine, selectionReasons} from "@/lib/selection";
import {href, type RecommendationsTab} from "@/lib/route";
import {REMEDIATION_LABEL} from "@/lib/format";
import {ErrorNote, Loading, NoData, PageIntro, Panel} from "@/components/common";
import {InfraGroup, RiskReasons} from "@/components/recommendation-parts";
import {loadRecommendations} from "@/components/path-evidence";
import {REMEDIATION_NOTE, RemediationControl, useRemediations} from "@/components/manage";
import type {Remediation} from "@/api";

type Ranked = {candidate: Candidate; n: number};

/** Limitations every listed candidate carries: said once above the list, not in each row. */
function sharedLimitations(list: Candidate[]): string[] {
  if (!list.length) return [];
  const [first, ...rest] = list;
  return (first.limitations ?? []).filter(l => rest.every(c => c.limitations?.includes(l)));
}

const MAX_PATHS = 8;

/** The settings behind a RISK grade: the highest-scored ones, the rest folded. */
function RiskSettings({basis}: {basis: RiskBasis}) {
  const sorted = [...basis.settings].sort((a, b) => b.score - a.score || b.scope - a.scope);
  const line = (s: SettingMatch) => <span key={s.row + s.setting} className="rec-limit"><code>{s.class}</code> {s.score}점 · {SCOPE_LABEL[s.scope] ?? s.scope} · {s.setting} <small className="ks-muted">{s.row}</small></span>;
  const shown = sorted.slice(0, 3), rest = sorted.slice(3);
  return (
    <>
      {shown.map(line)}
      {(rest.length > 0 || basis.unclassified.length > 0) && (
        <details className="rec-more">
          <summary>{[rest.length > 0 && `등급 있는 설정 ${rest.length}개 더`, basis.unclassified.length > 0 && `등급 없는 설정 ${basis.unclassified.length}개`].filter(Boolean).join(" · ")}</summary>
          {rest.map(line)}
          {basis.unclassified.map(s => <span key={s} className="rec-limit"><code>등급 없음</code> {s}</span>)}
        </details>
      )}
    </>
  );
}

/** One candidate: a row that reads at a glance, details folded below it. */
function CandidateRow({id, doc, criterion, rank, item, shared, remediations}: {
  id: string;
  criterion: string;
  doc: Recommendations;
  rank: number;
  item: Ranked;
  shared: Set<string>;
  remediations: Load<Map<string, Remediation>>;
}) {
  const [open, setOpen] = useState(false);
  const c = item.candidate;
  const status = remediations.data?.get(c.key)?.status ?? "OPEN";
  const targets = (c.targets ?? []).map(targetLabel);
  const paths = c.paths ?? [];
  const cut = paths.filter(p => p.cut);
  const own = (c.limitations ?? []).filter(l => !shared.has(l));
  const settings = [...new Set((c.changes ?? []).flatMap(ch => ch.settings ?? []))];
  const detail = `rec-detail-${rank}`;
  // the RISK criterion ranks by the settings the candidate removes: say which
  const basis = criterion === "RISK" ? riskBasis(c) : undefined;
  // why it is first: the engine's comparison on each path that puts it first, grouped by reason
  const reasons = useMemo(() => selectionReasons(doc, criterion, c.key), [doc, criterion, c.key]);
  return (
    <li className="rec-row" data-open={open || undefined}>
      <button className="rec-row-head" aria-expanded={open} aria-controls={detail} onClick={() => setOpen(!open)}>
        <span className="rec-rank">{rank}</span>
        <span className="rec-what">
          <b>{c.description ?? c.fix ?? c.key}</b>
          <small>{familyLabel(doc, c.family)}{c.assumed ? ` · 가정 ${c.assumed}` : ""}</small>
          {reasons.length > 0 && <small className="rec-why"><span>선정 이유</span> {reasonsLine(reasons)}</small>}
          {basis?.settingClass && <small className="rec-basis">설정 등급 {doc.setting_basis?.class_labels[basis.settingClass] ?? <code>{basis.settingClass}</code>} {basis.settingScore}점 · 범위 {SCOPE_LABEL[basis.scope] ?? basis.scope}</small>}
        </span>
        <span className="rec-paths"><span><b>{item.n}</b>개 경로에서 1순위</span><small>관여 {paths.length} · 단독 차단 {cut.length}</small></span>
        <span className={`workflow-badge${status === "REPORTED_DONE" ? " accepted" : ""}`}>{REMEDIATION_LABEL[status]}</span>
        <ChevronDown size={16} className="rec-chevron" aria-hidden />
      </button>
      {open && (
        <div className="rec-row-body" id={detail}>
          <dl className="ks-kv">
            {reasons.length > 0 && <><dt>선정 이유</dt><dd>{reasons.map(r => <span key={r.text} className="rec-limit"><b>{r.paths.length}개 경로</b> {r.text}</span>)}</dd></>}
            <dt>대상</dt><dd>{targets.join(", ") || "—"}</dd>
            {/* with the table's bases (setting table 1.1): each row's official section and CIS numbers; before it, the raw matches */}
            {basis && (basis.settings.length > 0 || basis.unclassified.length > 0) && <><dt>위험도 근거</dt><dd>{doc.setting_basis ? <RiskReasons doc={doc} candidate={c} /> : <RiskSettings basis={basis} />}</dd></>}
            {settings.length > 0 && <><dt>변경 설정</dt><dd>{settings.map(s => <code key={s}>{s}</code>)}</dd></>}
            {c.assumed && <><dt>가정</dt><dd>관측하지 못한 설정을 가정했습니다: {assumptionText(c.assumed)} <code>{c.assumed}</code></dd></>}
            {own.length > 0 && <><dt>한계</dt><dd>{own.map(l => <span key={l} className="rec-limit">{note(doc, l)}</span>)}</dd></>}
            <dt>단독 차단 경로</dt>
            <dd>
              {cut.length ? cut.slice(0, MAX_PATHS).map(p => {
                const [scenario, path] = p.path_id.split("/");
                return <a key={p.path_id} className="table-link mono rec-path" href={href({name: "path", id, scenario, path, filter: {}})}>{p.path_id}</a>;
              }) : <span className="ks-muted">관여한 경로를 단독으로는 차단하지 못합니다. 다른 조치와 함께 적용해야 합니다.</span>}
              {cut.length > MAX_PATHS && <span className="ks-muted"> 외 {cut.length - MAX_PATHS}개</span>}
            </dd>
          </dl>
          <RemediationControl candidate={c} remediations={remediations} note={false} />
        </div>
      )}
    </li>
  );
}

type PathGroupData = {key: string; tops: string[]; paths: PathResult[]};

/** Paths grouped by the same first-ranked candidates: most paths share a handful of sets. Riskiest group first. */
function pathGroups(doc: Recommendations, criterion: string, only?: (r: PathResult) => boolean): PathGroupData[] {
  const groups = new Map<string, PathGroupData>();
  for (const r of byRisk(doc.path_results)) {
    if (only && !only(r)) continue;
    const tops = [...(criterionResult(r, criterion)?.top_candidates ?? [])];
    const key = [...tops].sort().join("\n");
    const g = groups.get(key) ?? {key, tops, paths: []};
    g.paths.push(r);
    groups.set(key, g);
  }
  // byRisk order is kept inside each group, and groups follow their riskiest path
  return [...groups.values()];
}

function PathGroup({id, doc, criterion, group, n, remediations}: {
  id: string; doc: Recommendations; criterion: string; group: PathGroupData; n: number; remediations: Load<Map<string, Remediation>>;
}) {
  const [open, setOpen] = useState(false);
  const index = candidateIndex(doc);
  const top = group.paths[0];
  const statuses = new Map<string, number>();
  for (const r of group.paths) {
    const s = criterionResult(r, criterion)?.selection_reason?.status ?? "";
    statuses.set(s, (statuses.get(s) ?? 0) + 1);
  }
  const detail = `rec-group-${n}`;
  return (
    <li className="rec-row" data-open={open || undefined}>
      <button className="rec-row-head rec-group-head" aria-expanded={open} aria-controls={detail} onClick={() => setOpen(!open)}>
        <span className="rec-paths"><span><b>{group.paths.length}</b>개 경로</span><small>최고 위험도 {top.risk?.score ?? "—"}</small></span>
        <span className="rec-what">
          {group.tops.length ? group.tops.map(k => {
            const status = remediations.data?.get(k)?.status;
            return <span key={k} className="rec-group-cand">{index.get(k)?.description ?? k}{status && status !== "OPEN" && <span className="workflow-badge">{REMEDIATION_LABEL[status]}</span>}</span>;
          }) : <span className="ks-muted">이 기준으로 고른 1순위 후보가 없습니다</span>}
        </span>
        <span className="rec-group-status">{[...statuses].map(([s, c]) => `${STATUS_LABEL[s] ?? (s || "—")}${statuses.size > 1 ? ` ${c}` : ""}`).join(" · ")}</span>
        <ChevronDown size={16} className="rec-chevron" aria-hidden />
      </button>
      {open && (
        <div className="rec-row-body rec-group-body" id={detail}>
          <Table aria-label={`1순위 조합 ${n + 1}의 경로`}>
            <TableHeader>
              <TableRow><TableHead>경로</TableHead><TableHead>시나리오</TableHead><TableHead>위험도</TableHead><TableHead>영향</TableHead></TableRow>
            </TableHeader>
            <TableBody>
              {group.paths.map(r => {
                const [scenario, path] = r.path_id.split("/");
                return (
                  <TableRow key={r.path_id}>
                    <TableCell><a className="table-link mono" href={href({name: "path", id, scenario, path, filter: {}})}>{r.path_id}</a></TableCell>
                    <TableCell className="ks-wrap">{r.scenario_name ?? "—"}</TableCell>
                    <TableCell>{r.risk?.score ?? "—"}</TableCell>
                    <TableCell className="ks-wrap">{r.impact?.label ?? "—"}</TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </li>
  );
}

const TABS: [RecommendationsTab, string][] = [["candidates", "1순위 후보"], ["paths", "경로별 조합"], ["unranked", "순위 밖 후보"]];

function Body({id, doc, criterion, tab, picker}: {id: string; doc: Recommendations; criterion: string; tab?: RecommendationsTab; picker?: ReactNode}) {
  const index = candidateIndex(doc);
  const remediations = useRemediations();
  // the lists rank by the paths a user can fix; those that start in node infrastructure fold below each list
  const infra = infraPaths(doc);
  const isInfra = (r: PathResult) => infra.has(r.path_id.toLowerCase());
  const rank = (only: (r: PathResult) => boolean): Ranked[] => [...topCounts(doc, criterion, only)]
    .sort((a, b) => b[1] - a[1])
    .flatMap(([key, n]) => {
      const candidate = index.get(key);
      return candidate ? [{candidate, n}] : [];
    });
  const ranked = rank(r => !isInfra(r));
  const infraRanked = infra.size ? rank(isInfra) : [];
  const infraResults = doc.path_results.filter(isInfra);
  const infraGrades = severityLine(infraResults);
  const label = doc.criteria.find(c => c.criterion === criterion)?.label ?? criterion;
  const summary = doc.summary ?? {};
  const num = (k: string) => (typeof summary[k] === "number" ? (summary[k] as number) : undefined);
  const shared = sharedLimitations(ranked.map(r => r.candidate));
  const sharedSet = new Set(shared);
  const unranked = unrankedCandidates(doc, criterion).filter(u => !ranked.some(r => r.candidate.key === u.key) && !infraRanked.some(r => r.candidate.key === u.key));
  const groups = pathGroups(doc, criterion, r => !isInfra(r));
  const infraGroups = infra.size ? pathGroups(doc, criterion, isInfra) : [];
  const rule = comparisonRule(doc, criterion);
  const tabs = TABS.filter(([t]) => t !== "unranked" || unranked.length > 0);
  const current = tabs.some(([t]) => t === tab) ? tab! : "candidates";
  const counts: Record<RecommendationsTab, number> = {candidates: ranked.length, paths: groups.length, unranked: unranked.length};

  return (
    <>
      <p className="rec-summary">
        성립 경로 <b>{num("t_paths") ?? doc.path_results.length}개</b> 중 <b>{num("t_paths_with_candidates") ?? "—"}개</b>에 조치 후보가 있습니다.
        후보 {doc.candidates.length}개(대상 {num("distinct_targets") ?? "—"}개) 가운데 {label} 기준으로 한 경로 이상에서 1순위인 후보는 <b>{ranked.length}개</b>입니다.
        {infra.size > 0 && <> 노드 인프라 구성 요소에서 시작하는 경로 {infra.size}개({infraGrades})는 각 목록 아래에 따로 묶었습니다.</>}
      </p>
      {/* the operations screen's tab strip (its styles hang off .workflow-page), the criterion picker at its right end */}
      <div className="rec-tabs">
        <div className="workflow-page"><div className="workflow-tabs">
          {tabs.map(([t, title]) => (
            <button key={t} aria-pressed={current === t} onClick={() => { window.location.hash = href({name: "recommendations", id, criterion, tab: t}); }}>
              {title} <b>{counts[t]}</b>
            </button>
          ))}
        </div></div>
        <div className="rec-criterion">{picker}</div>
      </div>

      {current === "candidates" && (
        <Panel className="rec-panel" title={`${label} 기준 1순위 후보`} extra={<span className="subtle">1순위 선정 경로 수 순 · 행을 누르면 상세 보기</span>}>
          {ranked.length === 0 && infraRanked.length === 0 ? <p className="ks-muted">이 기준으로 고른 후보가 없습니다.</p> : (
            <>
              {rule.length > 0 && (
                <p className="rec-rule">
                  {/* each metric (with its arrow and direction) and each sentence stays whole: the line breaks between them */}
                  <b>{label}</b> 기준은 {rule.map((s, i) => <span key={s.metric} className="rec-step">{i > 0 && "→ "}「{s.label}」<small>({directionText(s.direction)})</small>{" "}</span>)}<span className="rec-step">순서로 비교합니다.</span> <span className="rec-step">앞 지표가 같을 때만 다음 지표로 넘어갑니다.</span>
                </p>
              )}
              <div className="rec-scroll" role="region" aria-label={`${label} 기준 1순위 후보`} tabIndex={0}>
                <div className="rec-list-head" aria-hidden>
                  <span>순위</span><span>조치</span><span>경로</span><span>상태</span>
                </div>
                <ol className="rec-list">
                  {ranked.map((r, i) => <CandidateRow key={r.candidate.key} id={id} doc={doc} criterion={criterion} rank={i + 1} item={r} shared={sharedSet} remediations={remediations} />)}
                </ol>
                {infraRanked.length > 0 && (
                  <InfraGroup count={infra.size} grades={infraGrades}>
                    <ol className="rec-list">
                      {infraRanked.map((r, i) => <CandidateRow key={r.candidate.key} id={id} doc={doc} criterion={criterion} rank={i + 1} item={r} shared={sharedSet} remediations={remediations} />)}
                    </ol>
                  </InfraGroup>
                )}
              </div>
              {/* the notes for the whole list share the foot: the completion note left, what every candidate carries right */}
              <div className="panel-footnote rec-foot">
                <span>{REMEDIATION_NOTE}</span>
                {shared.length > 0 && <span className="rec-shared"><b>모든 후보에 해당</b> {shared.map(l => note(doc, l)).join(" · ")}</span>}
              </div>
            </>
          )}
        </Panel>
      )}

      {current === "paths" && (
        <Panel className="rec-panel" title="경로별 1순위 조합" extra={<span className="subtle">1순위 후보가 같은 경로끼리 묶음 · 위험도 높은 순 · 행을 누르면 경로 목록 보기</span>}>
          <div className="rec-scroll" role="region" aria-label="경로별 1순위 조합" tabIndex={0}>
            <ol className="rec-list">
              {groups.map((g, i) => <PathGroup key={g.key || "none"} id={id} doc={doc} criterion={criterion} group={g} n={i} remediations={remediations} />)}
            </ol>
            {infraGroups.length > 0 && (
              <InfraGroup count={infra.size} grades={infraGrades}>
                <ol className="rec-list">
                  {infraGroups.map((g, i) => <PathGroup key={g.key || "none"} id={id} doc={doc} criterion={criterion} group={g} n={groups.length + i} remediations={remediations} />)}
                </ol>
              </InfraGroup>
            )}
          </div>
        </Panel>
      )}

      {current === "unranked" && (
        <Panel className="rec-panel" title="순위 밖 후보" extra={<span className="subtle">{label} 기준으로 순위를 매기지 못한 후보</span>}>
          <p className="rec-unranked-note">{[...new Set(unranked.map(u => note(doc, u.reason || "")).filter(Boolean))].join(" · ") || "이 기준으로 비교할 근거가 없습니다."}</p>
          <div className="rec-scroll" role="region" aria-label="순위 밖 후보" tabIndex={0}>
            <Table>
              <TableHeader>
                <TableRow><TableHead>조치</TableHead><TableHead>대상</TableHead><TableHead>관여 경로</TableHead></TableRow>
              </TableHeader>
              <TableBody>
                {unranked.map(u => {
                  const c = index.get(u.key);
                  return (
                    <TableRow key={u.key}>
                      <TableCell className="ks-wrap"><b>{c?.description ?? u.key}</b><div className="ks-muted ks-small">{c ? familyLabel(doc, c.family) : ""}</div></TableCell>
                      <TableCell className="ks-wrap">{(c?.targets ?? []).map(targetLabel).join(", ") || "—"}</TableCell>
                      <TableCell>{c?.paths?.length ?? "—"}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        </Panel>
      )}
    </>
  );
}

export function RecommendationsView({id, criterion, tab}: {id: string; criterion?: string; tab?: RecommendationsTab}) {
  const recs = useLoad(signal => loadRecommendations(id, signal), [id]);
  const doc = recs.data;
  const selected = doc && (doc.criteria.some(c => c.criterion === criterion) ? criterion! : doc.criteria[0]?.criterion);

  const picker = doc && selected && (
    <Select value={selected} onValueChange={v => { window.location.hash = href({name: "recommendations", id, criterion: v, tab}); }}>
      <SelectTrigger className="picker" aria-label="추천 기준"><SelectValue /></SelectTrigger>
      <SelectContent align="end">
        {doc.criteria.map(c => <SelectItem key={c.criterion} value={c.criterion}>{c.label ?? c.criterion}</SelectItem>)}
      </SelectContent>
    </Select>
  );

  return (
    <>
      <PageIntro title="조치 추천">
        경로를 차단하는 조치를 기준별로 비교합니다. 관측된 설정으로 계산한 추정치입니다. 평가 <a className="table-link mono" href={href({name: "evaluation", id, filter: {}})}>{id}</a>
      </PageIntro>
      <ErrorNote error={recs.error}>조치 추천을 읽지 못했습니다.</ErrorNote>
      {recs.loading && !doc ? <Loading /> : doc === null ? <NoData title="조치 추천이 없습니다">이 평가에서는 추천을 계산하지 못했습니다. 평가 정보의 경고를 확인하세요.</NoData>
        : doc && (doc.path_results.length === 0 ? <NoData title="성립한 경로가 없습니다">조치할 성립 경로가 없습니다.</NoData> : selected && <Body id={id} doc={doc} criterion={selected} tab={tab} picker={picker} />)}
    </>
  );
}