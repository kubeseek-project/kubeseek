import {Fragment, useEffect, useMemo, useRef, useState} from "react";
import {ChevronDown, ChevronRight, Download, ExternalLink, GitBranch, ListChecks, RotateCcw, ShieldCheck, ShieldOff} from "lucide-react";
import {api} from "@/api";
import {ApiError, type CheckAcceptance, type CheckRow, type ChecksList, type Evaluation, type ExceptionRef} from "@/api/client";
import {ErrorNote, FieldSelect, Loading, NoData} from "@/components/common";
import {CHECK_ACCEPTANCE_LABEL, CheckException, checkAcceptanceNote} from "@/components/manage";
import {Select, SelectContent, SelectItem, SelectTrigger, SelectValue} from "@/components/ui/select";
import {Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle} from "@/components/ui/sheet";
import {
  coverage, filterChecks, FRAMEWORK_NAME, groupRank, infraChecks, infraOnly, judgedControls, LEVEL_LABEL, linked, passRate, percent, pick,
  RESULT_LABEL, SEVERITY_LABEL, sortChecksBy, tally, type CheckSort, type CheckSortKey,
} from "@/lib/checks";
import {dateTime, finished} from "@/lib/format";
import {href, type CheckFilter} from "@/lib/route";
import {usePrefs} from "@/lib/prefs";
import {refreshAll, useLoad} from "@/lib/use-load";

const go = (id: string, filter: CheckFilter, check?: string) => { window.location.hash = href({name: "checks", id, filter, check}); };

function ResultBadge({result}: {result: string}) {
  return <span className={`ck-result ${result.toLowerCase()}`}>{RESULT_LABEL[result as keyof typeof RESULT_LABEL] ?? result}</span>;
}

function SeverityBadge({severity}: {severity: string}) {
  return <span className={`ck-sev ${severity.toLowerCase()}`}>{SEVERITY_LABEL[severity] ?? severity}</span>;
}

function AcceptanceMark({acceptance}: {acceptance?: CheckAcceptance}) {
  if (!acceptance) return null;
  return (
    <span className={`ks-acceptance ${acceptance.state}`} title={checkAcceptanceNote(acceptance)}>
      {CHECK_ACCEPTANCE_LABEL[acceptance.state]}{acceptance.state === "partially_accepted" && ` ${acceptance.accepted}/${acceptance.fail}`}
    </span>
  );
}

/**
 * Engine text, one sentence per inline block: a line breaks between sentences when it can, so a short
 * sentence moves to the next line whole instead of being split; a long one still wraps inside.
 */
function Sentences({text}: {text: string}) {
  const parts = text.split(/(?<=[.!?])\s+/).filter(Boolean);
  // the space between sentences stays outside the blocks: a trailing space inside an inline block is dropped
  return <>{parts.map((p, i) => <Fragment key={i}>{i > 0 && " "}<span className="ck-sentence">{p}</span></Fragment>)}</>;
}

function PathMark() {
  return <span className="ck-path-mark" title="취약한 객체가 성립 경로의 한 단계입니다"><GitBranch size={12} />경로 있음</span>;
}

/** Picks another evaluation that has posture checks. */
function CheckEvaluationPicker({id}: {id: string}) {
  const list = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const ids = (list.data?.evaluations ?? []).filter(e => e.state === "SUCCEEDED" && e.summary?.checks);
  if (!ids.some(e => e.id === id)) return null;
  return (
    <div className="attack-scenario-picker attack-eval-picker">
      <span>평가</span>
      <Select value={id} onValueChange={v => go(v, {})}>
        <SelectTrigger aria-label="설정 점검 평가" className="attack-scenario-trigger"><SelectValue /></SelectTrigger>
        <SelectContent className="attack-scenario-menu attack-eval-menu" position="popper" align="start" sideOffset={6}>
          {ids.map(e => <SelectItem key={e.id} value={e.id}>{e.collected_at || e.finished_at ? `${dateTime(e.collected_at || e.finished_at)} · ${e.id.slice(-6)}` : e.id}</SelectItem>)}
        </SelectContent>
      </Select>
    </div>
  );
}

/**
 * 취약 · 판단 불가 · 양호율과 판정 범위 side by side, by check or by object. The counts and rates are the
 * server's tallies (the CLI's): failing ones approved exceptions accept are taken out of 취약 and counted apart.
 * While the node infrastructure checks are hidden (the list's toggle), they are left out of the counts too:
 * by check the checks failing on infrastructure only, by object the failing objects marked as infrastructure.
 */
function SummaryLine({data, showInfra}: {data: ChecksList; showInfra: boolean}) {
  const [prefs] = usePrefs();
  const [byObject, setByObject] = useState(prefs.checksUnit === "object");
  const s = data.summary;
  const a = byObject ? data.tallies.objects : data.tallies.checks;
  const infraRows = showInfra ? [] : infraChecks(data.checks);
  const left = byObject
    ? data.checks.reduce((n, c) => n + (c.result === "FAIL" && !showInfra ? c.infrastructure : 0), 0)
    : infraRows.length;
  const t = {...a, fail: Math.max(a.fail - left, 0), not_applicable: s.checks.not_applicable};
  const linkedCount = s.linked - infraRows.filter(linked).length;
  const severity = (k: "HIGH" | "MEDIUM" | "LOW") => (s.fail_by_severity[k] ?? 0) - infraRows.filter(r => r.severity === k).length;
  const unit = byObject ? "객체" : "점검";
  const acc = data.acceptance;
  return (
    <section className="panel ck-summary" aria-label="설정 점검 요약">
      <div className="ck-summary-head">
        <div className="ck-unit" role="group" aria-label="세는 단위">
          <button aria-pressed={!byObject} onClick={() => setByObject(false)}>점검 단위</button>
          <button aria-pressed={byObject} onClick={() => setByObject(true)} title="점검 × 객체 쌍을 셉니다">객체 단위</button>
        </div>
        <span className="ck-basis">PSS {data.pss_version ?? "버전 모름"} · 클러스터 {data.cluster_version ?? "버전 모름"} 기준</span>
      </div>
      <div className="ck-stats">
        <div className="ck-stat fail">
          <span>취약 {unit}</span>
          <strong>{t.fail.toLocaleString()}</strong>
          {t.accepted > 0
            ? <small title="승인된 예외가 받아들인 취약은 판정을 바꾸지 않고 따로 셉니다">예외로 수용 <b>{t.accepted}</b> 제외{!byObject && acc.partially_accepted > 0 ? ` · 일부 수용 ${acc.partially_accepted}` : ""}</small>
            : !byObject && <small>{linkedCount > 0 ? <>경로 있음 <b>{linkedCount}</b></> : "경로에 걸린 취약 점검 없음"}</small>}
        </div>
        <div className="ck-stat unknown">
          <span>판단 불가</span>
          <strong>{t.unknown.toLocaleString()}</strong>
          <small>양호로 세지 않습니다</small>
        </div>
        <div className="ck-stat rate">
          <span>양호율 · 판정 범위</span>
          <strong>{percent(passRate(t))}<em> · {percent(coverage(t))}</em></strong>
          <small title="양호율 = 양호 ÷ (양호 + 취약). 판정 범위 = (양호 + 취약 + 예외 수용) ÷ (양호 + 취약 + 예외 수용 + 판단 불가). 예외로 수용한 취약은 양호율에서 뺍니다.">양호 {t.pass.toLocaleString()} ÷ 판정 {(t.pass + t.fail).toLocaleString()}</small>
        </div>
        <div className="ck-stat minor">
          <span>양호 · 해당 없음</span>
          <strong>{t.pass.toLocaleString()}{!byObject && <em> · {t.not_applicable}</em>}</strong>
          {!byObject && <small>취약 심각도: 높음 {severity("HIGH")} · 중간 {severity("MEDIUM")} · 낮음 {severity("LOW")}</small>}
        </div>
      </div>
    </section>
  );
}

const DONUT_PARTS = ["fail", "unknown", "pass", "not_applicable"] as const;

/** A ring of one group's results: failed, unknown, passed, not applicable, clockwise from the top. */
function Donut({tally}: {tally: Record<(typeof DONUT_PARTS)[number], number>}) {
  const total = DONUT_PARTS.reduce((n, k) => n + tally[k], 0);
  const gap = DONUT_PARTS.filter(k => tally[k] > 0).length > 1 ? 1.2 : 0;
  let at = 0;
  return (
    <svg className="ck-donut" viewBox="0 0 42 42" aria-hidden="true">
      <circle className="ck-donut-track" cx="21" cy="21" r="15.9155" />
      {total > 0 && DONUT_PARTS.map(k => {
        if (!tally[k]) return null;
        const len = (tally[k] / total) * 100;
        const seg = <circle key={k} className={`ck-donut-seg ${k}`} cx="21" cy="21" r="15.9155"
          strokeDasharray={`${Math.max(len - gap, 0.5)} ${100 - Math.max(len - gap, 0.5)}`} strokeDashoffset={25 - at} />;
        at += len;
        return seg;
      })}
    </svg>
  );
}

/** One ring per group; a ring narrows the table to that group. */
function GroupBars({id, data, filter}: {id: string; data: ChecksList; filter: CheckFilter}) {
  const groups = [...data.summary.groups].sort((a, b) => groupRank(a.id) - groupRank(b.id));
  const reasonOf = (g: string) => {
    const unknown = data.checks.filter(c => c.group === g && c.result === "UNKNOWN" && c.reason);
    return unknown.length ? pick(data.labels.reasons[unknown[0].reason!]) : "";
  };
  return (
    <section className="panel ck-groups" aria-labelledby="ck-groups-title">
      <div className="panel-heading">
        <h2 id="ck-groups-title">묶음별 결과</h2>
        {filter.group && <button className="text-button" onClick={() => go(id, {...filter, group: undefined})}>전체 묶음 보기</button>}
      </div>
      <div className="ck-groups-body">
      <ul className="ck-ring-grid">
        {groups.map(g => {
          // hidden, the checks failing on node infrastructure only are left out of the group as from the list;
          // shown, they count as 취약
          const infra = filter.infra === "show" ? 0 : data.checks.filter(c => c.group === g.id && infraOnly(c) && c.acceptance?.state !== "accepted").length;
          const fail = g.fail - infra;
          const total = g.pass + g.fail + g.unknown + g.not_applicable - infra;
          const reason = total > 0 && g.unknown * 2 > total ? reasonOf(g.id) : "";
          const name = pick(data.labels.groups[g.id]) || g.id;
          return (
            <li key={g.id}>
              <button className={filter.group === g.id ? "ck-ring active" : "ck-ring"} aria-pressed={filter.group === g.id}
                aria-label={`${name}: 점검 항목 ${total}개 중 취약 ${fail}, 판단 불가 ${g.unknown}, 양호 ${g.pass}, 해당 없음 ${g.not_applicable}`}
                title={reason || undefined}
                onClick={() => go(id, {...filter, group: filter.group === g.id ? undefined : g.id})}>
                <span className="ck-ring-chart">
                  <Donut tally={{...g, fail}} />
                  <span className={fail ? "ck-ring-n fail" : "ck-ring-n"}><b>{fail}</b><small>취약</small></span>
                </span>
                <span className="ck-ring-text">
                  <span className="ck-ring-name">{name}</span>
                  <span className="ck-ring-counts">
                    {g.unknown > 0 && <span className="unknown">판단 불가 {g.unknown}</span>}
                    <span>양호 {g.pass}</span>
                    {g.not_applicable > 0 && <span>해당 없음 {g.not_applicable}</span>}
                    <span className="total">점검 항목 {total}개</span>
                  </span>
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      <p className="ck-ring-legend" aria-hidden="true">
        <span><i className="fail" />취약</span><span><i className="unknown" />판단 불가</span><span><i className="pass" />양호</span><span><i className="not_applicable" />해당 없음</span>
      </p>
      </div>
    </section>
  );
}
function CheckTable({id, data, filter, open}: {id: string; data: ChecksList; filter: CheckFilter; open?: string}) {
  const [sort, setSort] = useState<CheckSort>(null);
  const rows = useMemo(() => sortChecksBy(filterChecks(data.checks, filter), sort), [data, filter, sort]);
  const showAccepted = filter.accepted === "show";
  const acceptedRows = data.checks.filter(c => c.acceptance?.state === "accepted").length;
  const showInfra = filter.infra === "show";
  const infraRows = data.checks.filter(infraOnly).length;
  // ascending, descending, then back to the default order
  const sortBy = (key: CheckSortKey) => setSort(prev => prev?.key !== key ? {key, direction: "asc"} : prev.direction === "asc" ? {key, direction: "desc"} : null);
  const columns: [CheckSortKey, string][] = [["title", "점검"], ["group", "묶음"], ["level", "수준"], ["severity", "심각도"], ["result", "결과"], ["objects", "걸린 객체"], ["paths", "경로"]];
  const counts = tally(rows);
  const buttons = useRef(new Map<string, HTMLButtonElement>());
  const [q, setQ] = useState(filter.q ?? "");
  useEffect(() => setQ(filter.q ?? ""), [filter.q]);
  const timer = useRef<number>(undefined);
  const typed = (v: string) => {
    setQ(v);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => go(id, {...filter, q: v || undefined}, open), 250);
  };
  const groups = [...new Set(data.checks.map(c => c.group))].sort((a, b) => groupRank(a) - groupRank(b));
  const set = (k: keyof CheckFilter) => (v: string) => go(id, {...filter, [k]: v === "all" ? undefined : v});
  const openRow = open ? data.checks.find(c => c.id === open || c.aliases.includes(open)) : undefined;
  return (
    <>
      <div className="attack-filters">
        <CheckEvaluationPicker id={id} />
        <label>
          결과
          <FieldSelect label="설정 점검 결과" value={filter.result ?? "all"} onChange={set("result")} options={[
            {value: "all", label: "전체 결과"},
            ...(["FAIL", "UNKNOWN", "PASS", "NOT_APPLICABLE"] as const).map(r => ({value: r, label: RESULT_LABEL[r]})),
          ]} />
        </label>
        <label>
          묶음
          <FieldSelect label="설정 점검 묶음" value={filter.group ?? "all"} onChange={set("group")}
            options={[{value: "all", label: "전체 묶음"}, ...groups.map(g => ({value: g, label: pick(data.labels.groups[g]) || g}))]} />
        </label>
        <label className="ck-narrow">
          수준
          <FieldSelect label="PSS 수준" value={filter.level ?? "all"} onChange={set("level")}
            options={[{value: "all", label: "전체"}, {value: "baseline", label: "Baseline"}, {value: "restricted", label: "Restricted"}]} />
        </label>
        <label className="ck-narrow">
          심각도
          <FieldSelect label="설정 점검 심각도" value={filter.severity ?? "all"} onChange={set("severity")}
            options={[{value: "all", label: "전체"}, ...["HIGH", "MEDIUM", "LOW"].map(s => ({value: s, label: SEVERITY_LABEL[s]}))]} />
        </label>
        <label>
          검색
          <input className="ks-filter-input" type="search" placeholder="점검 ID, 이름" value={q} onChange={ev => typed(ev.target.value)} aria-label="설정 점검 검색" />
        </label>
        <label className="ck-check">
          <input type="checkbox" checked={!!filter.linked} onChange={ev => go(id, {...filter, linked: ev.target.checked ? "1" : undefined})} />
          경로 있음만
        </label>
        <div className="ck-filter-end">
        {acceptedRows > 0 && (
          <span className="attack-accepted-note" title="승인된 예외가 모든 취약 객체에 적용된 점검입니다. 판정은 그대로 취약입니다.">
            수용된 점검 {acceptedRows}개 {showAccepted ? "포함" : "제외"}
            <button className="text-button" aria-pressed={showAccepted} onClick={() => go(id, {...filter, accepted: showAccepted ? undefined : "show"}, open)}>{showAccepted ? "숨기기" : "보기"}</button>
          </span>
        )}
        {infraRows > 0 && (
          <span className="attack-accepted-note ck-infra-toggle" title="취약 객체가 모두 노드 인프라(호스트 접근 DaemonSet, 컨트롤 플레인 Pod)인 점검입니다. 판정은 그대로 취약입니다.">
            노드 인프라 점검 항목 {infraRows}개 {showInfra ? "포함" : "제외"}
            <button className="text-button" aria-pressed={showInfra} onClick={() => go(id, {...filter, infra: showInfra ? "hide" : "show"}, open)}>{showInfra ? "숨기기" : "보기"}</button>
          </span>
        )}
        {sort && <button className="text-button ck-sort-reset" onClick={() => setSort(null)} title="경로 있음 → 심각도 → 취약 객체 수 순서">기본 순서로</button>}
        <div className="attack-result-count"><ListChecks size={16} />점검 <b>{rows.length}</b>개</div>
        </div>
      </div>
      <div className="attack-path-list">
        <div className="attack-table-scroll" role="region" aria-label="설정 점검 목록" tabIndex={0}>
          <table className="attack-path-table ck-table" aria-label="설정 점검 목록">
            <colgroup>{[34, 11, 10, 9, 12, 13, 11].map((w, i) => <col key={i} style={{width: `${w}%`}} />)}</colgroup>
            <thead>
              <tr>
                {columns.map(([key, title]) => (
                  <th key={key} aria-sort={sort?.key === key ? (sort.direction === "asc" ? "ascending" : "descending") : "none"}>
                    <button className="attack-sort-button" aria-label={title + " 정렬"} onClick={() => sortBy(key)}>{title}<span aria-hidden="true">{sort?.key === key ? (sort.direction === "asc" ? "↑" : "↓") : "↕"}</span></button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(r => {
                const show = () => go(id, filter, r.id);
                const target = r.counts.pass + r.counts.fail + r.counts.unknown;
                const infra = infraOnly(r);
                // a failing check with some objects of node infrastructure counts the others as 취약
                const mixed = r.result === "FAIL" && !infra && r.infrastructure > 0;
                const fail = infra ? 0 : mixed ? r.counts.fail - r.infrastructure : r.counts.fail;
                return (
                  <tr key={r.id} className={[openRow?.id === r.id ? "selected" : "", infra ? "infra-row" : ""].filter(Boolean).join(" ") || undefined} onClick={show}>
                    <td>
                      <button ref={el => { if (el) buttons.current.set(r.id, el); else buttons.current.delete(r.id); }}
                        className="attack-path-open" aria-label={`${r.id} 점검 상세 열기`} onClick={ev => { ev.stopPropagation(); show(); }}>
                        <span className="attack-clip"><span>{pick(r.title)}</span></span>
                        <small className="mono">{r.id}</small>
                      </button>
                    </td>
                    <td>{pick(data.labels.groups[r.group]) || r.group}</td>
                    <td>{r.level ? LEVEL_LABEL[r.level] : "—"}</td>
                    <td><SeverityBadge severity={r.severity} /></td>
                    <td>
                      <ResultBadge result={r.result} />
                      <AcceptanceMark acceptance={r.acceptance} />
                      {r.reason && <small className="ck-reason">{pick(data.labels.reasons[r.reason]) || r.reason}</small>}
                      {infra && <small className="infra-tag">노드 인프라</small>}
                    </td>
                    <td>{target ? <>{fail > 0 ? <><b className="ck-fail-n">취약 {fail}</b>{mixed && <small className="ck-infra-n" title="노드 인프라로 표시된 취약 객체"> · 인프라 {r.infrastructure}</small>}</> : r.counts.fail > 0 ? <b className="ck-infra-n">인프라 {r.counts.fail}</b> : r.counts.unknown > 0 ? <b className="ck-unk-n">판단 불가 {r.counts.unknown}</b> : "취약 0"}<small> / 대상 {target}</small></> : "—"}</td>
                    <td>{linked(r) ? <PathMark /> : "—"}{r.paths.length > 1 && <small> {r.paths.length}개</small>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {!rows.length && (
          <div className="attack-list-empty">
            <ListChecks size={32} />
            <h3>표시할 점검이 없습니다</h3>
            <p>선택한 결과·묶음·수준·심각도와 검색어에 맞는 점검이 없습니다.{acceptedRows > 0 && !showAccepted ? " 예외로 수용된 점검은 빠져 있습니다." : ""}{infraRows > 0 && !showInfra ? " 노드 인프라 점검은 빠져 있습니다." : ""}</p>
          </div>
        )}
      </div>
      <div className="attack-list-footer">
        <div className="attack-list-summary">
          <span>표시 {rows.length}개: 취약 {counts.fail} · 판단 불가 {counts.unknown} · 양호 {counts.pass} · 해당 없음 {counts.not_applicable}</span>
          <span>이 평가 전체 {data.checks.length}개 점검</span>
          <a className="ex-button ck-csv" href={api.checksCsvURL(id)} download title="점검 × 객체 한 줄씩, 승인된 예외 표시 포함 (CLI kubeseek checks --format csv와 같은 파일)"><Download size={14} />점검 CSV</a>
        </div>
      </div>
      {!showInfra && infraRows > 0 && <InfraChecks id={id} rows={sortChecksBy(filterChecks(data.checks, {...filter, infra: "show"}).filter(infraOnly), null)} onOpen={c => go(id, filter, c)} />}
      {open && !openRow && <p className="ks-error">이 평가에 {open} 점검이 없습니다.</p>}
      <CheckSheet id={id} data={data} row={openRow} onClose={() => go(id, filter)} restoreFocus={() => { if (openRow) buttons.current.get(openRow.id)?.focus(); }} />
    </>
  );
}

/**
 * The failing checks whose failing objects are all node infrastructure, folded under the list they were
 * taken out of (closed at first), as the graph folds the paths that start there. Each opens its detail.
 */
function InfraChecks({id, rows, onOpen}: {id: string; rows: CheckRow[]; onOpen: (check: string) => void}) {
  if (!rows.length) return null;
  const grades = ["HIGH", "MEDIUM", "LOW"].map(s => [s, rows.filter(r => r.severity === s).length] as const).filter(([, n]) => n > 0)
    .map(([s, n]) => `${SEVERITY_LABEL[s]} ${n}`).join(" · ");
  return (
    <details className="ks-infra">
      <summary>
        <ChevronDown size={14} className="ks-infra-chevron" aria-hidden="true" />
        <b>노드 인프라 점검</b>
        <span className="ks-infra-count">{rows.length}개 · {grades}</span>
      </summary>
      <div className="ks-infra-body">
        <p>CNI·kube-proxy처럼 호스트 접근이 필요한 DaemonSet과 컨트롤 플레인 Pod만 취약으로 걸린 점검입니다. 이 구성 요소는 동작에 그 설정이 필요한 경우가 많아 목록에서 따로 모았습니다. 바꿀 때는 해당 구성 요소의 배포 설정(Helm 값, kubeadm 매니페스트)에서 조정합니다.</p>
        <ul className="ks-infra-list">
          {rows.map(r => (
            <li key={r.id}>
              <a href={href({name: "checks", id, filter: {}, check: r.id})} onClick={ev => { ev.preventDefault(); onOpen(r.id); }}>
                <SeverityBadge severity={r.severity} />
                <b>{pick(r.title)}</b>
                <span className="ks-infra-line">{r.id} · 객체 {r.counts.fail}{r.paths.length > 0 ? ` · 경로 ${r.paths.length}개` : ""}</span>
              </a>
            </li>
          ))}
        </ul>
      </div>
    </details>
  );
}

const PAGE = 50;

function CheckSheet({id, data, row, onClose, restoreFocus}: {id: string; data: ChecksList; row?: CheckRow; onClose: () => void; restoreFocus: () => void}) {
  const [result, setResult] = useState<"" | "FAIL" | "UNKNOWN" | "PASS">("");
  const [ns, setNs] = useState<string | undefined>();
  const [page, setPage] = useState(0);
  const [draft, setDraft] = useState<ExceptionRef | null>(null);
  const key = row?.id ?? "";
  useEffect(() => { setResult(row && row.counts.fail ? "FAIL" : ""); setNs(undefined); setPage(0); setDraft(null); }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  const detail = useLoad(signal => (row ? api.check(id, row.id, {result: result || undefined, ns, limit: PAGE, offset: page * PAGE}, signal) : Promise.resolve(null)), [id, key, result, ns ?? "\u0000", page]);
  const d = detail.data;
  // names of the TRUE paths the check's failing objects lie on
  const hasPaths = !!row && row.paths.length > 0;
  const pathNames = useLoad(signal => (hasPaths ? api.paths(id, {value: "TRUE"}, signal) : Promise.resolve(null)), [id, hasPaths]);
  const nameOf = new Map((pathNames.data?.paths ?? []).map(p => [`${p.scenario}/${p.path}`, p.name]));
  const pages = d ? Math.max(1, Math.ceil(d.total / PAGE)) : 1;
  const controls = d ? Object.entries(d.controls) : [];
  return (
    <Sheet open={!!row} onOpenChange={o => { if (!o) onClose(); }}>
      <SheetContent className="attack-detail-sheet ck-sheet" onCloseAutoFocus={event => { event.preventDefault(); restoreFocus(); }}>
        <SheetHeader className="attack-detail-header">
          <span>설정 점검 상세</span>
          <SheetTitle>{row && <>{pick(row.title)} <ResultBadge result={row.result} /> <SeverityBadge severity={row.severity} />{linked(row) && <> <PathMark /></>}<AcceptanceMark acceptance={row.acceptance} /></>}</SheetTitle>
          <SheetDescription>{row && `${row.id}${row.aliases.length ? ` (예전 ID ${row.aliases.join(", ")})` : ""} · ${pick(data.labels.groups[row.group]) || row.group}${row.level ? ` · PSS ${LEVEL_LABEL[row.level]}` : ""}`}</SheetDescription>
        </SheetHeader>
        {row && (
          <div className="ck-sheet-body">
            <div className="ck-sheet-main">
              <h3>무엇을 보는지</h3>
              <p><Sentences text={pick(row.description)} /></p>
              {row.reason && <p className="ck-why"><b>{RESULT_LABEL[row.result]} 이유</b> <Sentences text={pick(data.labels.reasons[row.reason]) || row.reason} /></p>}
              <h3>판정 근거</h3>
              <ul className="ck-basis-list">
                {row.basis.map((b, i) => (
                  <li key={i}>
                    <b>{b.source === "pss" ? "Pod Security Standards" : b.source === "nsa-cisa" ? "NSA/CISA Kubernetes Hardening Guide" : b.source === "custom" ? "사용자 정의" : b.source}</b>
                    {(b.control || b.section) && <span> · {b.control ?? b.section}</span>}
                    {b.url && <a className="table-link" href={b.url} target="_blank" rel="noreferrer noopener">원문<ExternalLink size={12} /></a>}
                  </li>
                ))}
              </ul>
              <div className="ck-objects-head">
                <h3>걸린 객체</h3>
                <FieldSelect label="객체 결과" value={result || "all"} onChange={v => { setResult(v === "all" ? "" : v as "FAIL"); setPage(0); }} options={[
                  {value: "all", label: `전체 (${row.counts.pass + row.counts.fail + row.counts.unknown})`},
                  {value: "FAIL", label: `취약 (${row.counts.fail})`},
                  {value: "UNKNOWN", label: `판단 불가 (${row.counts.unknown})`},
                  {value: "PASS", label: `양호 (${row.counts.pass})`},
                ]} />
                {d && d.namespaces.length > 1 && (
                  <FieldSelect label="객체 네임스페이스" value={ns === undefined ? "all" : ns || "(cluster)"} onChange={v => { setNs(v === "all" ? undefined : v === "(cluster)" ? "" : v); setPage(0); }}
                    options={[{value: "all", label: "전체 네임스페이스"}, {value: "(cluster)", label: "클러스터 범위"}, ...d.namespaces.map(n => ({value: n, label: n}))]} />
                )}
              </div>
              <ErrorNote error={detail.error}>객체 목록을 읽지 못했습니다.</ErrorNote>
              {!d ? <Loading /> : !d.objects.length ? <p className="ks-muted">조건에 맞는 객체가 없습니다.</p> : (
                <ul className="ck-object-list">
                  {d.objects.map(o => (
                    <li key={o.uid} className={o.result.toLowerCase()}>
                      <div className="ck-object-name">
                        <ResultBadge result={o.result} />
                        <a className="table-link" href={href({name: "assets", evaluation: id, uid: o.uid})} title="자산 화면에서 보기">{o.kind} <b>{o.namespace ? `${o.namespace}/` : ""}{o.name}</b></a>
                        {o.pods && <small>Pod {o.pods.total}개 중 {o.pods.fail}개 취약</small>}
                        {o.from_template && <small title="실행 중인 Pod가 없어 워크로드 템플릿으로 판정했습니다">템플릿 기준</small>}
                        {o.infrastructure && <small className="infra-tag" title={o.infrastructure === "control_plane" ? "컨트롤 플레인 구성 요소" : "호스트 접근 설정이 있는 DaemonSet"}>노드 인프라</small>}
                        {o.paths.length > 0 && <PathMark />}
                        {o.exceptions?.length
                          ? <span className="ks-acceptance accepted" title={`승인된 예외 ${o.exceptions.join(", ")}`}>수용됨</span>
                          : o.result === "FAIL" && (
                            <button className="text-button ck-exc-button" onClick={() => setDraft(o.namespace ? {kind: o.kind, namespace: o.namespace, name: o.name} : {kind: o.kind, name: o.name})}
                              aria-label={`${o.kind} ${o.name} 객체 예외 요청`}><ShieldOff size={12} />예외 요청</button>
                          )}
                      </div>
                      {o.reason && <p className="ck-why"><Sentences text={pick(data.labels.reasons[o.reason]) || o.reason} /></p>}
                      {o.evidence.length > 0 && (
                        <ul className="ck-evidence">
                          {o.evidence.map((ev, i) => (
                            <li key={i}>
                              {ev.container && <span className="ck-container">{ev.container}</span>}
                              <code>{ev.field}</code>
                              <span>= {ev.value_state === "OBSERVED" ? <code>{JSON.stringify(ev.observed)}</code> : ev.value_state === "ABSENT" ? "없음" : ev.value_state === "WITHHELD" ? "가림" : "수집하지 않음"}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {d && d.total > PAGE && (
                <div className="ck-pager">
                  <button aria-label="이전 객체 페이지" disabled={page === 0} onClick={() => setPage(page - 1)}>‹</button>
                  <span>{page + 1} / {pages} · {d.total}개</span>
                  <button aria-label="다음 객체 페이지" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>›</button>
                </div>
              )}
            </div>
            <aside className="ck-sheet-side">
              <h3>조치</h3>
              <p><Sentences text={pick(row.remediation)} /></p>
              <CheckException check={row.id} aliases={row.aliases} name={pick(row.title) || row.id} acceptance={row.acceptance} draft={draft} onDraft={setDraft} />
              {row.paths.length > 0 && (
                <>
                  <h3>연결된 성립 경로</h3>
                  <ul className="ck-paths">
                    {row.paths.map(p => {
                      const [scenario, path] = p.split("/");
                      return <li key={p}><a href={href({name: "path", id, scenario, path, filter: {}})}><b>{nameOf.get(p) ?? p}</b><small className="mono">{p}</small><ChevronRight size={13} /></a></li>;
                    })}
                  </ul>
                  <p className="ks-muted">이 점검을 고치면 경로의 한 단계가 끊길 수 있습니다.</p>
                </>
              )}
              {controls.length > 0 && (
                <>
                  <h3>관련 근거</h3>
                  {controls.map(([fid, list]) => (
                    <div key={fid} className="ck-related">
                      <span>{FRAMEWORK_NAME[fid] ?? fid}</span>
                      <p>{list.map(c => c.id).join(", ")}</p>
                    </div>
                  ))}
                </>
              )}
            </aside>
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}

/** One framework's controls as the engine decided them; NOT_ASSESSED counted apart, out of the rate. */
function FrameworkView({id, data, fid}: {id: string; data: ChecksList; fid: string}) {
  const fw = useLoad(signal => api.framework(id, fid, signal), [id, fid]);
  // controls stay open until closed by hand: opening one leaves the others as they are
  const [openCtl, setOpenCtl] = useState<ReadonlySet<string>>(new Set());
  const [showNA, setShowNA] = useState(false);
  const f = fw.data?.framework;
  if (fw.error) return <ErrorNote error={fw.error}>기준 매핑을 읽지 못했습니다.</ErrorNote>;
  if (!f || !fw.data) return <Loading />;
  const s = f.summary;
  const order: Record<string, number> = {FAIL: 0, UNKNOWN: 1, PASS: 2, NOT_APPLICABLE: 3};
  const assessed = f.controls.filter(c => c.result !== "NOT_ASSESSED").sort((a, b) => (order[a.result] ?? 9) - (order[b.result] ?? 9) || a.id.localeCompare(b.id, undefined, {numeric: true}));
  const notAssessed = f.controls.filter(c => c.result === "NOT_ASSESSED");
  const checks = fw.data.checks;
  return (
    <>
      <section className="panel ck-summary" aria-label={`${pick(f.title)} 요약`}>
        <p className="ck-fw-note">통제 항목 판정이 아니라, 이 도구가 보는 설정 점검과의 연결입니다. 통제 결과는 엔진이 연결된 점검 결과로 정했습니다.</p>
        <div className="ck-stats">
          <div className="ck-stat fail"><span>취약 통제</span><strong>{s.fail}</strong><small>{FRAMEWORK_NAME[f.id] ?? pick(f.title)} {f.version}</small></div>
          <div className="ck-stat unknown"><span>판단 불가</span><strong>{s.unknown}</strong></div>
          <div className="ck-stat rate">
            <span>양호율 · 판정 범위</span>
            <strong>{percent(passRate(s))}<em> · {percent(coverage(s))}</em></strong>
            <small>연결된 통제 {judgedControls(s)}개 기준</small>
          </div>
          <div className="ck-stat minor">
            <span>도구로 판정하지 않음</span>
            <strong className="ck-na-n">{s.not_assessed}</strong>
            <small>분모에 넣지 않습니다{s.not_applicable > 0 && ` · 해당 없음 ${s.not_applicable}`}</small>
          </div>
        </div>
      </section>
      <section className="panel" aria-labelledby="ck-controls-title">
        <div className="panel-heading"><h2 id="ck-controls-title">관련 근거: 점검이 연결된 통제 {assessed.length}개</h2></div>
        <ul className="ck-controls">
          {assessed.map(c => {
            const isOpen = openCtl.has(c.id);
            const n = tally(c.checks.map(k => ({result: (checks[k]?.result ?? "NOT_APPLICABLE") as CheckRow["result"]})));
            return (
              <li key={c.id}>
                <button className="ck-control" aria-expanded={isOpen} onClick={() => setOpenCtl(o => { const next = new Set(o); if (next.has(c.id)) next.delete(c.id); else next.add(c.id); return next; })}>
                  <ChevronRight size={14} className={isOpen ? "open" : undefined} />
                  <b className="mono">{c.id}</b>
                  <span className="ck-control-title">{pick(c.title)}</span>
                  <ResultBadge result={c.result} />
                  <small>점검 {c.checks.length}개{n.fail ? ` · 취약 ${n.fail}` : ""}{n.unknown ? ` · 판단 불가 ${n.unknown}` : ""}</small>
                </button>
                {isOpen && (
                  <ul className="ck-control-checks">
                    {c.checks.map(k => (
                      <li key={k}>
                        <a href={href({name: "checks", id, filter: {}, check: k})}>
                          <ResultBadge result={checks[k]?.result ?? "UNKNOWN"} />
                          <span>{pick(checks[k]?.title) || k}</span>
                          <small className="mono">{k}</small>
                        </a>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
        {notAssessed.length > 0 && (
          <details className="inventory-details ck-na" open={showNA} onToggle={ev => setShowNA((ev.target as HTMLDetailsElement).open)}>
            <summary>도구로 판정하지 않음 {notAssessed.length}개 (이 도구의 설정 점검이 연결되지 않은 통제)</summary>
            {showNA && <p className="ck-na-list">{notAssessed.map(c => `${c.id}${pick(c.title) ? ` ${pick(c.title)}` : ""}`).join(" · ")}</p>}
          </details>
        )}
      </section>
      {data.frameworks.length === 0 && <p className="ks-muted">이 평가에는 기준 매핑 결과가 없습니다.</p>}
    </>
  );
}

/** The latest evaluation that has posture checks; #/checks goes there. */
export function LatestChecks() {
  const list = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const found = list.data?.evaluations.find(e => e.state === "SUCCEEDED" && e.summary?.checks);
  const any = list.data?.evaluations.find(e => e.state === "SUCCEEDED");
  useEffect(() => {
    if (found) window.location.replace(href({name: "checks", id: found.id, filter: {}}));
  }, [found]);
  if (list.error) return <ErrorNote error={list.error}>평가 목록을 읽지 못했습니다.</ErrorNote>;
  if (!list.data || found) return <Loading />;
  return (
    <div className="attack-page">
      <div className="page-intro"><div><h1>설정 점검</h1></div></div>
      <NoData title="설정 점검 결과가 있는 평가가 없습니다" icon={ShieldCheck}>
        {any ? "설정 점검이 들어간 뒤의 평가부터 나옵니다. “지금 평가”로 다시 평가하세요." : "“지금 평가”로 평가를 시작하세요. 평가가 성공하면 설정 점검 결과가 여기에 표시됩니다."}
      </NoData>
    </div>
  );
}

/** Posture checks of one evaluation: the summary, the groups, the checks or one framework's controls. */
export function ChecksView({id, filter: asked, check}: {id: string; filter: CheckFilter; check?: string}) {
  // the node infrastructure checks: as the link says, else as the settings default
  const [prefs] = usePrefs();
  const filter: CheckFilter = {...asked, infra: asked.infra ?? prefs.infra};
  const ev = useLoad(signal => api.evaluation(id, signal), [id]);
  const e: Evaluation | undefined = ev.data;
  const ready = e?.state === "SUCCEEDED";
  const list = useLoad(signal => (ready ? api.checks(id, signal) : Promise.resolve(null)), [id, ready]);
  const none = list.error instanceof ApiError && list.error.code === "no_checks";
  const data = list.data;
  const fid = filter.fw && data?.frameworks.some(f => f.id === filter.fw) ? filter.fw : undefined;
  return (
    <div className="attack-page ck-page">
      <div className="attack-page-header">
        <div className="page-intro">
          <div>
            <h1>설정 점검</h1>
            <p>Pod Security Standards와 NSA/CISA 가이드 기준으로 엔진이 판정한 설정입니다.{e && <> <span className="nowrap">수집 {dateTime(e.collected_at)} 기준.</span></>}</p>
          </div>
          <div className="ks-actions">
            {ready && <a className="ex-button" href={href({name: "evaluation", id, filter: {}})}><GitBranch size={15} />보안 그래프</a>}
            <button className="ex-button" onClick={refreshAll}><RotateCcw size={15} />새로고침</button>
          </div>
        </div>
      </div>
      <ErrorNote error={ev.error}>평가를 읽지 못했습니다.</ErrorNote>
      {e && !ready && (
        <NoData title={finished(e.state) ? "결과가 없는 평가입니다" : "평가가 아직 끝나지 않았습니다"} icon={ShieldCheck}>
          <a className="table-link" href={href({name: "record", id})}>평가 기록 보기</a>
        </NoData>
      )}
      {none && (
        <NoData title="이 평가에는 설정 점검 결과가 없습니다" icon={ShieldCheck}>
          설정 점검이 들어간 뒤의 평가부터 나옵니다. 점검 단계가 실패했다면 평가 기록의 경고에 이유가 남습니다.
          {" "}<a className="table-link" href={href({name: "record", id})}>평가 기록</a>
        </NoData>
      )}
      {list.error && !none && <ErrorNote error={list.error}>설정 점검 결과를 읽지 못했습니다.</ErrorNote>}
      {ready && !data && !list.error && <Loading />}
      {data && (
        <>
          <div className="ck-views" role="tablist" aria-label="설정 점검 보기">
            <button role="tab" aria-selected={!fid} onClick={() => go(id, {...filter, fw: undefined})}>점검</button>
            {data.frameworks.map(f => (
              <button key={f.id} role="tab" aria-selected={fid === f.id} onClick={() => go(id, {fw: f.id})}>
                {FRAMEWORK_NAME[f.id] ?? pick(f.title)} 관련 근거
              </button>
            ))}
          </div>
          {fid ? <FrameworkView id={id} data={data} fid={fid} /> : (
            <>
              <div className="ck-top">
                <SummaryLine data={data} showInfra={filter.infra === "show"} />
                <GroupBars id={id} data={data} filter={filter} />
              </div>
              <CheckTable id={id} data={data} filter={filter} open={check} />
            </>
          )}
        </>
      )}
    </div>
  );
}
