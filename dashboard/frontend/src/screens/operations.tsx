import {useEffect, useMemo, useState, type FormEvent} from "react";
import {ChevronRight, Clock, Download, Layers, Plus, Settings2, Trash2} from "lucide-react";
import {toast} from "sonner";
import {api, type Comparison, type Evaluation, type Project} from "@/api";
import {Button} from "@/components/ui/button";
import {Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle} from "@/components/ui/dialog";
import {download} from "@/lib/assets";
import {ASSET_CHANGE_LABEL, CHANGE_LABEL, CHECK_CHANGE_LABEL, CHECK_CHANGES, dateTime, EXCEPTION_LABEL, VALUE_LABEL, isValue} from "@/lib/format";
import {pick, RESULT_LABEL} from "@/lib/checks";
import {latestSucceeded} from "@/lib/latest";
import {href, type OperationsTab} from "@/lib/route";
import {useLoad} from "@/lib/use-load";
import {CompareWarnings, DayRangePicker, ErrorNote, FieldSelect, Loading, PageIntro} from "@/components/common";
import {GroupedBars} from "@/components/charts";
import {evaluatedAt, lastDays, rangeBounds, type DayRange} from "@/lib/period";
import {buildTrend, trendChange, trendClusters, trendCSV, trendWindow, TREND_GROUPS, TREND_UNITS, TREND_WINDOW, type Trend, type TrendGroup, type TrendUnit} from "@/lib/trend";
import {CheckTarget, MatchList} from "@/components/manage";
import {EXCEPTIONS_CHANGED} from "@/lib/exceptions";
import {Audit} from "@/screens/settings";

const TABS: [OperationsTab, string][] = [["projects", "프로젝트"], ["exceptions", "예외 관리"], ["trend", "평가 추이"], ["compare", "재평가 비교"], ["schedules", "주기 평가"], ["audit", "감사 이력"], ["exposure", "노출 후보"]];

/** What the open tab is for: the line under the title follows the tab. */
const TAB_NOTE: Record<OperationsTab, string> = {
  projects: "네임스페이스나 라벨로 볼 범위를 묶습니다.",
  exceptions: "요청된 예외를 승인하거나 철회합니다.",
  trend: "평가마다 남아 있던 공격 경로와 취약 점검을 나란히 봅니다.",
  compare: "두 평가의 경로, 설정 점검, 자산 변화를 비교합니다.",
  schedules: "자동 평가 동작 방식과 예정 시각을 확인합니다.",
  audit: "언제, 어디서 무엇을 했는지 남긴 기록입니다.",
  exposure: "외부로 열려 있을 수 있는 주소 후보입니다.",
};

function ErrorMessage({message}: {message: string}) {
  return message ? <p role="alert" className="workflow-error">{message}</p> : null;
}

const message = (error: unknown, fallback: string) => (error instanceof Error ? error.message : fallback);

function Projects() {
  const projects = useLoad(signal => api.projects(signal), []);
  const latest = useLoad(signal => latestSucceeded(signal), []);
  const assets = useLoad(signal => (latest.data ? api.assets(latest.data.id, signal) : Promise.resolve(null)), [latest.data?.id ?? ""]);
  const [name, setName] = useState("");
  const [namespaces, setNamespaces] = useState<string[]>([]);
  const [labelText, setLabelText] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [doomed, setDoomed] = useState<Project | null>(null);
  const nsOptions = useMemo(() => [...new Set((assets.data?.assets ?? []).filter(a => a.kind === "Namespace").map(a => a.name))].sort(), [assets.data]);

  async function create(event: FormEvent) {
    event.preventDefault();
    const labels: Record<string, string> = {};
    for (const pair of labelText.split(",").map(x => x.trim()).filter(Boolean)) {
      const split = pair.indexOf("=");
      if (split < 1) return setError("라벨은 key=value 형식으로 입력하세요.");
      labels[pair.slice(0, split).trim()] = pair.slice(split + 1).trim();
    }
    setBusy(true);
    setError("");
    try {
      await api.addProject({name: name.trim(), namespaces, labels});
      toast.success("프로젝트를 등록했습니다.");
      setName("");
      setNamespaces([]);
      setLabelText("");
      projects.reload();
    } catch (e) {
      setError(message(e, "등록하지 못했습니다."));
    } finally {
      setBusy(false);
    }
  }
  async function remove(id: string) {
    setBusy(true);
    setError("");
    try {
      await api.removeProject(id);
      toast.success("프로젝트를 삭제했습니다.");
      setDoomed(null);
      projects.reload();
    } catch (e) {
      setError(message(e, "삭제하지 못했습니다."));
      setDoomed(null);
    } finally {
      setBusy(false);
    }
  }
  const list = projects.data?.projects ?? [];
  return (
    <>
      <ErrorMessage message={error} />
      <div className="workflow-two-columns">
        <section className="panel workflow-pad">
          <h2>프로젝트 목록</h2>
          <ErrorNote error={projects.error}>프로젝트를 읽지 못했습니다.</ErrorNote>
          {list.map(p => (
            <div className="project-row" key={p.id}>
              <Layers size={20} />
              <div>
                <b>{p.name}</b>
                <p>{p.namespaces.join(", ") || "모든 네임스페이스 · 라벨 기준"}</p>
                {Object.keys(p.labels).length > 0 && <code>{Object.entries(p.labels).map(([k, v]) => `${k}=${v}`).join(", ")}</code>}
              </div>
              <button disabled={busy} onClick={() => setDoomed(p)}>삭제</button>
            </div>
          ))}
          {projects.data && !list.length && <p>등록된 프로젝트가 없습니다. 네임스페이스·라벨 범위를 지정해 프로젝트를 등록하세요.</p>}
        </section>
        <section className="panel workflow-pad">
          <h2>프로젝트 등록</h2>
          <form className="workflow-form project-create-form" onSubmit={create}>
            <label>프로젝트 이름<input required maxLength={100} value={name} onChange={e => setName(e.target.value)} /></label>
            <fieldset>
              <legend>네임스페이스</legend>
              {nsOptions.map(ns => (
                <label className="workflow-check" key={ns}>
                  <input type="checkbox" checked={namespaces.includes(ns)} onChange={e => setNamespaces(old => (e.target.checked ? [...old, ns] : old.filter(x => x !== ns)))} />{ns}
                </label>
              ))}
              {!nsOptions.length && <small>{latest.data === null ? "완료된 평가가 없어 네임스페이스 목록을 불러올 수 없습니다." : "불러오는 중…"}</small>}
            </fieldset>
            <label>라벨 선택 조건<input value={labelText} placeholder="app.kubernetes.io/part-of=payments" onChange={e => setLabelText(e.target.value)} /></label>
            <small>네임스페이스와 라벨을 함께 지정하면 두 조건을 모두 만족하는 자산을 포함합니다. 화면의 조회 범위이며 접근 권한을 대신하지 않습니다.</small>
            <button disabled={busy || !name.trim() || (!namespaces.length && !labelText.trim())} type="submit"><Plus size={15} />프로젝트 등록</button>
          </form>
        </section>
      </div>
      <Dialog open={!!doomed} onOpenChange={open => { if (!open && !busy) setDoomed(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>프로젝트를 삭제할까요?</DialogTitle>
            <DialogDescription>
              “{doomed?.name}” 프로젝트의 이름과 네임스페이스·라벨 범위를 삭제합니다. 평가 결과와 자산은 그대로 유지됩니다. 이 작업은 되돌릴 수 없으며, 다시 사용하려면 새로 등록해야 합니다.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDoomed(null)} disabled={busy}>취소</Button>
            <Button variant="destructive" onClick={() => { if (doomed) void remove(doomed.id); }} disabled={busy}><Trash2 /> 삭제</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function Exceptions() {
  const exceptions = useLoad(signal => api.exceptions(signal), []);
  const latest = useLoad(signal => latestSucceeded(signal), []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function decide(id: string, operation: "approve" | "revoke") {
    setBusy(true);
    setError("");
    try {
      await api.decideException(id, operation);
      toast.success(operation === "approve" ? "예외를 승인했습니다." : "예외를 철회했습니다.");
      exceptions.reload();
      window.dispatchEvent(new Event(EXCEPTIONS_CHANGED));
    } catch (e) {
      setError(message(e, "변경하지 못했습니다."));
    } finally {
      setBusy(false);
    }
  }
  const list = exceptions.data?.exceptions ?? [];
  return (
    <section className="panel workflow-pad">
      <h2>예외 승인과 만료</h2>
      <p className="workflow-note">경로 예외는 보안 그래프의 경로 상세에서 경로 전체 또는 개별 연결 단위로, 설정 점검 예외는 설정 점검 상세에서 취약 객체 단위 또는 점검 전체로 요청할 수 있습니다. 연결 조건이 있는 예외는 시작·경유 신원·대상이 모두 일치하는 연결에만 적용됩니다. 승인된 경로 예외는 경로에 수용 상태를 표시하고 OCSF·ASFF 내보내기에서 억제(Suppressed) 상태로 처리됩니다. 승인된 설정 점검 예외는 취약 객체에 수용 상태를 표시하고 양호율에서 빠지며, 점검 CSV의 예외 열에 남습니다. 만료일이 지나면 자동으로 효력을 잃고, 어느 예외도 판정 자체를 바꾸지 않습니다.</p>
      <ErrorMessage message={error} />
      <ErrorNote error={exceptions.error}>예외를 읽지 못했습니다.</ErrorNote>
      {list.map(x => {
        const [scenario, path] = x.path_key.split("/");
        const target = x.check
          ? (latest.data ? <a className="table-link mono" href={href({name: "checks", id: latest.data.id, filter: {}, check: x.check})}>{x.check}</a> : <span className="mono">{x.check}</span>)
          : (latest.data ? <a className="table-link mono" href={href({name: "path", id: latest.data.id, scenario, path, filter: {}})}>{x.path_key}</a> : <span className="mono">{x.path_key}</span>);
        return (
          <div className={`exception-row${x.check && !x.object ? " whole-check" : ""}`} key={x.id}>
            <div>
              <span className="kind-badge">{x.check ? "설정 점검" : "경로"}</span> <b>{x.label || x.check || x.path_key}</b> <span className={`workflow-badge ${x.effective_status === "APPROVED" ? "accepted" : ""}`}>{EXCEPTION_LABEL[x.effective_status] ?? x.effective_status}</span>
              <p>{target} · {x.reason}</p>
              {x.check ? <CheckTarget object={x.object} /> : <MatchList match={x.match} />}
              <small>요청 {dateTime(x.created_at)} · {x.decided_at ? `결정 ${dateTime(x.decided_at)} · ` : ""}만료 {dateTime(x.expires_at)}</small>
            </div>
            <div>
              {x.status === "PENDING" && <button disabled={busy} onClick={() => void decide(x.id, "approve")}>승인</button>}
              {x.status !== "REVOKED" && <button disabled={busy} onClick={() => void decide(x.id, "revoke")}>철회</button>}
            </div>
          </div>
        );
      })}
      {exceptions.data && !list.length && <p>등록된 예외가 없습니다.</p>}
    </section>
  );
}

function evaluationLabel(e: Evaluation): string {
  return `${dateTime(e.collected_at ?? e.finished_at)} · ${e.id}`;
}

const valueText = (v: string | null) => (v === null ? "없음" : isValue(v) ? VALUE_LABEL[v] : v);

/** Every evaluation back to start (null: all of them), newest first (the list comes in pages of 500). */
async function evaluationsSince(start: number | null, signal: AbortSignal): Promise<Evaluation[]> {
  const out: Evaluation[] = [];
  let before: string | undefined;
  for (;;) {
    const page = (await api.evaluations({limit: 500, before}, signal)).evaluations;
    out.push(...page);
    const last = page[page.length - 1];
    if (page.length < 500 || !last || (start !== null && evaluatedAt(last) < start)) return out;
    before = last.id;
  }
}

const clusterLabel = (c: string) => (c ? `클러스터 ${c}` : "클러스터 정보 없음");
const count = (v: number | undefined) => (v === undefined ? "—" : v.toLocaleString());
const signed = (v: number | undefined) => (v === undefined ? "—" : v > 0 ? `+${v.toLocaleString()}` : v.toLocaleString());

/**
 * The evaluation trend: per evaluation (or the last of a day or week), the TRUE paths by severity or
 * the failing checks by severity as grouped bars, the same numbers and reference rows in a table.
 * A bar opens nothing on its own: one click marks it, two marked open the comparison of the two.
 */
function Trend() {
  const [range, setRange] = useState<DayRange>(() => lastDays(30));
  const {start, end} = rangeBounds(range);
  const [unit, setUnit] = useState<TrendUnit>("each");
  const [group, setGroup] = useState<TrendGroup>("paths");
  const [cluster, setCluster] = useState<string | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  // the first column in the dragged window
  const [first, setFirst] = useState(0);
  const list = useLoad(signal => evaluationsSince(start, signal), [start]);
  const clusters = useMemo(() => trendClusters(list.data ?? []), [list.data]);
  const shown = cluster !== null && clusters.includes(cluster) ? cluster : clusters[0] ?? "";
  const trend = useMemo(() => buildTrend(list.data ?? [], {group, unit, start, end, cluster: shown}), [list.data, group, unit, start, end, shown]);
  const total = trend.columns.length;
  const windowed = total > TREND_WINDOW;
  // the columns in sight: 처음 → 끝 reads them
  const view = trendWindow(trend, windowed ? Math.min(total, first + TREND_WINDOW) : undefined);
  const pickedAt = trend.columns.map((c, i) => (picked.includes(c.id) ? i : -1)).filter(i => i >= 0);
  const pick = (i: number) => {
    const id = trend.columns[i].id;
    setPicked(p => (p.includes(id) ? p.filter(x => x !== id) : [...p, id].slice(-2)));
  };
  const pair = trend.columns.filter(c => picked.includes(c.id)).sort((a, b) => a.at - b.at);
  const noRecord = total > 0 && trend.bars.every(b => b.values.every(v => v === undefined));
  const what = group === "paths" ? "성립 경로를 위험도별로" : "취약 점검을 심각도별로";
  return (
    <section className="panel workflow-pad ks-trend-panel">
      <div className="workflow-toolbar ks-trend-toolbar">
        <div className="ks-trend-groups" role="group" aria-label="지표">
          {TREND_GROUPS.map(g => <button key={g.value} aria-pressed={group === g.value} onClick={() => setGroup(g.value)}>{g.label}</button>)}
        </div>
        {total > 0 && <button className="ex-button ks-round-button" title="기간 안 모든 평가의 수치를 CSV로 내려받습니다" onClick={() => download(`kubeseek-trend-${group}-${unit}.csv`, "\ufeff" + trendCSV(trend), "text/csv;charset=utf-8")}><Download size={14} />CSV</button>}
        <span className="ks-trend-spacer" />
        <DayRangePicker value={range} onChange={r => { setRange(r); setPicked([]); }} label="추이 기간" />
        <FieldSelect label="막대 단위" value={unit} onChange={v => { setUnit(v as TrendUnit); setPicked([]); }} options={TREND_UNITS} />
        {clusters.length > 1 && <FieldSelect label="클러스터" value={shown} onChange={v => { setCluster(v); setPicked([]); }} options={clusters.map(c => ({value: c, label: clusterLabel(c)}))} />}
      </div>
      <ErrorNote error={list.error}>평가 목록을 읽지 못했습니다.</ErrorNote>
      {list.loading && !list.data && <Loading />}
      {list.data && !total && <p className="panel-note">이 기간에 성공한 평가가 없습니다.</p>}
      {total > 0 && (
        <>
          <p className="workflow-note">
            {what} 셉니다. 막대의 합이 그 평가에 남아 있던 {group === "paths" ? "성립 경로" : "취약 점검"} 수입니다.
            {unit !== "each" && " 기간마다 마지막 평가의 값입니다(더하지 않음)."}
            {" "}기록이 없는 평가는 막대 없이 표에 “—”로 둡니다. 노드 인프라 쪽 경로·점검도 셉니다.
          </p>
          <div className="ks-trend-pick">
            {pair.length === 2
              ? <>
                  <span>{pair[0].label} → {pair[1].label}</span>
                  <a className="ex-button" href={href({name: "operations", tab: "compare", base: pair[0].id, head: pair[1].id})}>이 두 평가 비교</a>
                  <a className="ex-button" href={href({name: "record", id: pair[1].id})}>{pair[1].label} 평가 보기</a>
                </>
              : pair.length === 1
                ? <>
                    <span>{pair[0].label} 선택됨 · 하나 더 고르면 비교할 수 있습니다</span>
                    <a className="ex-button" href={href({name: "record", id: pair[0].id})}>이 평가 보기</a>
                  </>
                : <span>막대를 누르면 그 평가를 고릅니다. 두 개를 고르면 재평가 비교로 넘길 수 있습니다.</span>}
            {windowed && !noRecord && (
              <span className="ks-trend-pager">
                {view.trend.columns[0].label} ~ {view.trend.columns[view.trend.columns.length - 1].label} · 전체 {total}개 중 {view.start + 1}~{view.end} · 옆으로 끌어 넘깁니다
              </span>
            )}
          </div>
          {noRecord
            ? <>
                <p className="panel-note">{group === "paths" ? "이 평가들에는 위험도 기록이 없습니다. 조치 추천 없이 끝난 평가입니다." : "이 평가들에는 설정 점검 기록이 없습니다."}</p>
                <div className="workflow-table-scroll"><TrendTable trend={trend} sight={trend} picked={picked} /></div>
              </>
            : <GroupedBars columns={trend.columns} series={trend.bars.map(b => ({name: b.label, color: b.color!, values: b.values}))} picked={pickedAt} onPick={pick}
                visible={TREND_WINDOW} onView={setFirst}
                gutter={TREND_GUTTER} below={layout => <TrendTable trend={trend} sight={view.trend} picked={picked} layout={layout} />} />}
        </>
      )}
    </section>
  );
}

/** The chart's room left of the bars (the table's 지표 column) and right of them (처음 → 끝). */
const TREND_GUTTER = {left: 150, right: 96};

/**
 * The trend's numbers: the bar rows, then the reference rows. Given the chart's layout, its columns
 * take the bar groups' widths so each number sits under its group, and the first and last columns
 * stay put while the rest are dragged. sight: the columns in view, which 처음 → 끝 reads.
 */
function TrendTable({trend, sight, picked, layout}: {trend: Trend; sight: Trend; picked: string[]; layout?: {width: number; left: number; right: number; slot: number}}) {
  const at = (id: string) => (picked.includes(id) ? "picked" : undefined);
  return (
    <table className={layout ? "workflow-table ks-trend-table aligned" : "workflow-table ks-trend-table"} aria-label="평가 추이 수치" style={layout ? {width: layout.width} : undefined}>
      {layout && <colgroup><col style={{width: layout.left}} />{trend.columns.map(c => <col key={c.id} style={{width: layout.slot}} />)}<col style={{width: layout.right}} /></colgroup>}
      <thead>
        <tr><th>지표</th>{trend.columns.map(c => <th key={c.id} title={c.title} className={at(c.id)}>{c.label.split(" ").map((part, i) => <span key={i} className="ks-trend-head">{part}</span>)}</th>)}<th>처음 → 끝</th></tr>
      </thead>
      <tbody>
        {trend.bars.map((r, n) => (
          <tr key={r.key}>
            <td><i className="ks-trend-swatch" style={{background: r.color}} />{r.label}</td>
            {r.values.map((v, i) => <td key={i} className={at(trend.columns[i].id)}>{count(v)}</td>)}
            <td><b>{signed(trendChange(sight.bars[n].values))}</b></td>
          </tr>
        ))}
        {trend.notes.map((r, n) => (
          <tr key={r.key} className={n === 0 ? "ks-trend-note first" : "ks-trend-note"}>
            <td>{r.label}</td>
            {r.values.map((v, i) => <td key={i} className={at(trend.columns[i].id)}>{count(v)}</td>)}
            <td>{signed(trendChange(sight.notes[n].values))}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
function Compare({initialBase, initialHead}: {initialBase?: string; initialHead?: string}) {
  const evaluations = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const succeeded = useMemo(() => evaluations.data?.evaluations.filter(e => e.state === "SUCCEEDED") ?? [], [evaluations.data]);
  const [base, setBase] = useState(initialBase ?? "");
  const [head, setHead] = useState(initialHead ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<Comparison | null>(null);
  useEffect(() => {
    if (succeeded.length >= 2 && !base && !head) {
      setHead(succeeded[0].id);
      setBase(succeeded[1].id);
    }
  }, [succeeded, base, head]);
  // opened from the trend with two evaluations: compare them at once
  useEffect(() => {
    if (initialBase && initialHead && initialBase !== initialHead) void compare();
  }, []);
  async function compare() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.comparison(base, head));
    } catch (e) {
      setError(message(e, "비교하지 못했습니다."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel workflow-pad">
      <h2>조치 전후 재평가 비교</h2>
      <div className="workflow-toolbar">
        <FieldSelect label="비교 이전 평가" value={base} onChange={setBase} placeholder="이전 평가 선택"
          options={succeeded.map(e => ({value: e.id, label: evaluationLabel(e)}))} />
        <ChevronRight size={16} />
        <FieldSelect label="비교 이후 평가" value={head} onChange={setHead} placeholder="이후 평가 선택"
          options={succeeded.map(e => ({value: e.id, label: evaluationLabel(e)}))} />
        <button disabled={busy || !base || !head || base === head} onClick={() => void compare()}>비교하기</button>
      </div>
      <p className="workflow-note">성공한 두 평가를 경로 키(시나리오/경로) 기준으로 비교합니다. 판정이 성립(TRUE)에서 불성립(FALSE)으로 바뀐 경우만 “해소”로 집계하며, 판단 불가로 변경되거나 범위 밖인 경로는 해소로 보지 않습니다.</p>
      <ErrorMessage message={error} />
      <ErrorNote error={evaluations.error}>평가 목록을 읽지 못했습니다.</ErrorNote>
      {succeeded.length < 2 && evaluations.data && <p>비교하려면 성공한 평가가 두 개 이상 있어야 합니다.</p>}
      {result && (
        <>
          <CompareWarnings warnings={result.warnings} />
          <div className="workflow-stats">
            {Object.entries(result.counts).filter(([, n]) => n > 0).map(([state, n]) => <div key={state}><b>{n}</b><span>{CHANGE_LABEL[state] ?? state}</span></div>)}
          </div>
          <div className="workflow-table-scroll">
            <table className="workflow-table" aria-label="평가 비교 경로 목록">
              <thead><tr><th>경로</th><th>이전</th><th>이후</th><th>변화</th><th>변경된 객체</th></tr></thead>
              <tbody>
                {result.paths.map(r => (
                  <tr key={r.key}>
                    <td>{result.head.id && r.head !== null ? <a className="table-link" href={href({name: "path", id: result.head.id, scenario: r.scenario, path: r.path, filter: {}})}>{r.name ?? r.key}</a> : <b>{r.name ?? r.key}</b>}<small className="mono">{r.key}</small></td>
                    <td>{valueText(r.base)}</td>
                    <td>{valueText(r.head)}</td>
                    <td>{CHANGE_LABEL[r.change] ?? r.change}{r.connections_changed ? <small>연결 변경</small> : null}</td>
                    <td>{r.changed_objects?.length ? r.changed_objects.slice(0, 5).map((o, i) => <small key={i}>{ASSET_CHANGE_LABEL[o.change] ?? o.change} · {o.kind} {o.namespace ? `${o.namespace}/` : ""}{o.name}</small>) : "—"}{(r.changed_objects?.length ?? 0) > 5 && <small>외 {r.changed_objects!.length - 5}개</small>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!result.paths.length && <p>판정이 바뀐 경로가 없습니다.</p>}
          <CheckChanges result={result} />
          <h3>자산 변화</h3>
          <div className="workflow-stats">
            {Object.entries(result.assets.counts).map(([change, n]) => <div key={change}><b>{n}</b><span>{ASSET_CHANGE_LABEL[change] ?? change}</span></div>)}
          </div>
          {result.assets.changes.length > 0 && (
            <div className="workflow-table-scroll">
              <table className="workflow-table" aria-label="자산 변화">
                <thead><tr><th>변화</th><th>자산</th><th>변경된 필드</th></tr></thead>
                <tbody>
                  {result.assets.changes.slice(0, 100).map((c, i) => (
                    <tr key={i}>
                      <td>{ASSET_CHANGE_LABEL[c.change] ?? c.change}</td>
                      <td><b>{c.name}</b><small>{c.kind} · {c.namespace || "클러스터 범위"}</small></td>
                      <td className="mono">{c.fields?.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {result.assets.changes.length > 100 && <p className="panel-note">처음 100개만 보입니다. 전체는 비교 JSON에 있습니다.</p>}
          <button className="ex-button" onClick={() => download(`kubeseek-comparison-${result.base.id}-${result.head.id}.json`, JSON.stringify(result, null, 2))}><Download size={14} />비교 JSON</button>
        </>
      )}
    </section>
  );
}

/** Posture check × object changes: engine results only, exceptions left out. */
function CheckChanges({result}: {result: Comparison}) {
  const c = result.checks;
  if (!c) return null;
  const rows = CHECK_CHANGES.flatMap(k => c[k].map(x => ({...x, change: k})));
  const resultText = (v?: string) => (v ? RESULT_LABEL[v as keyof typeof RESULT_LABEL] ?? v : "없음");
  return (
    <>
      <h3>설정 점검 변화</h3>
      <p className="workflow-note">점검 × 객체 단위로 엔진 판정이 바뀐 것만 보입니다. 위험 수용 예외는 비교에 넣지 않습니다.</p>
      <div className="workflow-stats">
        {CHECK_CHANGES.map(k => <div key={k}><b>{c.counts[k] ?? 0}</b><span>{CHECK_CHANGE_LABEL[k]}</span></div>)}
      </div>
      {rows.length > 0 ? (
        <div className="workflow-table-scroll">
          <table className="workflow-table" aria-label="설정 점검 변화">
            <thead><tr><th>변화</th><th>점검</th><th>객체</th><th>이전</th><th>이후</th></tr></thead>
            <tbody>
              {rows.slice(0, 200).map((x, i) => (
                <tr key={i}>
                  <td>{CHECK_CHANGE_LABEL[x.change]}</td>
                  <td>{result.head.id ? <a className="table-link" href={href({name: "checks", id: result.head.id, filter: {}, check: x.check})}>{pick(c.titles[x.check]) || x.check}</a> : <b>{pick(c.titles[x.check]) || x.check}</b>}<small className="mono">{x.check}</small></td>
                  <td>{x.name ? <><b>{x.name}</b><small>{x.kind} · {x.namespace || "클러스터 범위"}</small></> : "—"}</td>
                  <td>{resultText(x.old)}</td>
                  <td>{resultText(x.new)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p>판정이 바뀐 점검이 없습니다.</p>}
      {rows.length > 200 && <p className="panel-note">처음 200개만 보입니다. 전체는 비교 JSON에 있습니다.</p>}
    </>
  );
}

function Schedules() {
  const settings = useLoad(signal => api.settings(signal), []);
  const status = useLoad(signal => api.status(signal), []);
  const s = settings.data;
  return (
    <div className="workflow-two-columns">
      <section className="panel workflow-pad">
        <h2>자동 평가</h2>
        <ErrorNote error={settings.error}>설정을 읽지 못했습니다.</ErrorNote>
        {!s ? <Loading /> : (
          <div className="project-row">
            <Clock size={20} />
            <div>
              <b>{s.auto ? "변경 관측 시 자동 평가" : "자동 평가 꺼짐"}</b>
              <p>안정화 대기 시간 {s.quiet_period_seconds}초 · 최소 간격 {s.min_interval_seconds}초</p>
              <small>다음 자동 평가 {status.data?.next_automatic ? dateTime(status.data.next_automatic) : "예정 없음"} · 미반영 변경 {status.data?.pending_changes ?? "—"}건</small>
            </div>
            <a className="ex-button" href={href({name: "settings"})}><Settings2 size={14} />설정에서 바꾸기</a>
          </div>
        )}
      </section>
      <section className="panel workflow-pad">
        <h2>주기 점검과의 차이</h2>
        <p>고정 주기(N분마다 스캔) 대신, 변경이 관측되면 안정화 대기 시간 후 최소 간격을 유지하며 자동으로 평가합니다. 변경이 없으면 같은 결과를 다시 계산하지 않습니다.</p>
        <p>저장된 평가 결과는 평가 기록 화면에서 삭제할 수 있습니다. 이미 실행 중인 평가가 있으면 새 평가는 완료 후로 미뤄집니다.</p>
      </section>
    </div>
  );
}

type Endpoint = Record<string, unknown> & {
  endpoint_kind?: string;
  address_type?: string;
  address?: {state?: string; value?: string};
  hostname?: {state?: string; value?: string};
  node_uid?: string;
  service_uid?: string;
};

const COLLECTION_WORD: Record<string, string> = {complete: "완료", partial: "일부", unknown: "알 수 없음", not_collected: "수집 안 함"};
const collectionWord = (v?: string) => (v ? COLLECTION_WORD[v.toLowerCase()] ?? v : "—");

function Exposure() {
  const latest = useLoad(signal => latestSucceeded(signal), []);
  const assets = useLoad(signal => (latest.data ? api.assets(latest.data.id, signal) : Promise.resolve(null)), [latest.data?.id ?? ""]);
  const raw = assets.data?.external_endpoints as unknown as {collection?: {status?: string; coverage?: string}; items?: Endpoint[]} | null | undefined;
  const byUid = new Map((assets.data?.assets ?? []).map(a => [a.uid, a]));
  const items = raw?.items ?? [];
  return (
    <section className="panel workflow-pad">
      <h2>외부 노출 구성 후보</h2>
      <p>수집기가 노드와 Service 객체에서 기록한 외부 주소 후보(network.external_endpoints)입니다. 내부 전용 주소·방화벽·인그레스 컨트롤러와 실제 도달성은 별도로 확인해야 합니다.</p>
      <ErrorNote error={latest.error ?? assets.error}>자료를 읽지 못했습니다.</ErrorNote>
      {latest.data === null ? <p>완료된 평가가 없습니다.</p> : !assets.data ? <Loading /> : !raw ? <p>이 평가의 스냅샷에는 외부 노출 자료(network.external_endpoints)가 없습니다.</p> : (
        <>
          <p className="ks-muted exposure-status">수집 상태 {collectionWord(raw.collection?.status)} · 범위 {collectionWord(raw.collection?.coverage)} · 후보 {items.length}개 (평가 {assets.data.evaluation})</p>
          {items.map((x, i) => {
            const owner = byUid.get(x.node_uid ?? x.service_uid ?? "");
            const value = x.address?.value ?? x.hostname?.value;
            return (
              <details key={i}>
                <summary>{x.endpoint_kind ?? "ENDPOINT"} · {value ?? "값 없음"}{x.address_type ? ` (${x.address_type})` : ""}{owner ? ` · ${owner.kind} ${owner.namespace ? owner.namespace + "/" : ""}${owner.name}` : ""}</summary>
                <pre>{JSON.stringify(x, null, 2)}</pre>
              </details>
            );
          })}
          {!items.length && <p>후보가 없습니다.</p>}
        </>
      )}
    </section>
  );
}

export function OperationsView({tab, base, head}: {tab?: OperationsTab; base?: string; head?: string}) {
  const current = tab ?? "projects";
  return (
    <div className="workflow-page">
      <PageIntro title="프로젝트 · 운영">{TAB_NOTE[current]}</PageIntro>
      <div className="workflow-tabs">
        {TABS.map(([id, title]) => <button key={id} aria-pressed={current === id} onClick={() => { window.location.hash = href({name: "operations", tab: id}); }}>{title}</button>)}
      </div>
      {current === "projects" && <Projects />}
      {current === "exceptions" && <Exceptions />}
      {current === "trend" && <Trend />}
      {current === "compare" && <Compare initialBase={base} initialHead={head} />}
      {current === "schedules" && <Schedules />}
      {current === "audit" && <Audit version={0} />}
      {current === "exposure" && <Exposure />}
    </div>
  );
}
