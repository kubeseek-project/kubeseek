import {useState} from "react";
import {ChevronDown, Download, ExternalLink, FileDown, GitBranch, RotateCcw, Trash2, Wrench, X} from "lucide-react";
import {toast} from "sonner";
import {DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger} from "@/components/ui/dropdown-menu";
import {api, type AsffTarget, type Evaluation, type ExportFormat, type FileName} from "@/api";
import {downloadedMessage, fetchDownload} from "@/lib/assets";
import {usePrefs} from "@/lib/prefs";
import {useLoad} from "@/lib/use-load";
import {AsffDialog, asffTrimmed, EMPTY_ASFF} from "@/components/asff";
import {recordExport} from "@/screens/assets";
import {dateTime, duration, finished, STATE_LABEL, TRIGGER_LABEL} from "@/lib/format";
import {href} from "@/lib/route";
import {ErrorNote, Loading, PageIntro, RunProgress, StateBadge, SummaryBar, useLive} from "@/components/common";
import {ReportMenu} from "@/components/report-menu";
import {cancelEvaluation, DeleteDialog} from "@/screens/evaluations";

const RESULT_FILES: {name: FileName; label: string}[] = [
  {name: "report.json", label: "보고서 JSON"},
  {name: "report.json.summary.txt", label: "요약 텍스트"},
  {name: "digest.json", label: "경로 요약 (digest)"},
  {name: "connections.json", label: "연결 목록"},
  {name: "action-recommendations.json", label: "조치 추천 JSON"},
  {name: "runner.json", label: "실행 정보"},
];

/** The standard-format exports the reports screen offers, for one evaluation: paths always, checks when it has them. */
const STANDARD_EXPORTS: {format: ExportFormat; label: string; hint: string}[] = [
  {format: "ocsf", label: "OCSF", hint: "성립 경로 JSON"},
  {format: "asff", label: "ASFF", hint: "AWS Security Hub"},
  {format: "checks-ocsf", label: "OCSF", hint: "점검 × 객체 JSON"},
  {format: "checks-asff", label: "ASFF", hint: "AWS Security Hub"},
];

/** The result files of one evaluation in one menu; the recommendations file only when the run made one. */
function ResultFiles({e}: {e: Evaluation}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button type="button" className="ex-button ks-round-button"><FileDown size={15} /> 결과 파일<ChevronDown size={14} className="opacity-60" /></button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="ks-report-menu">
        {RESULT_FILES.filter(f => f.name !== "action-recommendations.json" || e.summary?.recommendations).map(f => (
          <DropdownMenuItem key={f.name} asChild>
            <a href={api.fileURL(e.id, f.name)} download><Download />{f.label}<span className="ks-menu-hint mono">{f.name}</span></a>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** OCSF and ASFF downloads of one evaluation; ASFF asks for its Security Hub values, kept only while the screen is open. */
function StandardExports({e}: {e: Evaluation}) {
  const [prefs] = usePrefs();
  const [asff, setAsff] = useState<AsffTarget>(EMPTY_ASFF);
  const [asking, setAsking] = useState<ExportFormat | null>(null);
  const [busy, setBusy] = useState<ExportFormat | null>(null);
  async function save(format: ExportFormat) {
    const name = `kubeseek-${e.id}-${format}.json`;
    setBusy(format);
    try {
      // the checks exports follow the default chosen in settings for the node infrastructure objects
      const saved = await fetchDownload(api.exportURL(e.id, format, format.endsWith("asff") ? asffTrimmed(asff) : undefined, format.startsWith("checks") && !prefs.exportInfra), name);
      recordExport(saved, format.endsWith("asff") ? "JSON_ASFF" : "JSON_OCSF");
      toast.success(downloadedMessage(saved));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "내려받지 못했습니다.");
    } finally {
      setBusy(null);
    }
  }
  const item = (format: ExportFormat) => {
    const x = STANDARD_EXPORTS.find(s => s.format === format)!;
    return (
      <DropdownMenuItem onSelect={() => { if (format.endsWith("asff")) setAsking(format); else void save(format); }}>
        {x.label}<span className="ks-menu-hint">{x.hint}</span>
      </DropdownMenuItem>
    );
  };
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild disabled={!!busy}>
          <button type="button" className="ex-button ks-round-button"><FileDown size={15} /> 표준 형식 내보내기<ChevronDown size={14} className="opacity-60" /></button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="ks-report-menu">
          <DropdownMenuLabel>경로</DropdownMenuLabel>
          {item("ocsf")}
          {item("asff")}
          {e.summary?.checks && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuLabel>설정 점검</DropdownMenuLabel>
              {item("checks-ocsf")}
              {item("checks-asff")}
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <AsffDialog
        open={!!asking} checks={asking === "checks-asff"} value={asff} onChange={setAsff}
        onCancel={() => setAsking(null)}
        onSubmit={() => { const format = asking; setAsking(null); if (format) void save(format); }}
      />
    </>
  );
}

/** An evaluation's facts, result files and sealed input; summary off where the page shows the counts itself. */
export function RunDetails({e, summary = true}: {e: Evaluation; summary?: boolean}) {
  return (
    <div className="run-details">
      <div className="settings-grid">
        <div><span>상태</span><strong><StateBadge evaluation={e} /></strong></div>
        <div><span>방식</span><strong>{TRIGGER_LABEL[e.trigger] ?? e.trigger}</strong></div>
        <div><span>걸린 시간</span><strong>{duration(e.started_at, e.finished_at)}</strong></div>
        <div><span>시작</span><strong>{dateTime(e.started_at ?? e.created_at)}</strong></div>
        <div><span>종료</span><strong>{dateTime(e.finished_at)}</strong></div>
        <div><span>입력 수집 시각</span><strong>{dateTime(e.collected_at)}</strong></div>
      </div>
      {summary && e.summary && <div className="ks-block"><SummaryBar summary={e.summary} /></div>}
      {e.error && <div className="ks-error">{e.error}</div>}
      {(e.warnings ?? []).length > 0 && (
        // many warnings scroll in their own box instead of pushing the files down
        <div className="run-warnings" role="region" aria-label={`경고 ${e.warnings!.length}개`} tabIndex={0}>
          {e.warnings!.map((w, i) => <div key={i} className="ks-note">{w}</div>)}
        </div>
      )}
      {e.state === "SUCCEEDED" && (
        <div className="settings-actions">
          <a className="ex-button ks-round-button" href={api.fileURL(e.id, "report.html")} target="_blank" rel="noopener noreferrer"><ExternalLink size={15} /> HTML 보고서</a>
          <ResultFiles e={e} />
          <StandardExports e={e} />
        </div>
      )}
      <p className="panel-footnote">
        봉인된 입력(<a href={api.fileURL(e.id, "snapshot.json")} download>snapshot.json</a>
        {e.supplement_sha256 && <>, <a href={api.fileURL(e.id, "supplement.json")} download>supplement.json</a></>})은 서버가 스냅샷 다운로드를 허용한 경우에만 받을 수 있습니다.
      </p>
      <dl className="ks-kv ks-hashes">
        <dt>cluster</dt><dd className="mono">{e.cluster_id ?? "—"}</dd>
        <dt>snapshot</dt><dd className="mono">{e.snapshot_sha256 ?? "—"}</dd>
        <dt>supplement</dt><dd className="mono">{e.supplement_sha256 ?? "없음"}</dd>
        <dt>report</dt><dd className="mono">{e.report_sha256 ?? "—"}</dd>
      </dl>
    </div>
  );
}

function statusLine(e: Evaluation): string {
  switch (e.state) {
    case "QUEUED": case "RUNNING": return "진행 상황은 2초마다 갱신됩니다.";
    case "SUCCEEDED": return `${dateTime(e.finished_at)}에 완료 · ${duration(e.started_at, e.finished_at)} 걸림`;
    case "FAILED": return `${dateTime(e.finished_at)}에 실패했습니다.`;
    case "CANCELED": return `${dateTime(e.finished_at)}에 취소되었습니다.`;
  }
}

/** The figures of a finished evaluation: 성립 first, as a link into its security graph. */
function Figures({e}: {e: Evaluation}) {
  const s = e.summary;
  if (!s) return null;
  const graph = (value?: string) => href({name: "evaluation", id: e.id, filter: {value}});
  return (
    <dl className="record-figures">
      <div className="lead"><dt>성립 경로</dt><dd><a href={graph("TRUE")}>{s.paths.TRUE}</a></dd></div>
      <div><dt>판단 불가</dt><dd><a href={graph("UNKNOWN")}>{s.paths.UNKNOWN}</a></dd></div>
      <div><dt>불성립</dt><dd>{s.paths.FALSE}</dd></div>
      <div><dt>시나리오</dt><dd>{s.scenarios}</dd></div>
      {s.assets != null && <div><dt>자산</dt><dd>{s.assets}</dd></div>}
      <div><dt>조치 추천</dt><dd className="word">{s.recommendations ? "있음" : "없음"}</dd></div>
    </dl>
  );
}

/** One evaluation's run record, whatever its state; a running one updates in place until it ends. */
export function RecordView({id}: {id: string}) {
  const [poll, setPoll] = useState(2000);
  const ev = useLoad(async signal => {
    const e = await api.evaluation(id, signal);
    setPoll(finished(e.state) ? 0 : 2000);
    return e;
  }, [id], poll);
  const [deleting, setDeleting] = useState<Evaluation | null>(null);
  const e = useLive(ev.data);
  const ok = e?.state === "SUCCEEDED";

  return (
    <>
      <PageIntro
        title="평가 기록"
        actions={(
          <>
            {ok && <a className="ex-button" href={href({name: "evaluation", id, filter: {}})}><GitBranch size={15} />보안 그래프</a>}
            {ok && e.summary?.recommendations && <a className="ex-button" href={href({name: "recommendations", id})}><Wrench size={15} />조치 추천</a>}
            {ok && <ReportMenu evaluation={e} />}
            {e && !finished(e.state) && <button className="ex-button" onClick={async () => { if (await cancelEvaluation(id)) ev.reload(); }}><X size={15} />취소</button>}
            {e && finished(e.state) && <button className="ex-button" onClick={() => setDeleting(e)}><Trash2 size={15} />삭제</button>}
            <button className="ex-button" onClick={ev.reload}><RotateCcw size={15} />새로고침</button>
          </>
        )}
      >
        평가 <span className="mono">{id}</span>{e && <> · {statusLine(e)}</>}
      </PageIntro>
      <ErrorNote error={ev.error}>평가를 읽지 못했습니다.</ErrorNote>
      {!e ? (ev.loading && <Loading />) : (
        <>
          <section className="panel">
            <div className="panel-heading"><h2>{STATE_LABEL[e.state]}</h2></div>
            <div className="record-status">
              {(ok || !finished(e.state)) && <RunProgress evaluation={e} label={ok ? undefined : "실행 중"} />}
              {e.state === "FAILED" && <div className="ks-error">평가가 실패했습니다{e.error ? `: ${e.error}` : "."}</div>}
              {e.state === "CANCELED" && <p className="ks-muted">취소된 평가이므로 경로 결과가 없습니다.</p>}
              <Figures e={e} />
            </div>
          </section>
          <section className="panel">
            <div className="panel-heading"><h2>평가 정보</h2></div>
            <RunDetails e={e} summary={false} />
          </section>
        </>
      )}
      <DeleteDialog target={deleting} onClose={() => setDeleting(null)} onDeleted={() => { window.location.hash = href({name: "evaluations"}); }} />
    </>
  );
}
