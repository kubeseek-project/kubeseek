import {useState} from "react";
import {ExternalLink, FileDown, GitBranch, RotateCcw, Trash2, Wrench, X} from "lucide-react";
import {api, type Evaluation, type FileName} from "@/api";
import {useLoad} from "@/lib/use-load";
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
          <a className="ex-button" href={api.fileURL(e.id, "report.html")} target="_blank" rel="noopener noreferrer"><ExternalLink size={15} /> HTML 보고서</a>
          {RESULT_FILES.filter(f => f.name !== "action-recommendations.json" || e.summary?.recommendations).map(f => (
            <a key={f.name} className="ex-button" href={api.fileURL(e.id, f.name)} download><FileDown size={15} /> {f.label}</a>
          ))}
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
