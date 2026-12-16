import {useEffect, useState} from "react";
import {Play, Trash2, X} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle} from "@/components/ui/dialog";
import {Table, TableBody, TableCell, TableHead, TableHeader, TableRow} from "@/components/ui/table";
import {api, type Evaluation} from "@/api";
import {useLoad} from "@/lib/use-load";
import {dateTime, duration, finished, TRIGGER_LABEL} from "@/lib/format";
import {href} from "@/lib/route";
import {Counts, DayRangePicker, ErrorNote, Loading, NoData, PageIntro, Panel, RunProgress, StateBadge, useRunning} from "@/components/common";
import {usePrefs} from "@/lib/prefs";
import {evaluatedAt, evaluationTime, periodRange, rangeBounds, type DayRange} from "@/lib/period";
import {startEvaluation} from "@/screens/overview";
import {ReportButtons} from "@/components/report-menu";

const PAGE = 30;

export async function cancelEvaluation(id: string): Promise<boolean> {
  try {
    await api.cancel(id);
    toast.success("평가를 취소하는 중입니다.");
    return true;
  } catch (error) {
    toast.error(error instanceof Error ? error.message : "취소하지 못했습니다.");
    return false;
  }
}

/** Asks before deleting a finished evaluation and its files. */
export function DeleteDialog({target, onClose, onDeleted}: {target: Evaluation | null; onClose: () => void; onDeleted: (id: string) => void}) {
  const [busy, setBusy] = useState(false);
  async function remove() {
    if (!target) return;
    setBusy(true);
    try {
      await api.remove(target.id);
      toast.success("평가를 삭제했습니다.");
      onDeleted(target.id);
      onClose();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "삭제하지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={!!target} onOpenChange={open => { if (!open) onClose(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>평가를 삭제할까요?</DialogTitle>
          <DialogDescription>
            <span className="mono">{target?.id}</span>의 보고서, 경로 결과, 조치 추천, 봉인된 입력 파일을 서버에서 삭제합니다. 이 작업은 되돌릴 수 없으며, 감사 기록에 삭제 이력이 남습니다.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>취소</Button>
          <Button variant="destructive" onClick={remove} disabled={busy}><Trash2 /> 삭제</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function EvaluationTable({evaluations, onCancel, onDelete}: {evaluations: Evaluation[]; onCancel?: (e: Evaluation) => void; onDelete?: (e: Evaluation) => void}) {
  const actions = !!(onCancel || onDelete);
  const {evaluation: live} = useRunning();
  const shown = evaluations.map(e => (live && live.id === e.id && !finished(e.state) ? live : e));
  return (
    <Table aria-label="평가 목록">
      <TableHeader>
        <TableRow>
          <TableHead>평가</TableHead>
          <TableHead>상태</TableHead>
          <TableHead>방식</TableHead>
          <TableHead title="목록은 이 시각 순서입니다. 서버가 돌린 평가는 엔진이 돈 시각, 가져온 평가는 수집 시각입니다.">평가 시각</TableHead>
          <TableHead>수집</TableHead>
          <TableHead>걸린 시간</TableHead>
          <TableHead>경로 (성립·판단 불가)</TableHead>
          <TableHead>설정 점검 취약</TableHead>
          {actions && <TableHead className="text-right">작업</TableHead>}
        </TableRow>
      </TableHeader>
      <TableBody>
        {shown.map(e => (
          <TableRow key={e.id}>
            <TableCell><a className="table-link mono" href={href({name: "record", id: e.id})}>{e.id}</a></TableCell>
            <TableCell>{finished(e.state) ? <StateBadge evaluation={e} /> : <div className="ks-run-cell"><RunProgress evaluation={e} label="실행 중" /></div>}</TableCell>
            <TableCell>{TRIGGER_LABEL[e.trigger] ?? e.trigger}</TableCell>
            <TableCell className="whitespace-nowrap" title={e.trigger === "IMPORT" ? `가져온 평가: 수집 시각 기준 · 가져온 시각 ${dateTime(e.created_at)}` : undefined}>{dateTime(evaluationTime(e))}</TableCell>
            <TableCell className="whitespace-nowrap">{e.collected_at ? dateTime(e.collected_at) : <span className="ks-muted">—</span>}</TableCell>
            <TableCell>{duration(e.started_at, e.finished_at)}</TableCell>
            <TableCell><Counts summary={e.summary} /></TableCell>
            <TableCell>{e.summary?.checks
              ? <a className="table-link" href={href({name: "checks", id: e.id, filter: {result: "FAIL"}})}>{e.summary.checks.checks.fail}개{e.summary.checks.linked > 0 && <small className="ks-muted"> · 경로 있음 {e.summary.checks.linked}</small>}</a>
              : <span className="ks-muted">—</span>}</TableCell>
            {actions && (
              <TableCell className="text-right">
                <div className="ks-row-actions">
                  {e.state === "SUCCEEDED" && <ReportButtons evaluation={e} />}
                  {!finished(e.state) && onCancel && <Button size="sm" variant="outline" onClick={() => onCancel(e)}><X /> 취소</Button>}
                  {finished(e.state) && onDelete && <Button size="icon-sm" variant="ghost" aria-label={`${e.id} 삭제`} onClick={() => onDelete(e)}><Trash2 /></Button>}
                </div>
              </TableCell>
            )}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export function Evaluations() {
  const running = useRunning();
  // the list reads again as soon as the shell sees a run start or end
  const first = useLoad(signal => api.evaluations({limit: PAGE}, signal), [running.evaluation?.id ?? "", running.evaluation ? finished(running.evaluation.state) : false], 5000);
  const [older, setOlder] = useState<Evaluation[]>([]);
  const [end, setEnd] = useState(false);
  const [more, setMore] = useState(false);
  const [deleting, setDeleting] = useState<Evaluation | null>(null);
  const [removed, setRemoved] = useState<Set<string>>(new Set());

  // The first page polls; older pages are fetched once and kept.
  const head = first.data?.evaluations ?? [];
  const seen = new Set(head.map(e => e.id));
  const [prefs] = usePrefs();
  // an older page that failed to read is not tried again on its own
  const [stalled, setStalled] = useState(false);
  const all = [...head, ...older.filter(e => !seen.has(e.id))].filter(e => !removed.has(e.id));
  // a range of days, starting from the period the home trend uses; both days kept
  const [range, setRange] = useState<DayRange>(() => periodRange(prefs.period));
  const {start: since, end: until} = rangeBounds(range);
  const rows = all.filter(e => { const at = evaluatedAt(e); return (since === null || at >= since) && (until === null || at < until); });
  useEffect(() => { if (first.data && first.data.evaluations.length < PAGE) setEnd(true); }, [first.data]);
  // the list comes newest first: read older pages until one reaches past the range's first day, or,
  // with no first day, until something in the range shows; past that, scrolling or "더 보기" reads on
  const oldest = all.length ? evaluatedAt(all[all.length - 1]) : null;
  const short = oldest !== null && (since !== null ? oldest >= since : rows.length === 0);
  useEffect(() => { if (first.data && short && !end && !more && !stalled) void loadMore(); });

  async function loadMore() {
    const last = all[all.length - 1];
    if (!last) return;
    setMore(true);
    setStalled(false);
    try {
      const page = await api.evaluations({limit: PAGE, before: last.id});
      setOlder(o => [...o, ...page.evaluations]);
      if (page.evaluations.length < PAGE) setEnd(true);
    } catch (error) {
      setStalled(true);
      toast.error(error instanceof Error ? error.message : "더 불러오지 못했습니다.");
    } finally {
      setMore(false);
    }
  }

  async function start() {
    const id = await startEvaluation();
    running.refresh();
    if (id) window.location.hash = href({name: "record", id});
  }

  return (
    <>
      <PageIntro title="평가 기록" actions={<button className="ex-button" onClick={start} disabled={head.some(e => !finished(e.state))}><Play size={15} />지금 평가</button>}>
        지금까지 실행한 평가 이력과 결과입니다.
      </PageIntro>
      <Panel title="평가" extra={<div className="scope-controls"><DayRangePicker value={range} onChange={setRange} /><span className="subtle">{rows.length}개 표시</span></div>}>
        <ErrorNote error={first.error}>평가 목록을 읽지 못했습니다.</ErrorNote>
        {first.loading && !first.data ? <Loading /> : all.length === 0 ? <NoData title="평가가 없습니다">“지금 평가”로 첫 평가를 시작하세요.</NoData> : (
          <>
            {rows.length ? (
              // a long history scrolls inside the window, as the 보안 그래프 path table does
              // reaching its end loads the older page, as "더 보기" does
              <div className="list-scroll" role="region" aria-label="평가 목록" tabIndex={0}
                onScroll={ev => { const s = ev.currentTarget; if (!end && !more && s.scrollHeight - s.scrollTop - s.clientHeight < 80) void loadMore(); }}>
                <EvaluationTable evaluations={rows} onCancel={async e => { if (await cancelEvaluation(e.id)) first.reload(); }} onDelete={setDeleting} />
              </div>
            ) : <NoData title="이 기간의 평가가 없습니다">조회 기간을 넓혀 보세요.</NoData>}
            {!end && <div className="ks-more"><Button variant="outline" onClick={loadMore} disabled={more}>더 보기</Button></div>}
          </>
        )}
      </Panel>
      <DeleteDialog target={deleting} onClose={() => setDeleting(null)} onDeleted={id => { setRemoved(r => new Set(r).add(id)); first.reload(); }} />
    </>
  );
}
