import {useEffect, useLayoutEffect, useRef, useState, type RefObject} from "react";
import {Download, FileSpreadsheet, FileText, LockKeyhole} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle} from "@/components/ui/dialog";
import {Table, TableBody, TableCell, TableHead, TableHeader, TableRow} from "@/components/ui/table";
import {api, type AsffTarget, type Evaluation, type ExportFormat} from "@/api";
import {assetsCSV, csv, download, fetchDownload, stamp} from "@/lib/assets";
import {dateTime, SHOWN_VALUES, VALUE_LABEL} from "@/lib/format";
import {objectLabel, sortPaths} from "@/lib/paths";
import {href} from "@/lib/route";
import {useLoad} from "@/lib/use-load";
import {latestSucceeded} from "@/lib/latest";
import {usePrefs} from "@/lib/prefs";
import {Counts, ErrorNote, Loading, NoData, Panel, StateBadge} from "@/components/common";
import {loadRecommendations} from "@/components/path-evidence";
import {recordExport, statusLookup, useExportLog} from "@/screens/assets";

/** Paths of one evaluation as CSV: one row per path, its connections' ends by name. */
export async function pathsCSV(id: string): Promise<string> {
  const [list, recs] = await Promise.all([api.paths(id), loadRecommendations(id, new AbortController().signal).catch(() => null)]);
  const risk = new Map((recs?.path_results ?? []).map(r => [r.path_id, r]));
  return csv([
    ["scenario", "path", "name", "value", "severity", "risk_score", "effect", "sources", "targets", "reasons"],
    ...sortPaths(list.paths).map(p => {
      const r = risk.get(`${p.scenario}/${p.path}`);
      const conns = p.connections ?? [];
      const ends = (side: "source" | "target") => [...new Set(conns.map(c => objectLabel(c[side], list.names)))].join("; ");
      return [p.scenario, p.path, p.name, p.value, r?.impact?.severity ?? "", r?.risk?.score ?? "", p.effect ?? "", ends("source"), ends("target"), (p.reasons ?? []).join("; ")];
    }),
  ]);
}

const ASFF_ACCOUNT = /^\d{12}$/;
const ASFF_REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
const ASFF_ARN = /^arn:aws[a-z-]*:securityhub:[a-z0-9-]+:\d{12}:product\/[A-Za-z0-9_./-]+$/;

/** The three Security Hub values ASFF needs; a wrong one says what shape it wants. */
function AsffFields({value, onChange}: {value: AsffTarget; onChange: (v: AsffTarget) => void}) {
  const field = (key: keyof AsffTarget, label: string, pattern: RegExp, hint: string, extra: {inputMode?: "numeric"; maxLength?: number; placeholder: string}) => {
    const bad = value[key].trim() !== "" && !pattern.test(value[key].trim());
    return (
      <label>{label}
        <input {...extra} value={value[key]} aria-invalid={bad || undefined} onChange={e => onChange({...value, [key]: e.target.value})} />
        {bad && <small className="ks-field-error">{hint}</small>}
      </label>
    );
  };
  return (
    <>
      {field("aws_account_id", "AWS 계정 ID", ASFF_ACCOUNT, "숫자 12자리입니다.", {inputMode: "numeric", maxLength: 12, placeholder: "12자리 계정 ID"})}
      {field("region", "Security Hub 리전", ASFF_REGION, "예: ap-northeast-2", {placeholder: "ap-northeast-2"})}
      {field("product_arn", "등록된 제품 ARN", ASFF_ARN, "arn:aws:securityhub:<리전>:<계정 ID>:product/... 형식으로 입력하세요.", {placeholder: "arn:aws:securityhub:...:product/..."})}
    </>
  );
}

export function ReportsView() {
  const evaluations = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const latest = useLoad(signal => latestSucceeded(signal), []);
  const done = latest.data ?? undefined;
  const recs = useLoad(signal => (done?.summary?.recommendations ? loadRecommendations(done.id, signal) : Promise.resolve(null)), [done?.id ?? ""]);
  const exceptions = useLoad(signal => api.exceptions(signal), []);
  const exports = useExportLog();
  const [asff, setAsff] = useState<AsffTarget>({aws_account_id: "", region: "", product_arn: ""});
  const [busy, setBusy] = useState("");
  // the posture checks exports: with the node infrastructure objects (the default, the whole record) or without
  const [prefs] = usePrefs();
  const [withInfra, setWithInfra] = useState(prefs.exportInfra);
  // the evaluation and export (paths or checks) whose JSON_ASFF was asked for before the three values were filled in
  const [asffFor, setAsffFor] = useState<{e: Evaluation; format: ExportFormat} | null>(null);
  // the dialog's title keeps its export while it closes
  const asffKind = useRef<ExportFormat>("asff");
  if (asffFor) asffKind.current = asffFor.format;
  const asffReady = ASFF_ACCOUNT.test(asff.aws_account_id.trim()) && ASFF_REGION.test(asff.region.trim()) && ASFF_ARN.test(asff.product_arn.trim());
  const succeeded = evaluations.data?.evaluations.filter(e => e.state === "SUCCEEDED") ?? [];
  const approved = exceptions.data?.exceptions.filter(x => x.effective_status === "APPROVED").length;

  async function run(key: string, work: () => Promise<string>, type: string) {
    setBusy(key);
    try {
      const name = await work();
      recordExport(name, type);
      toast.success(`${name} 파일을 내려받았습니다.`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "내려받지 못했습니다.");
    } finally {
      setBusy("");
    }
  }
  const standard = (e: Evaluation, format: ExportFormat) => run(`${e.id}:${format}`, async () => {
    const name = `kubeseek-${e.id}-${format}.json`;
    const target = format.endsWith("asff") ? {aws_account_id: asff.aws_account_id.trim(), region: asff.region.trim(), product_arn: asff.product_arn.trim()} : undefined;
    await fetchDownload(api.exportURL(e.id, format, target, !withInfra), name);
    return name;
  }, format.endsWith("asff") ? "JSON_ASFF" : "JSON_OCSF");
  const asffExport = (e: Evaluation, format: ExportFormat) => { if (asffReady) void standard(e, format); else setAsffFor({e, format}); };
  const pathsFile = (e: Evaluation) => run(`${e.id}:csv`, async () => {
    const name = `kubeseek-${e.id}-paths.csv`;
    download(name, await pathsCSV(e.id), "text/csv;charset=utf-8");
    return name;
  }, "CSV");
  const assetsFile = () => done && run("assets", async () => {
    const list = await api.assets(done.id);
    const name = `kubeseek-assets-${stamp()}.csv`;
    download(name, assetsCSV(list.assets, statusLookup(list.kinds)), "text/csv;charset=utf-8");
    return name;
  }, "CSV");

  const savedList = useRef<HTMLDivElement>(null);
  // four evaluations show, the rest scroll; 수집 결과 목록 takes the same height beside it (CSS)
  useCapRows(savedList, ".saved-report", succeeded.length, 4);
  const runList = useRef<HTMLDivElement>(null);
  useScrollCue(savedList, succeeded.length);
  useScrollCue(runList, evaluations.data?.evaluations.length ?? 0);
  useGentleWheel(savedList, succeeded.length);
  useGentleWheel(runList, evaluations.data?.evaluations.length ?? 0);

  return (
    <>
      <div className="page-intro">
        <div>
          <h1>보고서</h1>
          <p>평가별 보고서와 OCSF·ASFF 내보내기입니다.</p>
        </div>
        <span className="inventory-total">{done?.summary?.assets != null ? `${done.summary.assets.toLocaleString()}개 자산 · ` : ""}평가 {succeeded.length}개</span>
      </div>
      <ErrorNote error={evaluations.error}>평가 목록을 읽지 못했습니다.</ErrorNote>
      {/* one row: the summary and the two files a quarter each (the files stacked), the standard export the other half */}
      <div className="report-cards">
      <section className="panel workflow-pad report-overview">
        <h2>현재 점검 요약</h2>
        <div className="workflow-stats">
          <div><b>{done?.summary ? done.summary.paths.TRUE : "—"}</b><span>성립 경로</span></div>
          <div><b>{done?.summary ? done.summary.paths.UNKNOWN : "—"}</b><span>판단 불가 경로</span></div>
          <div><b>{recs.data ? recs.data.candidates.length : "—"}</b><span>조치 후보</span></div>
          <div><b>{approved ?? "—"}</b><span>유효 예외</span></div>
        </div>
        {/* in the quarter-wide panel each fact takes a line of its own, so an id or a date never splits */}
        {done ? (
          <div className="report-last">
            <dl>
              <div><dt>마지막 성공 평가</dt><dd><a className="table-link mono" href={href({name: "evaluation", id: done.id, filter: {}})}>{done.id}</a></dd></div>
              <div><dt>수집</dt><dd>{dateTime(done.collected_at)}</dd></div>
            </dl>
            <p>보고서는 평가 시점마다 저장되며, 이후 예외를 변경해도 저장된 보고서 내용은 바뀌지 않습니다.</p>
          </div>
        ) : <p>{latest.loading ? "불러오는 중…" : "완료된 평가가 없습니다."}</p>}
      </section>
        <div className="report-stack">
        <section className="panel report-card">
          <span className="report-icon"><FileSpreadsheet size={20} /></span>
          <h2>CSV 자산 목록</h2>
          <p>마지막 성공 평가의 스냅샷 자산: 유형·네임스페이스·이름·UID·라벨·소유자·수집 상태</p>
          <Button variant="outline" disabled={!done || busy === "assets"} onClick={() => void assetsFile()}><Download size={16} /> CSV 다운로드</Button>
        </section>
        <section className="panel report-card">
          <span className="report-icon"><FileText size={20} /></span>
          <h2>HTML 상세 보고서</h2>
          <p>엔진이 평가마다 만든 보고서(시나리오별 판정과 근거)를 브라우저에서 읽습니다.</p>
          {/* with no evaluation the button itself holds the icon and text, as the CSV one does (a wrapping span stacked them) */}
          {done ? (
            <Button variant="outline" asChild>
              <a href={api.fileURL(done.id, "report.html")} target="_blank" rel="noopener noreferrer" onClick={() => recordExport(`${done.id}/report.html`, "HTML")}><Download size={16} /> HTML 열기</a>
            </Button>
          ) : <Button variant="outline" disabled><Download size={16} /> HTML 열기</Button>}
        </section>
        </div>
        <section className="panel workflow-pad report-export">
        <h2>표준 형식 내보내기</h2>
        <p>경로는 성립(TRUE) 경로 1건을 보안 항목(finding) 1건으로, 설정 점검은 점검 × 객체 1건을 1건으로 바꿉니다. 양호한 점검도 해소(Resolved)로 함께 내보내고, 승인된 예외가 수용한 항목은 억제(Suppressed)로 내보냅니다.</p>
        <p className="report-export-note">Security Hub는 이미 받은 항목을 다시 받으면 처리 상태를 바꾸지 않습니다. 이전에 내보낸 뒤 예외로 수용한 항목은 Security Hub에서 억제로 바뀌지 않을 수 있습니다.</p>
        <div className="workflow-form report-export-form">
          <AsffFields value={asff} onChange={setAsff} />
          <small>ASFF는 실제 Security Hub 제품 등록값이 필요합니다. 입력값은 이 화면에만 유지되며 저장되지 않습니다. 아래 평가 목록의 ASFF 내보내기에서 이 값을 사용하며, 비어 있으면 내보내기 시 입력을 요청합니다.</small>
        </div>
        <label className="ks-check report-infra"><input type="checkbox" checked={withInfra} onChange={e => setWithInfra(e.target.checked)} />설정 점검 내보내기에 노드 인프라 객체 포함</label>
        <small className="report-infra-note">끄면 CNI·kube-proxy·컨트롤 플레인처럼 엔진이 노드 인프라로 표시한 객체를 점검 CSV·OCSF·ASFF에서 뺍니다. 점검 판정은 그대로입니다.</small>
        </section>
      </div>
      {/* the two lists side by side, each scrolling past eight entries */}
      <div className="report-pair">
      <Panel title="평가별 보고서" extra={<a className="text-button" href={href({name: "evaluations"})}>평가 기록</a>}>
        {!evaluations.data ? (evaluations.loading && <Loading />) : succeeded.length === 0 ? <NoData title="성공한 평가가 없습니다">“지금 평가”로 평가를 시작하세요.</NoData> : (
          <div className="saved-report-list report-scroll" ref={savedList} tabIndex={0} role="region" aria-label="평가별 보고서 목록">
            {succeeded.map(e => (
              <div className="saved-report" key={e.id}>
                <div className="saved-report-main">
                  <b>{dateTime(e.collected_at ?? e.finished_at)}</b>
                  <div className="saved-report-meta">
                    <a className="table-link mono" href={href({name: "evaluation", id: e.id, filter: {}})}>{e.id}</a>
                    <Counts summary={e.summary} />
                    {e.summary?.assets != null && <span>자산 {e.summary.assets.toLocaleString()}개</span>}
                  </div>
                </div>
                <div className="saved-report-actions">
                  <div className="saved-report-group">
                    <span>보고서</span>
                    <div className="ks-seg" role="group" aria-label="저장된 보고서">
                      <a href={api.fileURL(e.id, "report.html")} target="_blank" rel="noopener noreferrer" title="HTML 보고서를 새 탭에서 엽니다">HTML</a>
                      <a href={api.fileURL(e.id, "report.json")} download onClick={() => recordExport(`${e.id}/report.json`, "JSON")} title="엔진 결과 JSON 전체">JSON</a>
                      <a href={api.fileURL(e.id, "report.json.summary.txt")} download onClick={() => recordExport(`${e.id}/report.json.summary.txt`, "TXT")} title="요약 텍스트">요약</a>
                    </div>
                  </div>
                  <div className="saved-report-group">
                    <span>경로</span>
                    <div className="ks-seg" role="group" aria-label="경로 내보내기">
                      <button type="button" disabled={busy === `${e.id}:csv`} onClick={() => void pathsFile(e)} title="경로 목록 CSV">CSV</button>
                      <button type="button" disabled={busy === `${e.id}:ocsf`} onClick={() => void standard(e, "ocsf")} title="성립 경로, JSON_OCSF">OCSF</button>
                      <button type="button" disabled={busy === `${e.id}:asff`} onClick={() => asffExport(e, "asff")} title="성립 경로, JSON_ASFF (AWS Security Hub)">ASFF</button>
                    </div>
                  </div>
                  {e.summary?.checks && (
                    <div className="saved-report-group">
                      <span>점검</span>
                      <div className="ks-seg" role="group" aria-label="설정 점검 내보내기">
                        <a href={api.checksCsvURL(e.id, "ko", !withInfra)} download onClick={() => recordExport(`${e.id}-checks.csv`, "CSV")} title={`설정 점검 × 객체 CSV, 승인된 점검 예외 표시 포함${withInfra ? "" : ", 노드 인프라 객체 제외"}`}>CSV</a>
                        <button type="button" disabled={busy === `${e.id}:checks-ocsf`} onClick={() => void standard(e, "checks-ocsf")} title="설정 점검 × 객체, JSON_OCSF (Compliance Finding)">OCSF</button>
                        <button type="button" disabled={busy === `${e.id}:checks-asff`} onClick={() => asffExport(e, "checks-asff")} title="설정 점검 × 객체, JSON_ASFF (AWS Security Hub)">ASFF</button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
      <Dialog open={!!asffFor} onOpenChange={open => { if (!open) setAsffFor(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{asffKind.current === "checks-asff" ? "설정 점검을 " : "성립 경로를 "}ASFF (JSON) 형식으로 내보내기</DialogTitle>
            <DialogDescription>AWS Security Hub용 결과에는 계정 ID, 리전, 등록된 제품 ARN이 필요합니다. 입력값은 이 화면에만 유지되며 저장되지 않습니다.</DialogDescription>
          </DialogHeader>
          <form className="workflow-form" id="asff-form" onSubmit={event => { event.preventDefault(); if (!asffFor || !asffReady) return; const {e, format} = asffFor; setAsffFor(null); void standard(e, format); }}>
            <AsffFields value={asff} onChange={setAsff} />
          </form>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAsffFor(null)}>취소</Button>
            <Button className="primary-button" type="submit" form="asff-form" disabled={!asffReady}><Download size={15} /> 내려받기</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Panel title="수집 결과 목록" className="report-runs">
        <div className="report-scroll" ref={runList} tabIndex={0} role="region" aria-label="수집 결과 목록 스크롤">
        <Table aria-label="수집 결과 목록">
          <TableHeader><TableRow><TableHead>평가</TableHead><TableHead>수집 시각</TableHead><TableHead>자산 수</TableHead><TableHead>상태</TableHead><TableHead>경로 (성립·판단 불가)</TableHead></TableRow></TableHeader>
          <TableBody>
            {(evaluations.data?.evaluations ?? []).map(e => (
              <TableRow key={e.id}>
                <TableCell><a className="table-link mono" href={href({name: "evaluation", id: e.id, filter: {}})}>{e.id}</a></TableCell>
                <TableCell>{dateTime(e.collected_at)}</TableCell>
                <TableCell>{e.summary?.assets ?? "—"}</TableCell>
                <TableCell><StateBadge evaluation={e} /></TableCell>
                <TableCell><Counts summary={e.summary} /></TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        </div>
        <p className="panel-note">경로 수는 {SHOWN_VALUES.map(v => VALUE_LABEL[v]).join(" · ")} 순서입니다. 실패·취소된 평가는 보고서가 없습니다.</p>
      </Panel>
      </div>
      {exports.length > 0 && (
        <Panel title="이 세션의 내보내기">
          <div className="export-history">
            {exports.map((e, i) => <div key={i}><FileText size={18} /><span>{e.name}</span><small>{dateTime(e.at)}</small><span className="kind-badge">{e.type}</span></div>)}
          </div>
        </Panel>
      )}
      <div className="data-note"><LockKeyhole size={16} /><span>평가 결과는 kubeseek-server의 데이터 디렉터리에 평가마다 저장됩니다(SQLite 색인 + 보고서 파일). OCSF·ASFF 내보내기는 감사 이력에 남습니다.</span></div>
    </>
  );
}

/** Past `rows` entries a list scrolls: its height stops at the top of entry rows + 1 (the header, if any, stays in view). */
function useCapRows(ref: RefObject<HTMLElement | null>, selector: string, count: number, rows = 8) {
  useLayoutEffect(() => {
    const box = ref.current;
    if (!box) return;
    const cap = () => {
      const items = box.querySelectorAll<HTMLElement>(selector);
      if (items.length <= rows) { box.style.maxHeight = ""; return; }
      box.style.maxHeight = `${items[rows].getBoundingClientRect().top - box.getBoundingClientRect().top + box.scrollTop}px`;
    };
    cap();
    const watch = new ResizeObserver(cap);
    watch.observe(box);
    return () => watch.disconnect();
  }, [ref, selector, count, rows]);
}

/**
 * The rows of these lists look alike, so a scroll alone hardly shows: the edge with
 * more beyond it fades (data-more="up|down|both", CSS), below a sticky table header
 * when there is one (--cue-top).
 */
function useScrollCue(ref: RefObject<HTMLElement | null>, count: number) {
  useLayoutEffect(() => {
    const box = ref.current;
    if (!box) return;
    const mark = () => {
      const up = box.scrollTop > 1;
      const down = box.scrollTop + box.clientHeight < box.scrollHeight - 1;
      const more = up && down ? "both" : up ? "up" : down ? "down" : "";
      if (more) box.dataset.more = more; else delete box.dataset.more;
      box.style.setProperty("--cue-top", `${box.querySelector("thead")?.getBoundingClientRect().height ?? 0}px`);
    };
    mark();
    box.addEventListener("scroll", mark, {passive: true});
    const watch = new ResizeObserver(mark);
    watch.observe(box);
    return () => { box.removeEventListener("scroll", mark); watch.disconnect(); };
  }, [ref, count]);
}

/**
 * A mouse wheel notch moves about 100px, one whole evaluation row here, and the rows
 * look alike: the list seemed to jump or not move at all. A notch moves it under half
 * a row instead, gliding there; a touchpad's small steps move it as they come. The
 * wheel over a list that scrolls stays with the list, at its ends too: the page does
 * not move under the pointer.
 */
function useGentleWheel(ref: RefObject<HTMLElement | null>, count: number, share = 0.45) {
  useEffect(() => {
    const box = ref.current;
    if (!box) return;
    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    let target = box.scrollTop;
    let frame = 0;
    let placed = NaN;
    const glide = () => {
      // the scrollbar or a key moved the list meanwhile: that wins
      if (!Number.isNaN(placed) && Math.abs(box.scrollTop - placed) > 2) { frame = 0; placed = NaN; return; }
      const left = target - box.scrollTop;
      if (Math.abs(left) < 1.5) { box.scrollTop = target; frame = 0; placed = NaN; return; }
      box.scrollTop += Math.sign(left) * Math.max(1, Math.abs(left) * 0.22);
      placed = box.scrollTop;
      frame = requestAnimationFrame(glide);
    };
    const wheel = (event: WheelEvent) => {
      if (event.ctrlKey || Math.abs(event.deltaX) > Math.abs(event.deltaY)) return;
      const px = event.deltaMode === 1 ? event.deltaY * 16 : event.deltaMode === 2 ? event.deltaY * box.clientHeight : event.deltaY;
      const max = box.scrollHeight - box.clientHeight;
      if (max <= 0) return;
      event.preventDefault();
      const from = frame ? target : box.scrollTop;
      target = Math.max(0, Math.min(max, from + px * (Math.abs(px) < 40 ? 1 : share)));
      if (still.matches) { box.scrollTop = target; return; }
      if (!frame) frame = requestAnimationFrame(glide);
    };
    box.addEventListener("wheel", wheel, {passive: false});
    return () => { box.removeEventListener("wheel", wheel); cancelAnimationFrame(frame); };
  }, [ref, count, share]); // the list mounts once its data arrives
}
