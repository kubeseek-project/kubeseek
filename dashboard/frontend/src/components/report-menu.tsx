import {useState, type ReactNode} from "react";
import {ChevronDown, Download, ExternalLink, FileText} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger} from "@/components/ui/dropdown-menu";
import {api, type AsffTarget, type Evaluation, type ExportFormat} from "@/api";
import {download, downloadedMessage, fetchDownload} from "@/lib/assets";
import {usePrefs} from "@/lib/prefs";
import {AsffDialog, asffTrimmed, EMPTY_ASFF} from "@/components/asff";
import {recordExport} from "@/screens/assets";
import {pathsCSV} from "@/screens/reports";

/**
 * One evaluation's report files and exports, the same set the reports screen offers:
 * the report, the paths and (when the run has them) the posture checks, each as CSV, OCSF and ASFF.
 * ASFF asks for its Security Hub values, kept only while the screen is open.
 */
function useReportFiles(evaluation: Evaluation) {
  const [busy, setBusy] = useState(false);
  const [prefs] = usePrefs();
  const [asff, setAsff] = useState<AsffTarget>(EMPTY_ASFF);
  const [asking, setAsking] = useState<ExportFormat | null>(null);
  const id = evaluation.id;
  // the checks exports follow the default chosen in settings for the node infrastructure objects
  const excludeInfra = !prefs.exportInfra;
  // work returns the name it saved under when that may differ from name (a split ASFF comes as a zip)
  async function run(name: string, type: string, work: () => Promise<string | void>) {
    setBusy(true);
    try {
      const saved = (await work()) || name;
      recordExport(saved, type);
      toast.success(downloadedMessage(saved));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "내려받지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }
  const file = (path: Parameters<typeof api.fileURL>[1], name: string, type: string, mime: string) => () =>
    void run(name, type, () => fetchDownload(api.fileURL(id, path), name, mime));
  const standard = (format: ExportFormat) => {
    const name = `kubeseek-${id}-${format}.json`;
    void run(name, format.endsWith("asff") ? "JSON_ASFF" : "JSON_OCSF",
      () => fetchDownload(api.exportURL(id, format, format.endsWith("asff") ? asffTrimmed(asff) : undefined, excludeInfra), name));
  };
  const checks = !!evaluation.summary?.checks;

  const openHTML = (
    <a href={api.fileURL(id, "report.html")} target="_blank" rel="noopener noreferrer" onClick={() => recordExport(`${id}/report.html`, "HTML")}><ExternalLink />HTML 보고서 열기</a>
  );
  const reportItems = (
    <>
      <DropdownMenuItem onSelect={file("report.html", `kubeseek-${id}-report.html`, "HTML", "text/html;charset=utf-8")}><Download />HTML 보고서</DropdownMenuItem>
      <DropdownMenuItem onSelect={file("report.json", `kubeseek-${id}-report.json`, "JSON", "application/json;charset=utf-8")}><Download />엔진 결과 JSON</DropdownMenuItem>
      <DropdownMenuItem onSelect={file("report.json.summary.txt", `kubeseek-${id}-summary.txt`, "TXT", "text/plain;charset=utf-8")}><Download />요약 텍스트</DropdownMenuItem>
    </>
  );
  const pathItems = (
    <>
      <DropdownMenuItem onSelect={() => { const name = `kubeseek-${id}-paths.csv`; void run(name, "CSV", async () => download(name, await pathsCSV(id), "text/csv;charset=utf-8")); }}><Download />CSV<span className="ks-menu-hint">경로 목록</span></DropdownMenuItem>
      <DropdownMenuItem onSelect={() => standard("ocsf")}><Download />OCSF<span className="ks-menu-hint">성립 경로 JSON</span></DropdownMenuItem>
      <DropdownMenuItem onSelect={() => setAsking("asff")}><Download />ASFF<span className="ks-menu-hint">AWS Security Hub</span></DropdownMenuItem>
    </>
  );
  const checkItems = (
    <>
      <DropdownMenuItem onSelect={() => { const name = `kubeseek-${id}-checks.csv`; void run(name, "CSV", () => fetchDownload(api.checksCsvURL(id, "ko", excludeInfra), name, "text/csv;charset=utf-8")); }}><Download />CSV<span className="ks-menu-hint">{excludeInfra ? "노드 인프라 제외" : "점검 × 객체"}</span></DropdownMenuItem>
      <DropdownMenuItem onSelect={() => standard("checks-ocsf")}><Download />OCSF<span className="ks-menu-hint">점검 × 객체 JSON</span></DropdownMenuItem>
      <DropdownMenuItem onSelect={() => setAsking("checks-asff")}><Download />ASFF<span className="ks-menu-hint">AWS Security Hub</span></DropdownMenuItem>
    </>
  );
  const dialog = (
    <AsffDialog
      open={!!asking} checks={asking === "checks-asff"} value={asff} onChange={setAsff}
      onCancel={() => setAsking(null)}
      onSubmit={() => { const format = asking; setAsking(null); if (format) standard(format); }}
    />
  );
  return {busy, checks, openHTML, reportItems, pathItems, checkItems, dialog};
}

/** All of an evaluation's files in one menu, for a place with room for one button (the sidebar). */
export function ReportMenu({evaluation, trigger, side = "bottom"}: {evaluation: Evaluation; trigger?: ReactNode; side?: "bottom" | "right"}) {
  const f = useReportFiles(evaluation);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild disabled={f.busy}>
          {trigger ?? (
            <Button size="sm" variant="outline" className="ks-round-button" title="보고서 열기·내려받기">
              <FileText />보고서<ChevronDown className="opacity-60" />
            </Button>
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent side={side} align="end" className="ks-report-menu">
          <DropdownMenuLabel className="mono">{evaluation.id}</DropdownMenuLabel>
          <DropdownMenuItem asChild>{f.openHTML}</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuLabel>보고서</DropdownMenuLabel>
          {f.reportItems}
          <DropdownMenuSeparator />
          <DropdownMenuLabel>경로</DropdownMenuLabel>
          {f.pathItems}
          {f.checks && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuLabel>설정 점검</DropdownMenuLabel>
              {f.checkItems}
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {f.dialog}
    </>
  );
}

function KindMenu({label, busy, children}: {label: string; busy: boolean; children: ReactNode}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild disabled={busy}>
        <Button size="sm" variant="outline" className="ks-round-button"><Download />{label}<ChevronDown className="opacity-60" /></Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="ks-report-menu">{children}</DropdownMenuContent>
    </DropdownMenu>
  );
}

/** The same files as four buttons on one line: HTML opens, 보고서 · 경로 · 점검 each hold their own menu. */
export function ReportButtons({evaluation}: {evaluation: Evaluation}) {
  const f = useReportFiles(evaluation);
  return (
    <div className="ks-report-buttons" role="group" aria-label={`${evaluation.id} 보고서·내보내기`}>
      <Button size="sm" variant="outline" className="ks-round-button" asChild>
        <a href={api.fileURL(evaluation.id, "report.html")} target="_blank" rel="noopener noreferrer" title="HTML 보고서를 새 탭에서 엽니다" onClick={() => recordExport(`${evaluation.id}/report.html`, "HTML")}><ExternalLink />HTML</a>
      </Button>
      <KindMenu label="보고서" busy={f.busy}>{f.reportItems}</KindMenu>
      <KindMenu label="경로" busy={f.busy}>{f.pathItems}</KindMenu>
      {f.checks && <KindMenu label="점검" busy={f.busy}>{f.checkItems}</KindMenu>}
      {f.dialog}
    </div>
  );
}
