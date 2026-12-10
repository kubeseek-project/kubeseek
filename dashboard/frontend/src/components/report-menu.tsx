import {useState, type ReactNode} from "react";
import {ChevronDown, Download, ExternalLink, FileText} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger} from "@/components/ui/dropdown-menu";
import {api, type Evaluation} from "@/api";
import {download, fetchDownload} from "@/lib/assets";
import {href} from "@/lib/route";
import {recordExport} from "@/screens/assets";
import {pathsCSV} from "@/screens/reports";

/**
 * One evaluation's report files and exports, the same set the reports screen offers
 * (ASFF, which needs Security Hub values, stays there).
 */
export function ReportMenu({evaluation, trigger, side = "bottom"}: {evaluation: Evaluation; trigger?: ReactNode; side?: "bottom" | "right"}) {
  const [busy, setBusy] = useState(false);
  const id = evaluation.id;
  async function run(name: string, type: string, work: () => Promise<void>) {
    setBusy(true);
    try {
      await work();
      recordExport(name, type);
      toast.success(`${name} 파일을 내려받았습니다.`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "내려받지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }
  const file = (path: Parameters<typeof api.fileURL>[1], name: string, type: string, mime: string) => () =>
    void run(name, type, () => fetchDownload(api.fileURL(id, path), name, mime));
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild disabled={busy}>
        {trigger ?? (
          <Button size="sm" variant="outline" title="보고서 열기·내려받기">
            <FileText />보고서<ChevronDown className="opacity-60" />
          </Button>
        )}
      </DropdownMenuTrigger>
      <DropdownMenuContent side={side} align="end" className="ks-report-menu">
        <DropdownMenuLabel className="mono">{id}</DropdownMenuLabel>
        <DropdownMenuItem asChild>
          <a href={api.fileURL(id, "report.html")} target="_blank" rel="noopener noreferrer" onClick={() => recordExport(`${id}/report.html`, "HTML")}><ExternalLink />HTML 보고서 열기</a>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={file("report.html", `kubeseek-${id}-report.html`, "HTML", "text/html;charset=utf-8")}><Download />HTML 보고서</DropdownMenuItem>
        <DropdownMenuItem onSelect={file("report.json", `kubeseek-${id}-report.json`, "JSON", "application/json;charset=utf-8")}><Download />엔진 결과 JSON</DropdownMenuItem>
        <DropdownMenuItem onSelect={file("report.json.summary.txt", `kubeseek-${id}-summary.txt`, "TXT", "text/plain;charset=utf-8")}><Download />요약 텍스트</DropdownMenuItem>
        <DropdownMenuItem onSelect={() => { const name = `kubeseek-${id}-paths.csv`; void run(name, "CSV", async () => download(name, await pathsCSV(id), "text/csv;charset=utf-8")); }}><Download />경로 CSV</DropdownMenuItem>
        <DropdownMenuItem onSelect={() => { const name = `kubeseek-${id}-ocsf.json`; void run(name, "JSON_OCSF", () => fetchDownload(api.exportURL(id, "ocsf"), name)); }}><Download />OCSF 내보내기</DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <a href={href({name: "reports"})}>ASFF 내보내기는 보고서 화면에서</a>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
