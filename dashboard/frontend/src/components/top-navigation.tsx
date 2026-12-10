import {useState} from "react";
import {PanelLeft, Play} from "lucide-react";
import {Button} from "@/components/ui/button";
import {useSidebar} from "@/components/ui/sidebar";
import type {Status} from "@/api";
import {href} from "@/lib/route";
import {startEvaluation} from "@/screens/overview";

export type EvaluationRun = {start: () => void; starting: boolean; running: boolean; disabled: boolean};

/** "지금 평가": starts an evaluation and opens it; disabled while one runs or the server is unknown. */
export function useEvaluationRun(status: Status | undefined, onStarted: () => void): EvaluationRun {
  const [starting, setStarting] = useState(false);
  async function start() {
    setStarting(true);
    const id = await startEvaluation();
    setStarting(false);
    onStarted();
    if (id) window.location.hash = href({name: "record", id});
  }
  const running = !!status?.running;
  return {start: () => void start(), starting, running, disabled: starting || !status || running};
}

export function runLabel(run: EvaluationRun) {
  return run.running ? "평가 실행 중" : "지금 평가";
}

/**
 * Small screens only: the sidebar is a sheet there, so a slim bar keeps the menu
 * button and the one primary action in reach. Wide screens carry both in the sidebar.
 */
export function MobileBar({run}: {run: EvaluationRun}) {
  const {isMobile, setOpenMobile} = useSidebar();
  if (!isMobile) return null;
  return (
    <header className="ksc-topnav">
      <div className="ksc-topnav-main">
        <button className="ksc-mobile-menu" onClick={() => setOpenMobile(true)} aria-label="메뉴 열기"><PanelLeft size={20} /></button>
        <div className="ks-top-actions">
          <Button className="primary-button launch-scan-button" onClick={run.start} disabled={run.disabled} title={run.running ? "실행 중인 평가가 있습니다" : undefined}>
            <Play size={15} /> {runLabel(run)}
          </Button>
        </div>
      </div>
    </header>
  );
}
