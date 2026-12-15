import {useEffect, useMemo, useRef, useState, type CSSProperties, type MouseEvent} from "react";
import {Activity, Boxes, FileText, FolderKanban, GitBranch, History, Info, LayoutDashboard, ShieldCheck, Wrench} from "lucide-react";
import {Toaster} from "sonner";
import {SidebarInset, SidebarProvider} from "@/components/ui/sidebar";
import {api} from "@/api";
import {href, parseRoute, type Route} from "@/lib/route";
import {useLoad} from "@/lib/use-load";
import {useTheme} from "@/lib/theme";
import {Loading, NoData, RunProgress, RunningContext, Splash} from "@/components/common";
import {BrandMark, ConsoleSidebar, type NavItem} from "@/components/console-sidebar";
import {ErrorNotice, Notice, Notices} from "@/components/notices";
import {useDismissed} from "@/lib/dismissed";
import {latestSucceeded} from "@/lib/latest";
import {checksToFix} from "@/lib/checks";
import {usePrefs} from "@/lib/prefs";
import {acceptanceOf, countAcceptance, EXCEPTIONS_CHANGED} from "@/lib/exceptions";
import {MobileBar, useEvaluationRun} from "@/components/top-navigation";
import {useWebMCP} from "@/lib/webmcp";
import {Overview} from "@/screens/overview";
import {Evaluations} from "@/screens/evaluations";
import {EvaluationView} from "@/screens/evaluation";
import {RecordView} from "@/screens/record";
import {RecommendationsView} from "@/screens/recommendations";
import {SettingsView} from "@/screens/settings";
import {AssetsView, incompleteKinds, incompleteText} from "@/screens/assets";
import {ReportsView} from "@/screens/reports";
import {OperationsView} from "@/screens/operations";
import {ChecksView, LatestChecks} from "@/screens/checks";

function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  useEffect(() => {
    const changed = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  return route;
}

/** Sends #/graph and #/recommendations to the latest evaluation that has them. */
function Latest({target}: {target: "graph" | "recommendations"}) {
  const list = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const found = list.data?.evaluations.find(e => e.state === "SUCCEEDED" && (target === "graph" || e.summary?.recommendations));
  useEffect(() => {
    if (found) window.location.replace(href(target === "graph" ? {name: "evaluation", id: found.id, filter: {}} : {name: "recommendations", id: found.id}));
  }, [found, target]);
  if (list.error) return <ErrorNotice text={`평가 목록을 읽지 못했습니다. ${list.error.message}`} />;
  if (!list.data || found) return <Loading />;
  return (
    <NoData title={target === "graph" ? "완료된 평가가 없습니다" : "조치 추천이 있는 평가가 없습니다"} icon={target === "graph" ? GitBranch : Wrench}>
      “지금 평가”로 평가를 시작하세요. 평가가 성공하면 {target === "graph" ? "경로가" : "추천이"} 여기에 표시됩니다.
    </NoData>
  );
}

function Screen({route}: {route: Route}) {
  switch (route.name) {
    case "overview": return <Overview />;
    case "assets": return <AssetsView tab={route.tab} evaluation={route.evaluation} uid={route.uid} kind={route.kind} />;
    case "reports": return <ReportsView />;
    case "operations": return <OperationsView tab={route.tab} base={route.base} head={route.head} />;
    case "graph": return <Latest target="graph" />;
    case "latest-recommendations": return <Latest target="recommendations" />;
    case "evaluations": return <Evaluations />;
    case "record": return <RecordView key={route.id} id={route.id} />;
    case "evaluation": return <EvaluationView key={route.id} id={route.id} filter={route.filter} />;
    case "path": return <EvaluationView key={route.id} id={route.id} filter={route.filter} open={{scenario: route.scenario, path: route.path}} />;
    case "recommendations": return <RecommendationsView id={route.id} criterion={route.criterion} tab={route.tab} />;
    case "latest-checks": return <LatestChecks />;
    case "checks": return <ChecksView key={route.id} id={route.id} filter={route.filter} check={route.check} />;
    case "settings": return <SettingsView />;
    case "not-found": return <NoData title="페이지를 찾을 수 없습니다"><a className="table-link" href={href({name: "overview"})}>대시보드로 이동</a></NoData>;
  }
}

function activeNav(route: Route): string {
  switch (route.name) {
    case "graph": case "evaluation": case "path": return "graph";
    case "latest-recommendations": case "recommendations": return "recommendations";
    case "latest-checks": case "checks": return "checks";
    case "evaluations": case "record": return "evaluations";
    case "settings": return "settings";
    case "assets": return "assets";
    case "reports": return "reports";
    case "operations": return "operations";
    default: return "overview";
  }
}

const TITLE: Record<Route["name"], string> = {
  "overview": "대시보드",
  "assets": "자산",
  "graph": "보안 그래프",
  "evaluation": "보안 그래프",
  "path": "경로 상세",
  "latest-recommendations": "조치 추천",
  "recommendations": "조치 추천",
  "latest-checks": "설정 점검",
  "checks": "설정 점검",
  "reports": "보고서",
  "operations": "프로젝트·운영",
  "evaluations": "평가 기록",
  "record": "평가 기록",
  "settings": "설정",
  "not-found": "페이지를 찾을 수 없음",
};

/**
 * Hash routes change the screen without a page load, so screen readers hear nothing.
 * Keeps the tab title in step and announces the new screen once it changes.
 */
function useScreenTitle(route: Route): string {
  const title = TITLE[route.name];
  const [announced, setAnnounced] = useState("");
  const first = useRef(true);
  useEffect(() => {
    document.title = `${title} · KubeSeek`;
    if (first.current) { first.current = false; return; }
    setAnnounced(`${title} 화면`);
  }, [title]);
  return announced;
}

/** Kinds of the last succeeded evaluation's snapshot that were not collected completely. */
function usePartialKinds(id: string | undefined) {
  return useLoad(signal => (id ? api.assets(id, signal).then(l => incompleteKinds(l.kinds)) : Promise.resolve([])), [id ?? ""]);
}

/**
 * TRUE paths of an evaluation that approved exceptions fully accept, as the server
 * applies them (partly accepted ones stay open). Reads the paths only while some
 * exception is approved, and again when one is approved or revoked.
 */
function useAcceptedPaths(id: string | undefined) {
  const changed = useExceptionsChanged();
  return useLoad(async signal => {
    if (!id) return 0;
    const list = await api.exceptions(signal);
    if (!list.exceptions.some(x => x.effective_status === "APPROVED")) return 0;
    const paths = await api.paths(id, {value: "TRUE"}, signal);
    return countAcceptance(paths.paths.map(p => acceptanceOf(paths.acceptance, `${p.scenario}/${p.path}`))).accepted;
  }, [id ?? "", changed]);
}

/** Counts how often an exception was approved, revoked or otherwise changed. */
function useExceptionsChanged() {
  const [changed, setChanged] = useState(0);
  useEffect(() => {
    const bump = () => setChanged(n => n + 1);
    window.addEventListener(EXCEPTIONS_CHANGED, bump);
    return () => window.removeEventListener(EXCEPTIONS_CHANGED, bump);
  }, []);
  return changed;
}

/**
 * Failing posture checks of an evaluation still to fix (checksToFix): not fully
 * accepted by approved exceptions (a partly accepted check stays failing) and not
 * of node infrastructure only, unless the settings default shows those. engineFail is the engine's count of failing checks,
 * undefined when the evaluation has no checks; the checks are read again when an
 * exception is approved or revoked.
 */
function useOpenChecks(id: string | undefined, engineFail: number | undefined) {
  const changed = useExceptionsChanged();
  const [prefs] = usePrefs();
  const withInfra = prefs.infra === "show";
  return useLoad(async signal => {
    if (!id || engineFail === undefined) return null;
    if (engineFail === 0) return 0;
    // the checks to fix: not wholly accepted, and not node infrastructure only unless the settings show those
    return checksToFix((await api.checks(id, signal)).checks, withInfra).length;
  }, [id ?? "", engineFail ?? -1, changed, withInfra]);
}

const SPLASH_MIN_MS = 1000;
const SPLASH_FADE_MS = 440;

/** The share of the logo's cycle its turn takes (ks-turn's 70% keyframe); the rest it stands still. */
const SPLASH_TURN = 0.7;

/** Milliseconds until the splash logo finishes the turn it is in; 0 when it stands still. */
function untilTurnEnds(): number {
  const anim = document.querySelector(".ks-splash img")?.getAnimations()[0];
  const timing = anim?.effect?.getComputedTiming();
  const duration = Number(timing?.duration);
  const progress = timing?.progress;
  if (!duration || progress == null) return 0;
  return progress < SPLASH_TURN ? (SPLASH_TURN - progress) * duration : 0;
}

/**
 * on until ready and SPLASH_MIN_MS after the page started and the logo has
 * finished its turn, then leaving while it fades (the logo standing still),
 * then off.
 */
function useSplash(ready: boolean): "on" | "leaving" | "off" {
  const [state, setState] = useState<"on" | "leaving" | "off">("on");
  useEffect(() => {
    if (!ready || state !== "on") return;
    let t = window.setTimeout(() => {
      t = window.setTimeout(() => setState("leaving"), untilTurnEnds());
    }, Math.max(0, SPLASH_MIN_MS - performance.now()));
    return () => window.clearTimeout(t);
  }, [ready, state]);
  useEffect(() => {
    if (state !== "leaving") return;
    const t = window.setTimeout(() => setState("off"), SPLASH_FADE_MS);
    return () => window.clearTimeout(t);
  }, [state]);
  return state;
}

function skipToMain(event: MouseEvent<HTMLAnchorElement>) {
  event.preventDefault();
  document.getElementById("main-content")?.focus();
}

export function App() {
  const route = useRoute();
  const [theme, setTheme] = useTheme();
  const [fast, setFast] = useState(false);
  // every 2 s while an evaluation runs, so the notice and the screens move together
  const status = useLoad(signal => api.status(signal), [], fast ? 2000 : 5000);
  const s = status.data;
  useEffect(() => setFast(!!s?.running), [s?.running]);
  const last = s?.last_finished;
  // the newest succeeded evaluation, also when a later one failed or was canceled
  const latest = useLoad(signal => (last && last.state !== "SUCCEEDED" ? latestSucceeded(signal) : Promise.resolve(null)), [last?.id ?? ""]);
  const done = last?.state === "SUCCEEDED" ? last : latest.data ?? undefined;
  const partial = usePartialKinds(done?.id);
  const accepted = useAcceptedPaths(done?.id);
  const openChecks = useOpenChecks(done?.id, done?.summary?.checks?.checks.fail);
  const running = useLoad(signal => (s?.running ? api.evaluation(s.running, signal) : Promise.resolve(null)), [s?.running ?? ""], 2000);
  useEffect(() => { window.scrollTo(0, 0); }, [route.name]);
  const announced = useScreenTitle(route);
  const run = useEvaluationRun(s, status.reload);
  // closed notices: by evaluation, kept across visits; a connection error only until it changes
  const [isDismissed, dismiss] = useDismissed();
  const [errorShown, setErrorShown] = useState("");
  useWebMCP(s);
  const live = useMemo(() => ({evaluation: s?.running ? running.data ?? null : null, refresh: status.reload}), [s?.running, running.data, status.reload]);

  const nav: NavItem[] = [
    {id: "overview", label: "대시보드", icon: LayoutDashboard, href: href({name: "overview"})},
    {id: "assets", label: "자산", icon: Boxes, href: href({name: "assets"})},
    // failing checks still to fix: one an approved exception wholly accepts, or whose failing objects are all node infrastructure, is off the count
    {id: "checks", label: "설정 점검", icon: ShieldCheck, href: href({name: "latest-checks"}), counter: openChecks.data ?? null, counterLabel: n => `열린 취약 점검 ${n}개`},
    // TRUE paths still open: an approved exception that accepts a whole path takes it off the count
    {id: "graph", label: "보안 그래프", icon: GitBranch, href: href({name: "graph"}), counter: done?.summary ? Math.max(0, done.summary.paths.TRUE - (accepted.data ?? 0)) : null, counterLabel: n => `열린 성립 경로 ${n}개`},
    {id: "recommendations", label: "조치 추천", icon: Wrench, href: href({name: "latest-recommendations"})},
    {id: "reports", label: "보고서", icon: FileText, href: href({name: "reports"})},
    {id: "operations", label: "프로젝트·운영", icon: FolderKanban, href: href({name: "operations"})},
    {id: "evaluations", label: "평가 기록", icon: History, href: href({name: "evaluations"})},
  ];

  // the logo splash until the server first answers (or fails to), and for at least a second
  // from the page's start, so the opening never flashes; it then fades over the loaded app
  const ready = !!s || !!status.error;
  const splash = useSplash(ready);
  // the same place in both trees, so the splash (and its turning logo) stays mounted
  if (!ready) return <><Splash /></>;

  return (
    <>
    {splash !== "off" && <Splash leaving={splash === "leaving"} />}
    <SidebarProvider defaultOpen={!/(?:^|;\s*)sidebar_state=false(?:;|$)/.test(document.cookie)} style={{"--sidebar-width": "14.5rem", "--sidebar-width-icon": "4rem"} as CSSProperties}>
      {/* Routes live in the hash, so the link moves focus itself instead of changing it. */}
      <a className="skip-link" href="#main-content" onClick={skipToMain}>본문으로 건너뛰기</a>
      <div className="sr-only" role="status" aria-live="polite">{announced}</div>
      <ConsoleSidebar
        active={activeNav(route)}
        items={nav}
        homeHref={href({name: "overview"})}
        settingsHref={href({name: "settings"})}
        summary={s ? `미반영 변경 ${s.pending_changes}건` : status.error ? "서버 연결 오류" : "연결 확인 중"}
        run={run}
        report={done}
        theme={theme}
        setTheme={setTheme}
      />
      <SidebarInset className="ks-main">
        <MobileBar run={run} />
        <main className="content" id="main-content" tabIndex={-1}>
          <div className="content-body">
            <RunningContext.Provider value={live}>
              <Screen route={route} />
            </RunningContext.Provider>
          </div>
          <footer className="main-footer">
            <span className="main-footer-brand"><BrandMark size={16} />KubeSeek</span>
            <span>Team LGTM</span>
          </footer>
        </main>
        <Notices>
          {status.error && errorShown !== status.error.message && (
            <Notice alert onClose={() => setErrorShown(status.error?.message ?? "")}>
              <Info size={16} /><span>서버 연결 오류: {status.error.message}</span>
            </Notice>
          )}
          {s?.running && !isDismissed(`running:${s.running}`) && (
            <Notice tone="run" onClose={() => dismiss(`running:${s.running}`)}>
              <Activity size={16} />
              <div className="ks-notice-run">
                {running.data ? <RunProgress evaluation={running.data} label="평가 실행 중" /> : <span>평가 실행 중</span>}
                <a className="table-link mono" href={href({name: "record", id: s.running})}>{s.running}</a>
              </div>
            </Notice>
          )}
          {!s?.running && last && (last.state === "FAILED" || last.state === "CANCELED") && !isDismissed(`finished:${last.id}`) && (
            <Notice alert onClose={() => dismiss(`finished:${last.id}`)}>
              <Info size={16} /><span>{last.state === "FAILED" ? "마지막 평가가 실패했습니다" : "마지막 평가가 취소되었습니다"}{last.state === "FAILED" && last.error ? `: ${last.error}` : "."}<a className="table-link mono" href={href({name: "record", id: last.id})}>{last.id}</a></span>
            </Notice>
          )}
          {done && partial.data && partial.data.length > 0 && !isDismissed(`partial:${done.id}`) && (
            <Notice onClose={() => dismiss(`partial:${done.id}`)}>
              <Info size={16} /><span>일부 리소스 유형이 완전히 수집되지 않았습니다({partial.data.map(incompleteText).join(", ")}). 표시된 개수는 수집된 자산 기준입니다.<a className="table-link" href={href({name: "settings"})}>종류별 수집 상태</a></span>
            </Notice>
          )}
        </Notices>
      </SidebarInset>
      <Toaster theme={theme} richColors position="top-center" customAriaLabel="알림 (Alt+T로 이동)" />
    </SidebarProvider>
    </>
  );
}
