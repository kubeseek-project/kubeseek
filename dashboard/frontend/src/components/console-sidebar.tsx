import {FileDown, Moon, PanelLeftClose, PanelLeftOpen, Play, Settings, Sun, type LucideIcon} from "lucide-react";
import {Fragment} from "react";
import {Sidebar, useSidebar} from "@/components/ui/sidebar";
import type {Theme} from "@/lib/theme";
import {runLabel, type EvaluationRun} from "@/components/top-navigation";
import {ReportMenu} from "@/components/report-menu";
import type {Evaluation} from "@/api";

/** counter: a number shown next to the label when above 0; counterLabel names it for screen readers ("열린 성립 경로 3개"). */
export type NavItem = {id: string; label: string; icon: LucideIcon; href: string; counter?: number | null; counterLabel?: (n: number) => string};

type Props = {
  active: string;
  items: NavItem[];
  settingsHref: string;
  homeHref: string;
  summary: string;
  version?: string;
  run: EvaluationRun;
  /** The newest succeeded evaluation, whose report files the foot offers. */
  report?: Evaluation;
  theme: Theme;
  setTheme: (theme: Theme) => void;
};

/** The product logo (public/logo.png): a route through stations that turns into a K. */
export function BrandMark({size = 30}: {size?: number}) {
  return <img src={`${import.meta.env.BASE_URL}logo.png`} width={size} height={size} alt="" aria-hidden="true" draggable={false} />;
}

/**
 * One sidebar in two widths: labels (232px) or icons only (64px), switched with the
 * button at its foot and remembered in the sidebar cookie. A sheet on small screens.
 * It carries the shell's actions too: "지금 평가" under the brand; at the foot the server
 * line, the latest report, then the width switch with the theme and settings icons
 * (each screen refreshes its own data). There is no top bar on wide screens.
 */
export function ConsoleSidebar({active, items, settingsHref, homeHref, summary, version, run, report, theme, setTheme}: Props) {
  const {isMobile, open, setOpen, setOpenMobile} = useSidebar();
  const expanded = isMobile || open;
  const light = theme === "light";
  const themeLabel = light ? "다크 모드로 전환" : "라이트 모드로 전환";

  const go = (to: string) => {
    if (isMobile) setOpenMobile(false);
    window.location.hash = to;
  };
  const item = ({id, label, href: to, icon: Icon, counter, counterLabel}: NavItem) => (
    <button
      type="button"
      key={id}
      className="ks-nav-item"
      aria-current={active === id ? "page" : undefined}
      title={expanded ? undefined : label}
      onClick={() => go(to)}
    >
      <Icon size={18} aria-hidden="true" />
      <span className="ks-nav-label">{label}</span>
      {counter != null && counter > 0 && <b className="ks-nav-count" aria-label={counterLabel ? counterLabel(counter) : `${label} ${counter}개`}>{counter}</b>}
    </button>
  );
  const tool = (label: string, Icon: LucideIcon, onClick: () => void, pressed?: boolean, current?: boolean) => (
    <button type="button" className="ks-side-tool" aria-label={label} title={label} aria-pressed={pressed} aria-current={current ? "page" : undefined} onClick={onClick}>
      <Icon size={17} aria-hidden="true" />
    </button>
  );

  const body = (
    <div className="ks-side" data-expanded={expanded}>
      <button type="button" className="ks-brand" aria-label="KubeSeek 대시보드" onClick={() => go(homeHref)}>
        <span className="ks-brand-mark"><BrandMark /></span>
        <span className="ks-nav-label">KubeSeek</span>
      </button>
      <button
        type="button"
        className="ks-side-run"
        onClick={() => { if (isMobile) setOpenMobile(false); run.start(); }}
        disabled={run.disabled}
        aria-label={expanded ? undefined : runLabel(run)}
        title={run.running ? "실행 중인 평가가 있습니다" : expanded ? undefined : runLabel(run)}
      >
        <Play size={16} aria-hidden="true" />
        <span className="ks-nav-label">{runLabel(run)}</span>
      </button>
      <nav className="ks-nav" aria-label="메뉴">
        {items.map(item)}
      </nav>
      <div className="ks-side-foot">
        <div className="ks-side-status">
          {/* breaks only between the "·" parts, never inside one */}
          <span>{summary.split(" · ").map((part, i) => <Fragment key={i}>{i > 0 && " · "}<span className="ks-keep">{part}</span></Fragment>)}</span>
          {version && <span>kubeseek-server {version}</span>}
        </div>
        {report
          ? (
            <ReportMenu
              evaluation={report}
              side="right"
              trigger={(
                <button type="button" className="ks-nav-item" title={`최신 완료 평가 ${report.id}의 보고서 열기·내려받기`}>
                  <FileDown size={18} aria-hidden="true" />
                  <span className="ks-nav-label">최신 보고서</span>
                </button>
              )}
            />
          )
          : (
            <span className="ks-nav-item" aria-disabled="true" title="완료된 평가가 없습니다">
              <FileDown size={18} aria-hidden="true" />
              <span className="ks-nav-label">최신 보고서</span>
            </span>
          )}
        <div className="ks-side-tools">
          {!isMobile && (
            <button type="button" className="ks-nav-item ks-side-toggle" aria-label={open ? "메뉴 접기" : "메뉴 펼치기"} aria-expanded={open} title={open ? "메뉴 접기" : "메뉴 펼치기"} onClick={() => setOpen(!open)}>
              {open ? <PanelLeftClose size={18} aria-hidden="true" /> : <PanelLeftOpen size={18} aria-hidden="true" />}
            </button>
          )}
          {tool(themeLabel, light ? Moon : Sun, () => setTheme(light ? "dark" : "light"), light)}
          {tool("설정", Settings, () => go(settingsHref), undefined, active === "settings")}
        </div>
      </div>
    </div>
  );

  if (isMobile) return <Sidebar className="ks-sidebar">{body}</Sidebar>;
  return (
    <>
      <div className="ks-side-space" data-expanded={open} />
      <aside className="ks-side-fixed" data-expanded={open} aria-label="사이드 메뉴">{body}</aside>
    </>
  );
}
