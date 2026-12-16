import {createContext, useContext, useEffect, useRef, useState, type MouseEvent, type ReactNode, type RefObject} from "react";
import {Clock3, Database, type LucideIcon} from "lucide-react";
import {ErrorNotice} from "@/components/notices";
import {Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle} from "@/components/ui/empty";
import {Select, SelectContent, SelectItem, SelectTrigger, SelectValue} from "@/components/ui/select";
import type {Evaluation, Summary, Value} from "@/api/client";
import {finished, PHASE_LABEL, phaseText, SHOWN_VALUES, STATE_LABEL, VALUE_LABEL} from "@/lib/format";
import {isPeriod, lastDays, localDay, PERIODS, type DayRange, type Period} from "@/lib/period";
import {effectLabel} from "@/lib/effects";

/** An effect by its Korean name, the engine's code beside it; the code alone when it has no name. */
export function EffectName({code}: {code?: string}) {
  if (!code) return <>—</>;
  const label = effectLabel(code);
  return label === code ? <code>{code}</code> : <span className="ks-effect-name">{label} <code>{code}</code></span>;
}

export function PageIntro({title, children, actions}: {title: string; children?: ReactNode; actions?: ReactNode}) {
  return (
    <div className="page-intro">
      <div>
        <h1>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {actions && <div className="ks-actions">{actions}</div>}
    </div>
  );
}

export function Panel({title, extra, children, className = ""}: {title: string; extra?: ReactNode; children: ReactNode; className?: string}) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading"><h2>{title}</h2>{extra}</div>
      {children}
    </section>
  );
}

export function ValueBadge({value}: {value: Value}) {
  return <span className={`ks-value ${value.toLowerCase()}`}>{VALUE_LABEL[value]}</span>;
}

/** Phases that come after the engine has evaluated every path. */
const AFTER_ENGINE = new Set(["checks", "digest", "recommend", "upload"]);

/**
 * A running evaluation's progress as a bar: it fills with the engine's path count, stays
 * full for the phases after it, and slides while the input is read (no count yet). A
 * succeeded evaluation shows the full bar as 완료 with every path counted.
 */
export function RunProgress({evaluation: e, label}: {evaluation: Pick<Evaluation, "state" | "phase" | "progress" | "summary">; label?: string}) {
  const done = e.state === "SUCCEEDED";
  const total = e.summary ? e.summary.paths.TRUE + e.summary.paths.FALSE + e.summary.paths.UNKNOWN : 0;
  const p = done ? (total ? {completed_paths: total, total_paths: total} : undefined)
    : e.phase === "engine" && e.progress && e.progress.total_paths > 0 ? e.progress : undefined;
  const pct = done ? 100 : p ? Math.min(100, Math.floor((p.completed_paths / p.total_paths) * 100)) : e.phase && AFTER_ENGINE.has(e.phase) ? 100 : null;
  const phase = done ? STATE_LABEL.SUCCEEDED : e.phase ? PHASE_LABEL[e.phase] ?? e.phase : STATE_LABEL[e.state];
  return (
    <div className={done ? "ks-run done" : "ks-run"}>
      <div className="ks-run-label">
        <span>{label ? `${label} · ` : ""}{phase}</span>
        {p && <span className="ks-run-count">{p.completed_paths}/{p.total_paths} · {pct}%</span>}
      </div>
      <div className="ks-run-track" role="progressbar" aria-label="평가 진행" aria-valuemin={0} aria-valuemax={100}
        aria-valuenow={pct ?? undefined} aria-valuetext={done ? phase : phaseText(e) || phase} data-indeterminate={pct === null || undefined}>
        <span className="ks-run-fill" style={pct === null ? undefined : {width: `${pct}%`}} />
      </div>
    </div>
  );
}

export function StateBadge({evaluation}: {evaluation: Pick<Evaluation, "state" | "phase" | "progress">}) {
  const phase = evaluation.state === "RUNNING" && evaluation.phase ? ` · ${phaseText(evaluation)}` : "";
  return <span className={`ks-state ${evaluation.state.toLowerCase()}`}>{STATE_LABEL[evaluation.state]}{phase}</span>;
}

export function SummaryBar({summary}: {summary: Summary}) {
  const total = SHOWN_VALUES.reduce((n, v) => n + summary.paths[v], 0);
  return (
    <div className="ks-summary">
      <div className="ks-bar" role="img" aria-label={SHOWN_VALUES.map(v => `${VALUE_LABEL[v]} ${summary.paths[v]}`).join(", ")}>
        {total > 0 && SHOWN_VALUES.map(v => summary.paths[v] > 0 && <i key={v} className={v.toLowerCase()} style={{width: `${(summary.paths[v] / total) * 100}%`, minWidth: 3}} />)}
      </div>
      <div className="ks-summary-counts">
        {SHOWN_VALUES.map(v => <span key={v}><ValueBadge value={v} /> <b>{summary.paths[v]}</b></span>)}
        <span className="ks-muted">시나리오 {summary.scenarios}개</span>
      </div>
    </div>
  );
}

export function Counts({summary}: {summary?: Summary}) {
  if (!summary) return <span className="ks-muted">—</span>;
  return (
    <span className="ks-counts">
      {SHOWN_VALUES.map(v => <span key={v} title={VALUE_LABEL[v]} className={`ks-value ${v.toLowerCase()}`}>{summary.paths[v]}</span>)}
    </span>
  );
}

/**
 * When a list shows another page: back to its first row. The list's own scroll
 * box goes to the top, and if the list's top has scrolled out of view the page
 * brings it back. Not on the first render.
 */
export function useTopOnPage(box: RefObject<HTMLElement | null>, page: unknown) {
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    const el = box.current;
    if (!el) return;
    el.scrollTop = 0;
    if (el.getBoundingClientRect().top < 0) {
      const smooth = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      el.scrollIntoView({block: "start", behavior: smooth ? "smooth" : "auto"});
    }
  }, [box, page]);
}

export function NoData({title, children, icon: Icon = Database}: {title: string; children?: ReactNode; icon?: LucideIcon}) {
  return (
    <Empty className="empty-state">
      <EmptyHeader>
        <EmptyMedia variant="icon"><Icon /></EmptyMedia>
        <EmptyTitle>{title}</EmptyTitle>
        {children && <EmptyDescription>{children}</EmptyDescription>}
      </EmptyHeader>
    </Empty>
  );
}

/** A failed read floats in the notice corner (ErrorNotice), as every warning does. */
export function ErrorNote({error, children}: {error: Error | undefined; children?: string}) {
  if (!error) return null;
  return <ErrorNotice text={`${children ? children + " " : ""}${error.message}`} />;
}

/** A form or filter field's drop-down: the shared menu (it shows at most 8 options and scrolls the rest),
 *  in place of a native select, which cannot cap its list. An empty value shows the placeholder. */
export function FieldSelect({label, value, onChange, options, placeholder, className, title, disabled}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: {value: string; label: ReactNode}[];
  placeholder?: string;
  className?: string;
  title?: string;
  disabled?: boolean;
}) {
  return (
    <Select value={value} onValueChange={onChange} disabled={disabled}>
      <SelectTrigger aria-label={label} title={title} className={className ? `field-select ${className}` : "field-select"}><SelectValue placeholder={placeholder} /></SelectTrigger>
      <SelectContent className="field-select-menu" align="start" sideOffset={4}>
        {options.map(o => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
      </SelectContent>
    </Select>
  );
}

export function Picker({value, onChange, items, label}: {value: string; onChange: (v: string) => void; items: {value: string; label: string}[]; label: string}) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label} className="picker"><SelectValue /></SelectTrigger>
      <SelectContent>{items.map(i => <SelectItem key={i.value} value={i.value}>{i.label}</SelectItem>)}</SelectContent>
    </Select>
  );
}

const SIDE_LABEL: Record<string, string> = {base: "기준(이전) 평가", head: "비교(최근) 평가"};

/** Comparison warnings, compact: "incomplete kinds" lists collapse to a count with the kinds on demand. */
/** The server's comparison warnings that are fixed sentences, in Korean. */
const COMPARE_NOTE: Record<string, string> = {
  "the posture check catalogs differ: a check change may come from a changed check, not from the cluster": "두 평가의 설정 점검 목록(카탈로그)이 다릅니다. 점검 변화가 클러스터가 아니라 점검 자체의 변경에서 왔을 수 있습니다.",
  "the Pod Security Standards versions differ: a check change may come from the version": "두 평가의 Pod Security Standards 버전이 다릅니다. 점검 변화가 버전 차이에서 왔을 수 있습니다.",
  "one of the evaluations has no posture check results: checks not compared": "두 평가 중 하나에 설정 점검 결과가 없어 설정 점검은 비교하지 않았습니다.",
};

export function CompareWarnings({warnings}: {warnings: string[]}) {
  if (!warnings.length) return null;
  return (
    <div className="ks-compare-warnings">
      {warnings.map((w, i) => {
        const m = /^(base|head) snapshot has incomplete kinds: (.*)$/.exec(w);
        if (!m) return <p key={i} className="panel-note">{COMPARE_NOTE[w] ?? w}</p>;
        const kinds = m[2].split(", ").map(k => k.replace(/=[A-Z_]+$/, "").split("::").pop() ?? k);
        return (
          <details key={i} className="panel-note">
            <summary>{SIDE_LABEL[m[1]]} 스냅샷에 수집을 끝내지 못한 자산 유형 {kinds.length}개 — 이 유형의 변경은 비교에 빠질 수 있습니다</summary>
            <p className="mono">{kinds.join(", ")}</p>
          </details>
        );
      })}
    </div>
  );
}

/**
 * The running evaluation as the shell last read it, and a way to make the
 * shell look again (after a screen starts or cancels one). Screens show this
 * copy of a running evaluation, so their progress is the notice's progress.
 */
export const RunningContext = createContext<{evaluation: Evaluation | null; refresh: () => void}>({evaluation: null, refresh: () => {}});
export const useRunning = () => useContext(RunningContext);

/** e, or the shell's copy of it while it runs; a finished e is newer than any running copy. */
export function useLive<T extends Evaluation | null | undefined>(e: T): T | Evaluation {
  const {evaluation} = useRunning();
  return e && !finished(e.state) && evaluation && evaluation.id === e.id ? evaluation : e;
}

const LOGO = `${import.meta.env.BASE_URL}logo.png`;

/** A part of a screen waiting for its data: the logo turning. */
export function Loading() {
  return <div className="ks-loading" role="status"><img src={LOGO} alt="" draggable={false} /><span>불러오는 중…</span></div>;
}

/** The whole page until the server first answers; index.html shows the same before the app loads. */
export function Splash({leaving = false}: {leaving?: boolean}) {
  // the turn goes on from where index.html's splash, started with the page, had it
  const [delay] = useState(() => `-${Math.round(performance.now())}ms`);
  return <div className={leaving ? "ks-splash leaving" : "ks-splash"} role="status" aria-label="불러오는 중" aria-hidden={leaving || undefined}><img src={LOGO} alt="" draggable={false} style={{animationDelay: delay}} /><span>KubeSeek</span></div>;
}

/** A click anywhere on a date input opens its calendar, not only on the small icon (typing still works). */
function openPicker(e: MouseEvent<HTMLInputElement>) {
  try {
    e.currentTarget.showPicker?.();
  } catch {
    // a browser that refuses keeps its own icon
  }
}

const RANGE_PRESETS: {days: number | null; label: string}[] = [{days: 7, label: "7일"}, {days: 30, label: "30일"}, {days: 90, label: "90일"}, {days: null, label: "전체"}];

/**
 * From one day to another, both kept: two date inputs, an empty one leaving that end open, and the
 * last 7, 30 or 90 days or everything a click away.
 */
export function DayRangePicker({value, onChange, label = "조회 기간"}: {value: DayRange; onChange: (r: DayRange) => void; label?: string}) {
  const today = localDay(Date.now());
  return (
    <span className="ks-range" role="group" aria-label={label}>
      <Clock3 size={16} aria-hidden="true" />
      <input type="date" className="ks-range-input" aria-label="시작일" value={value.from} max={value.to || today}
        onClick={openPicker} onChange={e => onChange({...value, from: e.target.value})} />
      <span className="ks-range-sep" aria-hidden="true">~</span>
      <input type="date" className="ks-range-input" aria-label="종료일" value={value.to} min={value.from || undefined} max={today}
        onClick={openPicker} onChange={e => onChange({...value, to: e.target.value})} />
      <span className="ks-trend-groups ks-range-presets">
        {RANGE_PRESETS.map(p => {
          const r = lastDays(p.days);
          return <button key={p.label} type="button" aria-pressed={r.from === value.from && r.to === value.to} title={p.days === null ? "처음 평가부터 오늘까지" : `오늘까지 ${p.days}일`} onClick={() => onChange(r)}>{p.label}</button>;
        })}
      </span>
    </span>
  );
}

/** 최근 24시간 · 7일 · 30일 · 전체 기간: how far back the evaluations are shown. */
export function PeriodPicker({value, onChange, label = "조회 기간"}: {value: Period; onChange: (p: Period) => void; label?: string}) {
  return (
    <span className="scope-controls ks-period"><Clock3 size={16} aria-hidden="true" /><Picker value={value} onChange={v => { if (isPeriod(v)) onChange(v); }} label={label} items={PERIODS} /></span>
  );
}