// Posture checks as the screen shows them. The engine judged every check
// and control (checks.json); these helpers only pick its words, count and
// sort its results. Nothing here decides PASS or FAIL.
import type {CheckResult, CheckRow, CheckTally, ControlResult, FrameworkTally, LocalizedText} from "@/api/client";
import type {CheckFilter} from "@/lib/route";

/** The engine's text in Korean, its English when the Korean is empty. */
export function pick(t: LocalizedText | undefined): string {
  if (!t) return "";
  return t.ko || t.en;
}

export const RESULT_LABEL: Record<CheckResult | ControlResult, string> = {
  PASS: "양호",
  FAIL: "취약",
  UNKNOWN: "판단 불가",
  NOT_APPLICABLE: "해당 없음",
  NOT_ASSESSED: "도구로 판정하지 않음",
};

export const SEVERITY_LABEL: Record<string, string> = {HIGH: "높음", MEDIUM: "중간", LOW: "낮음"};
export const LEVEL_LABEL: Record<string, string> = {baseline: "Baseline", restricted: "Restricted"};
const SEVERITY_ORDER: Record<string, number> = {HIGH: 0, MEDIUM: 1, LOW: 2};
const RESULT_ORDER: Record<string, number> = {FAIL: 0, UNKNOWN: 1, PASS: 2, NOT_APPLICABLE: 3};

/** Groups in the order the design lists them; groups the engine adds later go last. */
export const GROUP_ORDER = ["pod-security", "resources", "network", "rbac", "service-account", "image", "secrets"];

export function groupRank(id: string): number {
  const i = GROUP_ORDER.indexOf(id);
  return i < 0 ? GROUP_ORDER.length : i;
}

export const FRAMEWORK_NAME: Record<string, string> = {"isms-p": "ISMS-P", "nist-800-53": "NIST SP 800-53"};

/** pass ÷ (pass + fail); null when nothing was judged either way. */
export function passRate(t: {pass: number; fail: number}): number | null {
  const judged = t.pass + t.fail;
  return judged ? t.pass / judged : null;
}

/** (pass + fail) ÷ (pass + fail + unknown): how much the tool could judge; null with nothing to judge. */
export function coverage(t: {pass: number; fail: number; unknown: number}): number | null {
  const all = t.pass + t.fail + t.unknown;
  return all ? (t.pass + t.fail) / all : null;
}

export function percent(x: number | null): string {
  return x === null ? "—" : `${Math.round(x * 100)}%`;
}

/** A failing check with a failing object on a TRUE path. */
export function linked(row: Pick<CheckRow, "result" | "paths">): boolean {
  return row.result === "FAIL" && row.paths.length > 0;
}

/** The default order: on a path first, then by severity, then by failing objects; results fail → unknown → pass → n/a. */
export function sortChecks(rows: CheckRow[]): CheckRow[] {
  return [...rows].sort((a, b) =>
    (RESULT_ORDER[a.result] ?? 9) - (RESULT_ORDER[b.result] ?? 9)
    || Number(linked(b)) - Number(linked(a))
    || (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
    || b.counts.fail - a.counts.fail
    || a.id.localeCompare(b.id));
}

export type CheckSortKey = "title" | "group" | "level" | "severity" | "result" | "objects" | "paths";
export type CheckSort = {key: CheckSortKey; direction: "asc" | "desc"} | null;

/** What a column sorts by. Ascending puts high severity, failures and the most failing objects or paths first; null sorts last either way. */
function sortValue(r: CheckRow, key: CheckSortKey): string | number | null {
  switch (key) {
    case "title": return pick(r.title) || r.id;
    case "group": return groupRank(r.group);
    case "level": return r.level === "baseline" ? 0 : r.level === "restricted" ? 1 : null;
    case "severity": return SEVERITY_ORDER[r.severity] ?? null;
    case "result": return RESULT_ORDER[r.result] ?? null;
    case "objects": return r.counts.pass + r.counts.fail + r.counts.unknown ? -(r.counts.fail * 1e6 + r.counts.unknown * 1e3 + r.counts.pass) : null;
    case "paths": return r.paths.length ? -r.paths.length : null;
  }
}

/** The default order (sortChecks), then by the chosen column; ties keep the default order. */
export function sortChecksBy(rows: CheckRow[], sort: CheckSort): CheckRow[] {
  const base = sortChecks(rows);
  if (!sort) return base;
  const rank = new Map(base.map((r, i) => [r.id, i]));
  const dir = sort.direction === "asc" ? 1 : -1;
  return [...base].sort((a, b) => {
    const l = sortValue(a, sort.key), r = sortValue(b, sort.key);
    if (l === null && r !== null) return 1;
    if (r === null && l !== null) return -1;
    const c = l === null || r === null ? 0 : typeof l === "number" && typeof r === "number" ? l - r : String(l).localeCompare(String(r), "ko", {numeric: true});
    return c * dir || rank.get(a.id)! - rank.get(b.id)!;
  });
}
/**
 * A failing check whose failing objects the engine all marked as node infrastructure (CNI and
 * kube-proxy DaemonSets with host access, control plane Pods): set apart like the paths that start there.
 */
export function infraOnly(row: Pick<CheckRow, "result" | "counts" | "infrastructure">): boolean {
  return row.result === "FAIL" && row.infrastructure > 0 && row.infrastructure >= row.counts.fail;
}

/** The checks the filters keep. q matches the id, an alias or either title; fully accepted checks only with accepted=show, infraOnly ones only with infra=show. */
export function filterChecks(rows: CheckRow[], f: CheckFilter): CheckRow[] {
  const q = f.q?.trim().toLowerCase();
  return rows.filter(r =>
    (!f.result || r.result === f.result)
    && (!f.group || r.group === f.group)
    && (!f.level || r.level === f.level)
    && (!f.severity || r.severity === f.severity)
    && (!f.linked || linked(r))
    && (f.accepted === "show" || r.acceptance?.state !== "accepted")
    && (f.infra === "show" || !infraOnly(r))
    && (!q || [r.id, ...r.aliases, r.title.ko, r.title.en].some(s => s.toLowerCase().includes(q))));
}

/** Check counts of a list of rows, as the summary line shows them for a filtered view. */
export function tally(rows: Pick<CheckRow, "result">[]): CheckTally {
  const t: CheckTally = {pass: 0, fail: 0, unknown: 0, not_applicable: 0};
  for (const r of rows) {
    if (r.result === "PASS") t.pass++;
    else if (r.result === "FAIL") t.fail++;
    else if (r.result === "UNKNOWN") t.unknown++;
    else t.not_applicable++;
  }
  return t;
}

/** Controls the tool judged: every control but NOT_ASSESSED. */
export function judgedControls(t: FrameworkTally): number {
  return t.pass + t.fail + t.unknown + t.not_applicable;
}

/**
 * Failing checks no exception wholly accepts, in the default order: what to fix first. Node infrastructure
 * only ones are left out unless withInfra (the settings default to show them).
 */
export function checksToFix(rows: CheckRow[], withInfra = false): CheckRow[] {
  return sortChecks(rows).filter(r => r.result === "FAIL" && r.acceptance?.state !== "accepted" && (withInfra || !infraOnly(r)));
}

/** The open (not wholly accepted) failing checks that are node infrastructure only. */
export function infraChecks(rows: CheckRow[]): CheckRow[] {
  return sortChecks(rows).filter(r => infraOnly(r) && r.acceptance?.state !== "accepted");
}

/** How many of those checks there are at each severity, highest first. */
export function severityCounts(rows: Pick<CheckRow, "severity">[]): {severity: string; n: number}[] {
  return Object.keys(SEVERITY_LABEL).map(severity => ({severity, n: rows.filter(r => r.severity === severity).length}));
}