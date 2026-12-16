// Hash routes, so the server needs no fallback for client-side paths.
//   #/                                      dashboard
//   #/graph                                 security graph of the latest finished evaluation
//   #/recommendations                       action recommendation of the latest evaluation
//   #/evaluations                           evaluation list
//   #/evaluations/{id}/record               run record of one evaluation (any state)
//   #/evaluations/{id}?value=&scenario=&q=  security graph of one evaluation (view=chains: its identity chains)
//   #/evaluations/{id}/paths/{scenario}/{path}?value=&scenario=&q=
//                                           the same, one path's detail open
//   #/evaluations/{id}/recommendations      action recommendation
//   #/checks                                posture checks of the latest evaluation that has them
//   #/evaluations/{id}/checks?result=&group=&level=&severity=&q=&linked=&accepted=&infra=&fw=
//                                           posture checks of one evaluation (fw: a framework's mapping view)
//   #/evaluations/{id}/checks/{check}?...   the same, one check's detail open
//   #/settings                              automatic evaluation and audit
//   #/assets?tab=&evaluation=&uid=&kind=    asset structure and inventory
//   #/reports                               reports and exports
//   #/operations?tab=&base=&head=           projects, exceptions, trend, comparison (base/head: the two evaluations it opens with), audit

/**
 * accepted: "show" lists the paths an approved exception fully accepts; they are left out by default.
 * infra: "show" adds the paths that start in node infrastructure, drawn apart; left out by default.
 * view: "chains" shows the evaluation's identity chains in place of its path list.
 */
export type PathFilter = {value?: string; scenario?: string; q?: string; project?: string; ns?: string; accepted?: string; infra?: string; view?: string};
export type AssetTab = "overview" | "resources";
export type OperationsTab = "projects" | "exceptions" | "trend" | "compare" | "schedules" | "audit" | "exposure";
export type RecommendationsTab = "candidates" | "paths" | "unranked";
/**
 * linked: "1" keeps the checks with a failing object on a TRUE path. accepted: "show" lists the checks
 * approved exceptions accept every failing object of; they are left out by default. infra: "show" lists the failing checks
 * whose failing objects are all node infrastructure; left out by default. fw: a framework id shows its mapping view.
 */
export type CheckFilter = {result?: string; group?: string; level?: string; severity?: string; q?: string; linked?: string; accepted?: string; infra?: string; fw?: string};
export type Route =
  | {name: "overview"}
  | {name: "assets"; tab?: AssetTab; evaluation?: string; uid?: string; kind?: string}
  | {name: "reports"}
  | {name: "operations"; tab?: OperationsTab; base?: string; head?: string}
  | {name: "graph"}
  | {name: "latest-recommendations"}
  | {name: "evaluations"}
  | {name: "record"; id: string}
  | {name: "evaluation"; id: string; filter: PathFilter}
  | {name: "recommendations"; id: string; criterion?: string; tab?: RecommendationsTab}
  | {name: "latest-checks"}
  | {name: "checks"; id: string; filter: CheckFilter; check?: string}
  | {name: "path"; id: string; scenario: string; path: string; filter: PathFilter}
  | {name: "settings"}
  | {name: "not-found"; hash: string};

export const OPERATIONS_TABS: OperationsTab[] = ["projects", "exceptions", "trend", "compare", "schedules", "audit", "exposure"];
export const RECOMMENDATIONS_TABS: RecommendationsTab[] = ["candidates", "paths", "unranked"];

function decode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#/, "");
  const [pathPart, queryPart = ""] = raw.split("?", 2);
  const parts = pathPart.split("/").filter(Boolean).map(decode);
  if (parts.some(p => p === null)) return {name: "not-found", hash};
  const p = parts as string[];
  const q = new URLSearchParams(queryPart);
  const opt = (k: string) => q.get(k) || undefined;
  const filter = (): PathFilter => ({value: opt("value"), scenario: opt("scenario"), q: opt("q"), project: opt("project"), ns: opt("ns"), accepted: opt("accepted"), infra: opt("infra"), view: opt("view") === "chains" ? "chains" : undefined});
  if (p.length === 0) return {name: "overview"};
  if (p.length === 1 && p[0] === "settings") return {name: "settings"};
  if (p.length === 1 && p[0] === "assets") {
    const tab = opt("tab");
    return {name: "assets", tab: tab === "overview" || tab === "resources" ? tab : undefined, evaluation: opt("evaluation"), uid: opt("uid"), kind: opt("kind")};
  }
  if (p.length === 1 && p[0] === "reports") return {name: "reports"};
  if (p.length === 1 && p[0] === "operations") {
    const tab = opt("tab");
    return {name: "operations", tab: OPERATIONS_TABS.includes(tab as OperationsTab) ? (tab as OperationsTab) : undefined, base: opt("base"), head: opt("head")};
  }
  if (p.length === 1 && p[0] === "graph") return {name: "graph"};
  if (p.length === 1 && p[0] === "recommendations") return {name: "latest-recommendations"};
  if (p.length === 1 && p[0] === "checks") return {name: "latest-checks"};
  if (p[0] !== "evaluations") return {name: "not-found", hash};
  if (p.length === 1) return {name: "evaluations"};
  const id = p[1];
  if (p.length === 2) return {name: "evaluation", id, filter: filter()};
  if (p.length === 3 && p[2] === "record") return {name: "record", id};
  if (p.length === 3 && p[2] === "recommendations") return {name: "recommendations", id, criterion: opt("criterion"), tab: RECOMMENDATIONS_TABS.includes(opt("tab") as RecommendationsTab) ? (opt("tab") as RecommendationsTab) : undefined};
  if (p.length === 5 && p[2] === "paths") return {name: "path", id, scenario: p[3], path: p[4], filter: filter()};
  const checkFilter = (): CheckFilter => ({result: opt("result"), group: opt("group"), level: opt("level"), severity: opt("severity"), q: opt("q"), linked: opt("linked"), accepted: opt("accepted"), infra: opt("infra"), fw: opt("fw")});
  if (p.length === 3 && p[2] === "checks") return {name: "checks", id, filter: checkFilter()};
  if (p.length === 4 && p[2] === "checks") return {name: "checks", id, filter: checkFilter(), check: p[3]};
  return {name: "not-found", hash};
}

const seg = encodeURIComponent;

function withQuery(path: string, params: Record<string, string | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

export function href(route: Route): string {
  switch (route.name) {
    case "overview": return "#/";
    case "graph": return "#/graph";
    case "latest-recommendations": return "#/recommendations";
    case "latest-checks": return "#/checks";
    case "checks": return withQuery(`#/evaluations/${seg(route.id)}/checks${route.check ? "/" + seg(route.check) : ""}`, route.filter);
    case "evaluations": return "#/evaluations";
    case "record": return `#/evaluations/${seg(route.id)}/record`;
    case "evaluation": return withQuery(`#/evaluations/${seg(route.id)}`, route.filter);
    case "recommendations": return withQuery(`#/evaluations/${seg(route.id)}/recommendations`, {criterion: route.criterion, tab: route.tab});
    case "path": return withQuery(`#/evaluations/${seg(route.id)}/paths/${seg(route.scenario)}/${seg(route.path)}`, route.filter);
    case "settings": return "#/settings";
    case "assets": return withQuery("#/assets", {tab: route.tab, evaluation: route.evaluation, uid: route.uid, kind: route.kind});
    case "reports": return "#/reports";
    case "operations": return withQuery("#/operations", {tab: route.tab, base: route.base, head: route.head});
    case "not-found": return route.hash || "#/";
  }
}
