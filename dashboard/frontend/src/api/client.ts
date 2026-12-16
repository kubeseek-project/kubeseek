// Client of kubeseek-server's /api/v1 (contracts/api/openapi.yaml).
// Types come from schema.d.ts, which `npm run gen:api` makes from the
// contract; the test `check:api` fails when the two drift apart.
import type {components, paths} from "./schema";

type Schemas = components["schemas"];
export type Evaluation = Schemas["Evaluation"];
export type EvaluationState = Evaluation["state"];
export type Summary = Schemas["Summary"];
export type Settings = Schemas["Settings"];
export type Status = Schemas["Status"];
export type DigestPath = Schemas["DigestPath"];
export type PathList = Schemas["PathList"];
export type AuditRecord = Schemas["AuditRecord"];
export type Value = DigestPath["value"];
export type Names = Schemas["Names"];
export type PathDetail = paths["/api/v1/evaluations/{id}/paths/{scenario}/{path}"]["get"]["responses"]["200"]["content"]["application/json"];
export type Asset = Schemas["Asset"];
export type AssetKind = Schemas["AssetKind"];
export type AssetList = Schemas["AssetList"];
export type AssetDetail = paths["/api/v1/evaluations/{id}/assets/{uid}"]["get"]["responses"]["200"]["content"]["application/json"];
export type Comparison = Schemas["Comparison"];
export type AssetChange = Schemas["AssetChange"];
export type Project = Schemas["Project"];
export type Exception = Schemas["Exception"];
export type ExceptionMatch = Schemas["ExceptionMatch"];
export type ExceptionRef = Schemas["ExceptionRef"];
export type PathAcceptance = Schemas["PathAcceptance"];
export type Remediation = Schemas["Remediation"];
export type ChecksSummary = Schemas["ChecksSummary"];
export type CheckRow = Schemas["CheckRow"];
export type CheckObject = Schemas["CheckObject"];
export type CheckFailure = Schemas["CheckFailure"];
export type CheckChange = Schemas["CheckChange"];
export type AcceptedTally = Schemas["AcceptedTally"];
export type CheckAcceptance = NonNullable<CheckRow["acceptance"]>;
export type LocalizedText = Schemas["LocalizedText"];
export type CheckResult = Schemas["CheckResult"];
export type ControlResult = Schemas["ControlResult"];
export type CheckTally = Schemas["CheckTally"];
export type FrameworkTally = Schemas["FrameworkTally"];
export type ChecksList = paths["/api/v1/evaluations/{id}/checks"]["get"]["responses"]["200"]["content"]["application/json"];
export type CheckDetail = paths["/api/v1/evaluations/{id}/checks/{check}"]["get"]["responses"]["200"]["content"]["application/json"];
export type FrameworkView = paths["/api/v1/evaluations/{id}/checks/frameworks/{fid}"]["get"]["responses"]["200"]["content"]["application/json"];
export type CheckObjectQuery = {result?: "PASS" | "FAIL" | "UNKNOWN"; ns?: string; q?: string; limit?: number; offset?: number};
/** Paths (ocsf, asff) or posture checks (checks-ocsf, checks-asff) as standard findings. */
export type ExportFormat = "ocsf" | "asff" | "checks-ocsf" | "checks-asff";
export type AsffTarget = {aws_account_id: string; region: string; product_arn: string};

export const FILES = [
  "report.html", "report.json", "report.json.summary.txt", "digest.json", "connections.json",
  "action-recommendations.json", "checks.json", "runner.json", "report.json.progress.jsonl", "snapshot.json", "supplement.json",
] as const;
export type FileName = (typeof FILES)[number];

/** An error the server answered with ({"error": {code, message}}), or a transport failure. */
export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

type Fetch = (input: string, init?: RequestInit) => Promise<Response>;

function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? "?" + s : "";
}

const seg = encodeURIComponent;

export function createClient(base = "api/v1/", fetcher: Fetch = (input, init) => fetch(input, init)) {
  async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    let response: Response;
    try {
      response = await fetcher(base + path, {
        method,
        headers: body === undefined ? {Accept: "application/json"} : {Accept: "application/json", "Content-Type": "application/json"},
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store",
        signal,
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      throw new ApiError(0, "network", "서버에 연결하지 못했습니다.");
    }
    const text = await response.text();
    let data: unknown = undefined;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        throw new ApiError(response.status, "bad_response", `서버가 JSON이 아닌 응답을 보냈습니다 (HTTP ${response.status}).`);
      }
    }
    if (!response.ok) {
      const e = (data as {error?: {code?: unknown; message?: unknown}} | undefined)?.error;
      const code = typeof e?.code === "string" ? e.code : "http_" + response.status;
      const message = typeof e?.message === "string" ? e.message : `요청이 실패했습니다 (HTTP ${response.status}).`;
      throw new ApiError(response.status, code, message);
    }
    return data as T;
  }

  return {
    status: (signal?: AbortSignal) => request<Status>("GET", "status", undefined, signal),
    scenarios: (signal?: AbortSignal) => request<unknown>("GET", "scenarios", undefined, signal),
    evaluations: (opts: {limit?: number; before?: string} = {}, signal?: AbortSignal) =>
      request<{evaluations: Evaluation[]}>("GET", "evaluations" + query(opts), undefined, signal),
    evaluation: (id: string, signal?: AbortSignal) => request<Evaluation>("GET", `evaluations/${seg(id)}`, undefined, signal),
    start: () => request<Evaluation>("POST", "evaluations"),
    cancel: (id: string) => request<void>("POST", `evaluations/${seg(id)}/cancel`),
    remove: (id: string) => request<void>("DELETE", `evaluations/${seg(id)}`),
    paths: (id: string, filter: {value?: Value; scenario?: string} = {}, signal?: AbortSignal) =>
      request<PathList>("GET", `evaluations/${seg(id)}/paths` + query(filter), undefined, signal),
    path: (id: string, scenario: string, path: string, signal?: AbortSignal) =>
      request<PathDetail>("GET", `evaluations/${seg(id)}/paths/${seg(scenario)}/${seg(path)}`, undefined, signal),
    recommendations: (id: string, signal?: AbortSignal) =>
      request<unknown>("GET", `evaluations/${seg(id)}/recommendations`, undefined, signal),
    identityChains: (id: string, signal?: AbortSignal) =>
      request<unknown>("GET", `evaluations/${seg(id)}/identity-chains`, undefined, signal),
    checks: (id: string, signal?: AbortSignal) => request<ChecksList>("GET", `evaluations/${seg(id)}/checks`, undefined, signal),
    check: (id: string, check: string, opts: CheckObjectQuery = {}, signal?: AbortSignal) =>
      request<CheckDetail>("GET", `evaluations/${seg(id)}/checks/${seg(check)}` + query(opts), undefined, signal),
    framework: (id: string, fid: string, signal?: AbortSignal) =>
      request<FrameworkView>("GET", `evaluations/${seg(id)}/checks/frameworks/${seg(fid)}`, undefined, signal),
    settings: (signal?: AbortSignal) => request<Settings>("GET", "settings", undefined, signal),
    saveSettings: (settings: Settings) => request<Settings>("PUT", "settings", settings),
    audit: (opts: {limit?: number; before?: number} = {}, signal?: AbortSignal) =>
      request<{records: AuditRecord[]}>("GET", "audit" + query(opts), undefined, signal),
    fileURL: (id: string, name: FileName) => `${base}evaluations/${seg(id)}/files/${seg(name)}`,
    assets: (id: string, signal?: AbortSignal) => request<AssetList>("GET", `evaluations/${seg(id)}/assets`, undefined, signal),
    asset: (id: string, uid: string, signal?: AbortSignal) =>
      request<AssetDetail>("GET", `evaluations/${seg(id)}/assets/${seg(uid)}`, undefined, signal),
    /** excludeInfra (checks exports only) leaves out the objects the engine marked as node infrastructure. */
    exportURL: (id: string, format: ExportFormat, asff?: AsffTarget, excludeInfra = false) =>
      `${base}evaluations/${seg(id)}/export/${format}` + query({
        ...(format.endsWith("asff") && asff ? asff : {}),
        ...(excludeInfra && format.startsWith("checks-") ? {infra: "exclude"} : {}),
      }),
    /** The posture checks as the CLI writes them in CSV, with the approved check exceptions. */
    checksCsvURL: (id: string, lang: "ko" | "en" = "ko", excludeInfra = false) =>
      `${base}evaluations/${seg(id)}/export/checks-csv` + query({lang, ...(excludeInfra ? {infra: "exclude"} : {})}),
    comparison: (baseID: string, head: string, signal?: AbortSignal) =>
      request<Comparison>("GET", "comparisons" + query({base: baseID, head}), undefined, signal),
    projects: (signal?: AbortSignal) => request<{projects: Project[]}>("GET", "projects", undefined, signal),
    addProject: (p: {name: string; namespaces: string[]; labels: Record<string, string>}) => request<Project>("POST", "projects", p),
    removeProject: (id: string) => request<void>("DELETE", `projects/${seg(id)}`),
    exceptions: (signal?: AbortSignal) => request<{exceptions: Exception[]}>("GET", "exceptions", undefined, signal),
    requestException: (x: ({path_key: string; match?: ExceptionMatch} | {check: string; object?: ExceptionRef}) & {label?: string; reason: string; expires_at: string}) =>
      request<Exception>("POST", "exceptions", x),
    decideException: (id: string, operation: "approve" | "revoke") => request<Exception>("PATCH", `exceptions/${seg(id)}`, {operation}),
    remediations: (signal?: AbortSignal) => request<{remediations: Remediation[]}>("GET", "remediations", undefined, signal),
    setRemediation: (r: {key: string; label?: string; status: Remediation["status"]; note?: string}) => request<Remediation>("PUT", "remediations", r),
  };
}

export type Client = ReturnType<typeof createClient>;
