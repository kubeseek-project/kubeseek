import type {AuditRecord, EvaluationState, Value} from "../api/client.ts";

const two = (n: number) => String(n).padStart(2, "0");

/** Local date and time, "2026-12-07 17:02:45"; "—" for none or bad input. */
export function dateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

/** "1시간 2분", "3분 4초", "12초"; "—" when either end is missing. */
export function duration(from: string | null | undefined, to: string | null | undefined): string {
  if (!from || !to) return "—";
  const ms = Date.parse(to) - Date.parse(from);
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}초`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}분 ${s % 60}초`;
  return `${Math.floor(m / 60)}시간 ${m % 60}분`;
}

/** How long ago: "방금", "12분 전", "5시간 전", "3일 전"; "—" for none or bad input. */
export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const ms = now - Date.parse(iso);
  if (!Number.isFinite(ms)) return "—";
  const m = Math.floor(Math.max(0, ms) / 60000);
  if (m < 1) return "방금";
  if (m < 60) return `${m}분 전`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}시간 전`;
  return `${Math.floor(h / 24)}일 전`;
}

export const STATE_LABEL: Record<EvaluationState, string> = {
  QUEUED: "대기",
  RUNNING: "실행 중",
  SUCCEEDED: "완료",
  FAILED: "실패",
  CANCELED: "취소됨",
};

export const PHASE_LABEL: Record<string, string> = {
  input: "입력 불러오는 중",
  engine: "경로 평가 중",
  digest: "결과 정리 중",
  checks: "설정 점검 중",
  recommend: "조치 추천 계산 중",
  upload: "결과 업로드 중",
};

/** A running evaluation's phase, with the engine's path count while it evaluates paths. */
export function phaseText(e: {phase?: string; progress?: {completed_paths: number; total_paths: number}}): string {
  if (!e.phase) return "";
  const label = PHASE_LABEL[e.phase] ?? e.phase;
  const p = e.phase === "engine" ? e.progress : undefined;
  return p && p.total_paths > 0 ? `${label} ${p.completed_paths}/${p.total_paths} (${Math.floor((p.completed_paths / p.total_paths) * 100)}%)` : label;
}

export const TRIGGER_LABEL: Record<string, string> = {MANUAL: "수동", AUTO: "자동", IMPORT: "가져옴"};

export const VALUE_LABEL: Record<Value, string> = {TRUE: "성립", FALSE: "불성립", UNKNOWN: "판단 불가"};

export const VALUES: Value[] = ["TRUE", "UNKNOWN", "FALSE"];
/** The values a count shows: a FALSE path asks nothing of anyone, so its total stays out of view. */
export const SHOWN_VALUES: Value[] = ["TRUE", "UNKNOWN"];

export function isValue(v: string | undefined): v is Value {
  return v === "TRUE" || v === "FALSE" || v === "UNKNOWN";
}

export function finished(state: EvaluationState): boolean {
  return state === "SUCCEEDED" || state === "FAILED" || state === "CANCELED";
}

/** Every audit action the server records has a name (typecheck fails on one left out). */
export const AUDIT_LABEL: Record<string, string> = {
  "evaluation.start": "평가 시작",
  "evaluation.import": "보고서 가져오기",
  "evaluation.cancel": "평가 취소",
  "evaluation.delete": "평가 삭제",
  "settings.update": "설정 변경",
  "project.create": "프로젝트 등록",
  "project.delete": "프로젝트 삭제",
  "exception.request": "예외 요청",
  "exception.approve": "예외 승인",
  "exception.revoke": "예외 철회",
  "remediation.update": "조치 상태 변경",
  "export.ocsf": "공격 경로 OCSF 내보내기",
  "export.asff": "공격 경로 ASFF 내보내기",
  "export.checks-csv": "설정 점검 CSV 내보내기",
  "export.checks-ocsf": "설정 점검 OCSF 내보내기",
  "export.checks-asff": "설정 점검 ASFF 내보내기",
} satisfies Record<AuditRecord["action"], string>;

/** Path change between two evaluations. */
export const CHANGE_LABEL: Record<string, string> = {
  RESOLVED: "해소",
  NEW: "새로 성립",
  KEPT: "유지",
  DECIDED: "판정 확정",
  BECAME_UNKNOWN: "판단 불가로 변경",
  UNCHANGED: "변화 없음",
  OUT_OF_SCOPE: "범위 밖",
};

export const ASSET_CHANGE_LABEL: Record<string, string> = {ADDED: "추가", REMOVED: "삭제", CHANGED: "설정 변경", RECREATED: "재생성"};

/** Posture check × object changes between two evaluations (contracts/checks Compare), in the order shown. */
export const CHECK_CHANGES = ["newly_failing", "resolved", "decided", "became_unknown", "gone"] as const;
export const CHECK_CHANGE_LABEL: Record<(typeof CHECK_CHANGES)[number], string> = {
  newly_failing: "새로 취약",
  resolved: "해소",
  decided: "판정 확정",
  became_unknown: "판단 불가로 변경",
  gone: "대상에서 빠짐",
};

export const EXCEPTION_LABEL: Record<string, string> = {PENDING: "승인 대기", APPROVED: "승인됨", REVOKED: "철회됨", EXPIRED: "만료됨"};

export const REMEDIATION_LABEL: Record<string, string> = {OPEN: "조치 대기", IN_PROGRESS: "조치 중", REPORTED_DONE: "완료 보고"};
