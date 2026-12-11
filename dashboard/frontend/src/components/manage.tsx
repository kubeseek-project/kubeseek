// Operator records next to engine results: the action status of a
// recommendation candidate and the risk-acceptance exception of a path or
// of a posture check's failing objects.
// Neither changes an engine result; a re-evaluation is what shows a fix.
import {useEffect, useId, useRef, useState, type FormEvent} from "react";
import {CheckCircle2, Copy, ShieldAlert, ShieldOff} from "lucide-react";
import {toast} from "sonner";
import {api, type Exception, type ExceptionMatch, type ExceptionRef, type PathAcceptance, type Remediation} from "@/api";
import type {CheckAcceptance} from "@/api/client";
import {useLoad, type Load} from "@/lib/use-load";
import {dateTime, EXCEPTION_LABEL, REMEDIATION_LABEL} from "@/lib/format";
import {targetLabel, type Candidate, type Target} from "@/lib/recommend";
import {href} from "@/lib/route";
import {ACCEPTANCE_LABEL, acceptanceNote, matchLines, refKey, refText} from "@/lib/exceptions";
import {FieldSelect} from "@/components/common";

/** The 경유 신원 menu's "조건 없음": menu items cannot carry an empty value. */
const NO_VIA = "__none__";

export function useRemediations(): Load<Map<string, Remediation>> {
  return useLoad(signal => api.remediations(signal).then(r => new Map(r.remediations.map(x => [x.key, x]))), []);
}

const KUBECTL_NAME = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;

/** kubectl get/edit lines for a target, when its kind and name are plain enough to type safely. */
export function kubectlCommands(t: Target): string[] {
  if (!t.kind || !t.name || !KUBECTL_NAME.test(t.name) || !/^[A-Za-z]+$/.test(t.kind)) return [];
  if (t.namespace && !KUBECTL_NAME.test(t.namespace)) return [];
  const ref = `${t.kind.toLowerCase()} ${t.name}${t.namespace ? ` -n ${t.namespace}` : ""}`;
  return [`kubectl get ${ref} -o yaml`, `kubectl edit ${ref}`];
}

export const REMEDIATION_NOTE = "완료 보고는 실제 해소 판정이 아닙니다. 재평가 비교를 통해 해소 여부를 확인하세요.";

/** note: false when the screen states REMEDIATION_NOTE once for a list of controls. */
export function RemediationControl({candidate, remediations, note = true}: {candidate: Candidate; remediations: Load<Map<string, Remediation>>; note?: boolean}) {
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const current = remediations.data?.get(candidate.key);
  const status = current?.status ?? "OPEN";
  async function set(next: Remediation["status"]) {
    setBusy(true);
    try {
      await api.setRemediation({key: candidate.key, label: (candidate.description ?? candidate.fix ?? candidate.key).slice(0, 200), status: next});
      remediations.reload();
      toast.success(`조치 상태를 “${REMEDIATION_LABEL[next]}” 상태로 변경했습니다.`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "조치 상태를 변경하지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }
  const commands = (candidate.targets ?? []).flatMap(kubectlCommands);
  return (
    <div className="ks-remediation">
      <div className="workflow-buttons ks-rem-row">
        <span className={`workflow-badge ${status === "REPORTED_DONE" ? "accepted" : ""}`}>{REMEDIATION_LABEL[status]}</span>
        {/* The next step is the one button; the other moves stay as plain links. */}
        {status !== "IN_PROGRESS" && <button className={status === "OPEN" ? "ks-rem-next" : "text-button"} disabled={busy || !remediations.data} onClick={() => void set("IN_PROGRESS")}>조치 시작</button>}
        {status !== "REPORTED_DONE" && <button className={status === "OPEN" ? "text-button" : "ks-rem-next"} disabled={busy || !remediations.data} onClick={() => void set("REPORTED_DONE")}>조치 완료 보고</button>}
        {status !== "OPEN" && <button className="text-button" disabled={busy || !remediations.data} onClick={() => void set("OPEN")}>조치 대기로 되돌리기</button>}
        {commands.length > 0 && <button className="text-button" onClick={() => setOpen(!open)} aria-expanded={open}>확인 명령</button>}
        {current && <small className="ks-muted ks-push">마지막 변경 {dateTime(current.updated_at)}</small>}
      </div>
      {open && (
        <div className="ks-commands">
          <p className="ks-muted">대상 객체를 클러스터에서 직접 확인·수정하는 명령입니다. 변경 내용은 위 설명과 대상({(candidate.targets ?? []).map(targetLabel).join(", ")})을 참고하고, 적용 후 재평가 비교로 해소 여부를 확인하세요.</p>
          {commands.map(c => (
            <div key={c} className="ks-command">
              <code>{c}</code>
              <button aria-label="명령 복사" onClick={() => { void navigator.clipboard?.writeText(c).then(() => toast.success("복사했습니다.")); }}><Copy size={13} /></button>
            </div>
          ))}
        </div>
      )}
      {note && <small className="ks-muted">{REMEDIATION_NOTE}</small>}
    </div>
  );
}

function inDays(days: number): string {
  const d = new Date(Date.now() + days * 86400000);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

/** A "this connection only" request: the names its ends and identities have in the snapshot. */
export type ConnectionDraft = {title: string; source?: ExceptionRef; target?: ExceptionRef; via: ExceptionRef[]};

/** The conditions of an exception as a short list; nothing for one on the whole path. */
export function MatchList({match}: {match?: ExceptionMatch}) {
  const lines = matchLines(match);
  if (!lines.length) return <span className="ks-match whole">경로 전체</span>;
  return (
    <span className="ks-match">
      {lines.map(([k, v]) => <span key={k}><i>{k}</i>{v}</span>)}
    </span>
  );
}

export function AcceptanceBadge({acceptance}: {acceptance?: PathAcceptance}) {
  if (!acceptance || acceptance.state === "open") return null;
  return <span className={`ks-acceptance ${acceptance.state}`} title={acceptanceNote(acceptance)}>{ACCEPTANCE_LABEL[acceptance.state]}</span>;
}

/**
 * Exceptions of one path and a form to request one (approved on the
 * operations screen): for the whole path, or with a draft from a connection
 * row, for that connection's names only.
 */
export function PathException({pathKey, name, acceptance, draft, onDraft}: {
  pathKey: string;
  name: string;
  acceptance?: PathAcceptance;
  draft?: ConnectionDraft | null;
  onDraft?: (draft: ConnectionDraft | null) => void;
}) {
  const list = useLoad(signal => api.exceptions(signal), []);
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState(() => inDays(30));
  const [busy, setBusy] = useState(false);
  const [expiryError, setExpiryError] = useState("");
  const [useSource, setUseSource] = useState(true);
  const [useTarget, setUseTarget] = useState(true);
  const [via, setVia] = useState("");
  const fieldId = useId();
  const box = useRef<HTMLDivElement>(null);
  const reasonField = useRef<HTMLTextAreaElement>(null);
  const [arrived, setArrived] = useState(0);
  useEffect(() => {
    if (!draft) return;
    setUseSource(!!draft.source);
    setUseTarget(!!draft.target);
    setVia("");
    setOpen(true);
    setArrived(n => n + 1);
  }, [draft]);
  // Once the form has drawn for a connection: bring it into view and start at the reason.
  useEffect(() => {
    if (!arrived) return;
    box.current?.scrollIntoView({block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"});
    reasonField.current?.focus({preventScroll: true});
  }, [arrived]);
  const mine: Exception[] = (list.data?.exceptions ?? []).filter(x => !x.check && x.path_key.toLowerCase() === pathKey.toLowerCase());
  const applied = new Set(acceptance?.exceptions ?? []);
  const viaRef = draft?.via.find(r => refKey(r) === via);
  const match: ExceptionMatch | undefined = draft ? {
    ...(useSource && draft.source ? {source: draft.source} : {}),
    ...(viaRef ? {via: viaRef} : {}),
    ...(useTarget && draft.target ? {target: draft.target} : {}),
  } : undefined;
  const emptyMatch = !!match && !match.source && !match.via && !match.target;

  function close() {
    setOpen(false);
    onDraft?.(null);
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    const end = new Date(`${expiry}T23:59:59`);
    if (Number.isNaN(end.getTime()) || end.getTime() <= Date.now()) {
      setExpiryError("만료일은 내일 이후 날짜로 선택하세요.");
      return void document.getElementById(`${fieldId}-expiry`)?.focus();
    }
    setExpiryError("");
    setBusy(true);
    try {
      const label = draft ? `${name} · ${draft.title}` : name;
      await api.requestException({path_key: pathKey, ...(match ? {match} : {}), label: label.slice(0, 200), reason: reason.trim(), expires_at: end.toISOString()});
      toast.success("예외를 승인 대기 상태로 등록했습니다. 프로젝트·운영 화면에서 승인할 수 있습니다.");
      setReason("");
      close();
      list.reload();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "예외를 등록하지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div ref={box} className="attack-path-detail ks-exception">
      <h3><ShieldOff size={15} /> 위험 수용 예외</h3>
      {acceptance && acceptance.state !== "open" && (
        <p className={`ks-acceptance-note ${acceptance.state}`}><AcceptanceBadge acceptance={acceptance} /> {acceptanceNote(acceptance)}</p>
      )}
      {acceptance?.state === "open" && <p className="ks-muted">{acceptanceNote(acceptance)}</p>}
      {mine.length ? mine.map(x => (
        <div key={x.id} className="ks-exception-item">
          <p>
            <span className={`workflow-badge ${x.effective_status === "APPROVED" ? "accepted" : ""}`}>{EXCEPTION_LABEL[x.effective_status] ?? x.effective_status}</span> {x.reason}
            <small className="ks-muted"> · 만료 {dateTime(x.expires_at)}{applied.has(x.id) ? " · 이 평가의 연결에 적용됨" : ""}</small>
          </p>
          <MatchList match={x.match} />
        </div>
      )) : <p className="ks-muted">이 경로에 등록된 예외가 없습니다.</p>}
      <p className="ks-muted">예외는 경로 판정 자체를 바꾸지 않습니다. 승인되면 경로에 수용 상태가 표시되고 OCSF·ASFF 내보내기에서 억제(Suppressed) 상태로 처리되며, 만료일이 지나면 효력을 잃습니다. 경로 키 <code>{pathKey}</code>와 연결 조건(객체 이름)을 기준으로 다음 평가에도 이어집니다. 연결 단위 예외는 분석 근거 탭의 각 연결에서 요청할 수 있습니다.</p>
      {!open ? (
        <div className="workflow-buttons">
          <button className="ex-button" onClick={() => { onDraft?.(null); setOpen(true); }}><ShieldOff size={13} />경로 전체 예외 요청</button>
          <a className="ex-button" href={href({name: "operations", tab: "exceptions"})}><CheckCircle2 size={13} />예외 관리</a>
        </div>
      ) : (
        <form className="workflow-form" onSubmit={submit} noValidate>
          {draft ? (
            <fieldset className="ks-match-fields">
              <legend>이 연결만 예외 요청: 아래 조건을 모두 만족하는 연결에 적용됩니다</legend>
              {draft.source
                ? <label className="ks-check"><input type="checkbox" checked={useSource} onChange={e => setUseSource(e.target.checked)} /><i>시작</i>{refText(draft.source)}</label>
                : <small className="ks-muted">시작 객체의 이름을 알 수 없어 조건에 넣지 않습니다.</small>}
              {draft.via.length > 0 && (
                <label>경유 신원 (선택)
                  <FieldSelect label="경유 신원" value={via || NO_VIA} onChange={v => setVia(v === NO_VIA ? "" : v)}
                    options={[{value: NO_VIA, label: "조건 없음"}, ...draft.via.map(r => ({value: refKey(r), label: refText(r)}))]} />
                </label>
              )}
              {draft.target
                ? <label className="ks-check"><input type="checkbox" checked={useTarget} onChange={e => setUseTarget(e.target.checked)} /><i>대상</i>{refText(draft.target)}</label>
                : <small className="ks-muted">도달 대상의 이름을 알 수 없어 조건에 넣지 않습니다.</small>}
              {emptyMatch && <small className="ks-field-error">조건을 하나 이상 선택하세요. 조건 없이 적용하려면 경로 전체 예외로 요청하세요.</small>}
            </fieldset>
          ) : <p className="ks-muted">경로 전체 예외: 이 경로의 모든 연결에 적용됩니다.</p>}
          <label>사유<textarea ref={reasonField} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} placeholder="예: 테스트 클러스터 전용 권한, 분기 점검 때 다시 검토" /></label>
          <label>만료일<input id={`${fieldId}-expiry`} type="date" required value={expiry} min={inDays(1)} onChange={e => setExpiry(e.target.value)}
            aria-invalid={!!expiryError || undefined} aria-describedby={expiryError ? `${fieldId}-expiry-error` : undefined} /></label>
          {expiryError && <small id={`${fieldId}-expiry-error`} className="ks-field-error">{expiryError}</small>}
          <div className="workflow-buttons">
            <button type="submit" disabled={busy || !reason.trim() || emptyMatch}>승인 대기 등록</button>
            <button type="button" onClick={close}>취소</button>
          </div>
        </form>
      )}
    </div>
  );
}
/** What a check exception covers: one object by its names, or every object of the check, shown apart. */
export function CheckTarget({object}: {object?: ExceptionRef}) {
  if (!object) return <span className="ks-match whole-check"><ShieldAlert size={13} />점검 전체: 모든 취약 객체</span>;
  return <span className="ks-match"><span><i>객체</i>{refText(object)}</span></span>;
}

export const CHECK_ACCEPTANCE_LABEL: Record<CheckAcceptance["state"], string> = {accepted: "수용됨", partially_accepted: "일부 수용"};

/** "취약 객체 3개 중 1개에 승인된 예외가 적용되었습니다." */
export function checkAcceptanceNote(a: CheckAcceptance): string {
  return a.state === "accepted"
    ? `승인된 예외가 취약 객체 ${a.fail}개 모두에 적용되었습니다. 판정은 그대로 취약입니다.`
    : `취약 객체 ${a.fail}개 중 ${a.accepted}개에 승인된 예외가 적용되었습니다. 나머지는 열린 취약으로 집계합니다.`;
}

/**
 * Exceptions of one posture check and a form to request one (approved on
 * the operations screen): for one failing object, given as draft from its
 * row, or for the whole check, which also covers objects that fail later
 * and so asks to be confirmed.
 */
export function CheckException({check, aliases, name, acceptance, draft, onDraft}: {
  check: string;
  aliases: string[];
  name: string;
  acceptance?: CheckAcceptance;
  draft?: ExceptionRef | null;
  onDraft?: (draft: ExceptionRef | null) => void;
}) {
  const list = useLoad(signal => api.exceptions(signal), []);
  const [mode, setMode] = useState<"" | "object" | "whole">("");
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState(() => inDays(30));
  const [busy, setBusy] = useState(false);
  const [expiryError, setExpiryError] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const fieldId = useId();
  const box = useRef<HTMLDivElement>(null);
  const reasonField = useRef<HTMLTextAreaElement>(null);
  const [arrived, setArrived] = useState(0);
  useEffect(() => {
    if (!draft) return;
    setMode("object");
    setArrived(n => n + 1);
  }, [draft]);
  useEffect(() => {
    if (!arrived) return;
    box.current?.scrollIntoView({block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"});
    reasonField.current?.focus({preventScroll: true});
  }, [arrived]);
  const ids = new Set([check, ...aliases]);
  const mine: Exception[] = (list.data?.exceptions ?? []).filter(x => !!x.check && ids.has(x.check));
  const applied = new Set(acceptance?.exceptions ?? []);
  const object = mode === "object" ? draft ?? undefined : undefined;

  function close() {
    setMode("");
    setConfirmed(false);
    onDraft?.(null);
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    const end = new Date(`${expiry}T23:59:59`);
    if (Number.isNaN(end.getTime()) || end.getTime() <= Date.now()) {
      setExpiryError("만료일은 내일 이후 날짜로 선택하세요.");
      return void document.getElementById(`${fieldId}-expiry`)?.focus();
    }
    setExpiryError("");
    setBusy(true);
    try {
      const label = object ? `${name} · ${refText(object)}` : `${name} · 점검 전체`;
      await api.requestException({check, ...(object ? {object} : {}), label: label.slice(0, 200), reason: reason.trim(), expires_at: end.toISOString()});
      toast.success("예외를 승인 대기 상태로 등록했습니다. 프로젝트·운영 화면에서 승인할 수 있습니다.");
      setReason("");
      close();
      list.reload();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "예외를 등록하지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div ref={box} className="ks-exception ck-exception">
      <h3><ShieldOff size={15} /> 위험 수용 예외</h3>
      {acceptance && (
        <p className={`ks-acceptance-note ${acceptance.state}`}>
          <span className={`ks-acceptance ${acceptance.state}`}>{CHECK_ACCEPTANCE_LABEL[acceptance.state]}</span> {checkAcceptanceNote(acceptance)}
        </p>
      )}
      {mine.length ? mine.map(x => (
        <div key={x.id} className={`ks-exception-item${x.object ? "" : " whole-check"}`}>
          <p>
            <span className={`workflow-badge ${x.effective_status === "APPROVED" ? "accepted" : ""}`}>{EXCEPTION_LABEL[x.effective_status] ?? x.effective_status}</span> {x.reason}
            <small className="ks-muted"> · 만료 {dateTime(x.expires_at)}{applied.has(x.id) ? " · 이 평가의 취약 객체에 적용됨" : ""}</small>
          </p>
          <CheckTarget object={x.object} />
        </div>
      )) : <p className="ks-muted">이 점검에 등록된 예외가 없습니다.</p>}
      <p className="ks-muted">예외는 점검 판정을 바꾸지 않습니다. 승인되면 해당 취약 객체에 수용 상태가 표시되고 양호율 계산에서 빠지며, 만료일이 지나면 효력을 잃습니다. 점검 ID와 객체 이름(종류·네임스페이스·이름)을 기준으로 다음 평가에도 이어집니다. 객체 단위 예외는 아래 걸린 객체 목록의 각 취약 객체에서 요청할 수 있습니다.</p>
      {!mode ? (
        <div className="workflow-buttons">
          <button className="ex-button" onClick={() => { onDraft?.(null); setMode("whole"); }}><ShieldAlert size={13} />점검 전체 예외 요청</button>
          <a className="ex-button" href={href({name: "operations", tab: "exceptions"})}><CheckCircle2 size={13} />예외 관리</a>
        </div>
      ) : (
        <form className="workflow-form" onSubmit={submit} noValidate>
          {object ? (
            <p className="ks-muted">이 객체만 예외 요청: <b>{refText(object)}</b>. 같은 종류·네임스페이스·이름의 객체가 이 점검에서 취약일 때 적용됩니다.</p>
          ) : (
            <div className="ck-whole-warning" role="alert">
              <p><ShieldAlert size={14} /><b>점검 전체 예외</b>는 이 점검의 모든 취약 객체에 적용되고, 다음 평가에서 새로 취약해지는 객체에도 적용됩니다. 가능하면 객체 단위로 요청하세요.</p>
              <label className="ks-check"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />모든 객체에 적용된다는 점을 확인했습니다</label>
            </div>
          )}
          <label>사유<textarea ref={reasonField} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} placeholder="예: 모니터링 에이전트에 필요한 호스트 접근, 분기 점검 때 다시 검토" /></label>
          <label>만료일<input id={`${fieldId}-expiry`} type="date" required value={expiry} min={inDays(1)} onChange={e => setExpiry(e.target.value)}
            aria-invalid={!!expiryError || undefined} aria-describedby={expiryError ? `${fieldId}-expiry-error` : undefined} /></label>
          {expiryError && <small id={`${fieldId}-expiry-error`} className="ks-field-error">{expiryError}</small>}
          <div className="workflow-buttons">
            <button type="submit" disabled={busy || !reason.trim() || (!object && !confirmed)}>승인 대기 등록</button>
            <button type="button" onClick={close}>취소</button>
          </div>
        </form>
      )}
    </div>
  );
}
