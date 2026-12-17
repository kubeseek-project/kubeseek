import {useRef, type FormEvent} from "react";
import {Download} from "lucide-react";
import {Button} from "@/components/ui/button";
import {Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle} from "@/components/ui/dialog";
import type {AsffTarget} from "@/api";

const ASFF_ACCOUNT = /^\d{12}$/;
const ASFF_REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
const ASFF_ARN = /^arn:aws[a-z-]*:securityhub:[a-z0-9-]+:\d{12}:product\/[A-Za-z0-9_./-]+$/;

export const EMPTY_ASFF: AsffTarget = {aws_account_id: "", region: "", product_arn: ""};

/** The three values trimmed, as the export URL takes them. */
export function asffTrimmed(v: AsffTarget): AsffTarget {
  return {aws_account_id: v.aws_account_id.trim(), region: v.region.trim(), product_arn: v.product_arn.trim()};
}

/** Whether all three Security Hub values have the shape ASFF needs. */
export function asffReady(v: AsffTarget): boolean {
  const t = asffTrimmed(v);
  return ASFF_ACCOUNT.test(t.aws_account_id) && ASFF_REGION.test(t.region) && ASFF_ARN.test(t.product_arn);
}

/** The three Security Hub values ASFF needs; a wrong one says what shape it wants. */
export function AsffFields({value, onChange}: {value: AsffTarget; onChange: (v: AsffTarget) => void}) {
  const field = (key: keyof AsffTarget, label: string, pattern: RegExp, hint: string, extra: {inputMode?: "numeric"; maxLength?: number; placeholder: string}) => {
    const bad = value[key].trim() !== "" && !pattern.test(value[key].trim());
    return (
      <label>{label}
        <input {...extra} value={value[key]} aria-invalid={bad || undefined} onChange={e => onChange({...value, [key]: e.target.value})} />
        {bad && <small className="ks-field-error">{hint}</small>}
      </label>
    );
  };
  return (
    <>
      {field("aws_account_id", "AWS 계정 ID", ASFF_ACCOUNT, "숫자 12자리입니다.", {inputMode: "numeric", maxLength: 12, placeholder: "12자리 계정 ID"})}
      {field("region", "Security Hub 리전", ASFF_REGION, "예: ap-northeast-2", {placeholder: "ap-northeast-2"})}
      {field("product_arn", "등록된 제품 ARN", ASFF_ARN, "arn:aws:securityhub:<리전>:<계정 ID>:product/... 형식으로 입력하세요.", {placeholder: "arn:aws:securityhub:...:product/..."})}
    </>
  );
}

/** Asks for the Security Hub values before an ASFF download; the values stay with the screen that holds them. */
export function AsffDialog({open, checks, value, onChange, onCancel, onSubmit}: {
  open: boolean; checks: boolean; value: AsffTarget;
  onChange: (v: AsffTarget) => void; onCancel: () => void; onSubmit: () => void;
}) {
  const ready = asffReady(value);
  // the title keeps its export while the dialog closes, when the caller has already let go of it
  const kind = useRef(checks);
  if (open) kind.current = checks;
  const submit = (event: FormEvent) => { event.preventDefault(); if (ready) onSubmit(); };
  return (
    <Dialog open={open} onOpenChange={o => { if (!o) onCancel(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{kind.current ?"설정 점검을 " : "성립 경로를 "}ASFF (JSON) 형식으로 내보내기</DialogTitle>
          <DialogDescription>AWS Security Hub용 결과에는 계정 ID, 리전, 등록된 제품 ARN이 필요합니다. 입력값은 이 화면에만 유지되며 저장되지 않습니다. Security Hub는 한 번에 100건까지 받으므로, 100건이 넘으면 100건씩 나눈 파일과 올리는 명령을 zip 하나로 받습니다.</DialogDescription>
        </DialogHeader>
        <form className="workflow-form" id="asff-form" onSubmit={submit}>
          <AsffFields value={value} onChange={onChange} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel}>취소</Button>
          <Button className="primary-button" type="submit" form="asff-form" disabled={!ready}><Download size={15} /> 내려받기</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
