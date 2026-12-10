import {ChevronDown, Shield} from "lucide-react";
import {DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger} from "@/components/ui/dropdown-menu";
import {note, STATUS_LABEL, targetLabel, type Candidate, type CriterionResult, type Recommendations} from "@/lib/recommend";
import type {Mark, MarkHow} from "@/lib/graph";

/** The split button over the graph: show the recommended assets, pick the criterion. */
export function RecommendationControl({criteria, criterion, onCriterion, onActivate, status, portalContainer}: {
  criteria: {criterion: string; label?: string}[];
  criterion: string;
  onCriterion: (value: string) => void;
  onActivate: () => void;
  status: string;
  portalContainer?: HTMLElement | null;
}) {
  const label = criteria.find(c => c.criterion === criterion)?.label ?? criterion;
  return (
    <div className="attack-recommendation-toolbar">
      <div className="attack-recommendation-split" role="group" aria-label="조치 대상 추천">
        <button type="button" onClick={onActivate} aria-label={`${label} 추천 자산 보기`}><Shield size={14} />{label}</button>
        <DropdownMenu>
          <DropdownMenuTrigger asChild><button type="button" aria-label="추천 기준 선택"><ChevronDown size={14} /></button></DropdownMenuTrigger>
          <DropdownMenuContent portalContainer={portalContainer} className="attack-recommendation-menu" align="end">
            <DropdownMenuRadioGroup value={criterion} onValueChange={onCriterion}>
              {criteria.map(c => <DropdownMenuRadioItem key={c.criterion} value={c.criterion}>{c.label ?? c.criterion}</DropdownMenuRadioItem>)}
            </DropdownMenuRadioGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <span role="status">{status}</span>
    </div>
  );
}

export const HOW_LABEL: Record<MarkHow, string> = {
  target: "이 객체를 바꾸는 조치",
  identity: "이 신원에 권한을 주는 바인딩·규칙을 바꾸는 조치",
  workload: "이 Pod를 만드는 워크로드를 바꾸는 조치 (네임스페이스·이름 접두사·컨테이너로 짝지음)",
};

function reason(result: CriterionResult): string {
  const r = result.selection_reason;
  const status = STATUS_LABEL[r?.status ?? ""] ?? r?.status ?? "판정 근거 없음";
  return r?.deciding_metric ? `${status} · 결정 지표 ${r.deciding_metric}` : status;
}

/** Why the criterion picked these candidates, and what each one changes. */
export function RecommendationDetails({doc, result, label, candidates, marks}: {
  doc: Recommendations;
  result: CriterionResult;
  label: string;
  candidates: Candidate[];
  marks?: Mark[];
}) {
  const limits = [...new Set([...(result.limitations ?? []), ...(result.selection_reason?.limitations ?? [])])];
  return (
    <div className="attack-recommendation-details">
      <h4>{label} 추천 이유</h4>
      {candidates.map(c => {
        const how = marks?.filter(m => m.key === c.key).map(m => HOW_LABEL[m.how]);
        const settings = (c.changes ?? []).flatMap(ch => ch.settings ?? []);
        return (
          <div key={c.key}>
            <p><b>선정 근거</b> {reason(result)}</p>
            {how && how.length > 0 && <p><b>그래프와의 관계</b> {[...new Set(how)].join(" · ")}</p>}
            <p><b>대상</b> {(c.targets ?? []).map(targetLabel).join(", ") || "—"}</p>
            <p><b>대상 설정</b> {settings.length ? settings.join(", ") : c.fix ?? "설정 미제공"}</p>
            <p><b>구체 조치</b> {c.description ?? c.fix ?? c.key}</p>
            {c.assumed && <p>가정: {c.assumed}</p>}
            {(c.limitations ?? []).length > 0 && <p>한계: {c.limitations!.map(l => note(doc, l)).join(" · ")}</p>}
          </div>
        );
      })}
      {limits.length > 0 && <small>{limits.map(l => note(doc, l)).join(" · ")} · 관측된 설정으로 계산한 추정이며 실제 조치 후 재평가 결과가 아닙니다.</small>}
    </div>
  );
}
