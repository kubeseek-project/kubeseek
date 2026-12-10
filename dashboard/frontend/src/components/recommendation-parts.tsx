import type {ReactNode} from "react";
import {ChevronDown} from "lucide-react";
import {familyLabel, INFRA_TEXT, note, riskReasons, STATUS_LABEL, targetLabel, type Candidate, type CriterionResult, type Recommendations} from "@/lib/recommend";

export function CriterionSummary({doc, result, label}: {doc: Recommendations; result: CriterionResult; label?: string}) {
  const reason = result.selection_reason;
  const limits = [...new Set([...(result.limitations ?? []), ...(reason?.limitations ?? [])])];
  return (
    <div className="ks-criterion">
      <b>{label ?? result.label ?? result.criterion}</b>
      <span className="ks-muted"> · {STATUS_LABEL[reason?.status ?? ""] ?? reason?.status ?? "—"}{reason?.deciding_metric && ` · 결정 지표 ${reason.deciding_metric}`}</span>
      {/* the criterion's limits are long policy notes: folded under one line */}
      {limits.length > 0 && <details className="ks-more"><summary>이 기준의 한계 {limits.length}개</summary><small className="ks-muted">{limits.map(l => note(doc, l)).join(" · ")}</small></details>}
    </div>
  );
}

/**
 * Text whose object names stay whole: a token with a hyphen or slash
 * ("tigera-operator/tigera-operator") is not split there; one longer than
 * the line is cut with an ellipsis and keeps its full text as a title.
 */
export function WholeNames({text}: {text: string}) {
  return <>{text.split(/(\s+)/).map((t, i) => t.length > 1 && /[-/]/.test(t) ? <span key={i} className="ks-nb" title={t}>{t}</span> : t)}</>;
}

/** "토큰 자동 마운트 끄기: Deployment a/b (Pod 템플릿, automount…: false)": the sentence, and the bracketed detail apart. */
export function splitDetail(text: string): {main: string; detail?: string} {
  const m = /^(.*\S)\s*\(([^()]+)\)\s*$/.exec(text);
  return m ? {main: m[1], detail: m[2]} : {main: text};
}

/**
 * Why the risk criterion grades the candidate so: the setting table rows its
 * removed settings match, the highest grade listed, each linked to the
 * Kubernetes documentation section it is taken from and the CIS
 * recommendation numbers; lower grades folded. Nothing for a document
 * written before the table carried its bases.
 */
export function RiskReasons({doc, candidate}: {doc: Recommendations; candidate: Candidate}) {
  const {reasons, token, unclassified} = riskReasons(doc, candidate);
  if (!reasons.length) return null;
  const benchmark = doc.setting_basis?.cis_benchmark ?? "CIS";
  const top = reasons[0].score;
  const head = reasons.filter(r => r.score === top);
  // the official rows of the highest grade inline; rows of the table's own and lower grades as counts (named on hover)
  const official = head.filter(r => r.source !== "OWN"), own = head.filter(r => r.source === "OWN"), rest = reasons.filter(r => r.score !== top);
  const classes = [...new Set(head.map(r => r.classLabel))];
  const cis = [...new Set(official.flatMap(r => r.cis.map(c => c.id)))].sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
  const counts = [
    own.length > 0 && {text: `자체 분류 ${own.length}개`, title: own.map(r => r.doc).join("\n")},
    rest.length > 0 && {text: `낮은 등급 ${rest.length}개`, title: rest.map(r => `${r.doc} · ${r.classLabel}`).join("\n")},
    unclassified > 0 && {text: `표 밖 설정 ${unclassified}개`, title: "대응표에 없는 설정은 낮은 위험으로 보지 않습니다."},
  ].filter(Boolean) as {text: string; title: string}[];
  return (
    <div className="ks-risk-why">
      <p><b>위험한 이유</b> <span title={classes.join("\n")}>{token && "토큰 권한 · "}{classes[0]}{classes.length > 1 && ` 외 ${classes.length - 1}`}</span> · {head[0].scope}</p>
      {/* the official rows summed up in one line; opened, each section linked */}
      {official.length > 0 && (
        <details className="ks-risk-refs">
          <summary>공식 근거 {official.length}개{cis.length > 0 && <small title={cis.map(id => `${benchmark} ${id}: ${doc.setting_basis?.cis[id] ?? ""}`).join("\n")}> · CIS {cis.join(", ")}</small>}</summary>
          <ul>
            {official.map(r => (
              <li key={r.row} title={r.settings.join("\n")}>
                {r.url ? <a href={r.url} target="_blank" rel="noreferrer">{r.doc}</a> : r.doc}
                <small> {r.title}{r.cis.length > 0 && ` · CIS ${r.cis.map(c => c.id).join(", ")}`}</small>
              </li>
            ))}
          </ul>
        </details>
      )}
      {counts.length > 0 && <small className="ks-muted">{counts.map((c, i) => <span key={c.text} title={c.title}>{i > 0 && " · "}{c.text}</span>)}</small>}
    </div>
  );
}
export function CandidateCard({doc, candidate, extra, risk, children}: {doc: Recommendations; candidate: Candidate; extra?: string; risk?: boolean; children?: ReactNode}) {
  const cuts = (candidate.paths ?? []).filter(p => p.cut).length;
  const desc = candidate.description ? splitDetail(candidate.description) : undefined;
  return (
    <div className="ks-candidate">
      <div className="ks-alt-head">
        <b>{familyLabel(doc, candidate.family)}</b>
        {candidate.fix && <code>{candidate.fix}</code>}
        {candidate.assumed && <span className="ks-note">가정: {candidate.assumed}</span>}
        {extra && <span className="ks-muted ks-push">{extra}</span>}
      </div>
      {desc && <p><WholeNames text={desc.main} />{desc.detail && <small className="ks-detail"><WholeNames text={desc.detail} /></small>}</p>}
      {risk && <RiskReasons doc={doc} candidate={candidate} />}
      {/* the facts sit at the card's foot, so cards of a row line up */}
      <div className="ks-card-foot">
        <dl className="ks-kv">
          <dt>대상</dt><dd>{(candidate.targets ?? []).length ? (candidate.targets ?? []).map(t => <span key={targetLabel(t)} className="ks-line"><WholeNames text={targetLabel(t)} /></span>) : "—"}</dd>
          <dt>경로</dt><dd>{(candidate.paths ?? []).length}개 관여 · {cuts}개 단독 차단</dd>
        </dl>
        {/* a candidate's limits run long: folded so the cards stay short side by side */}
        {(candidate.limitations ?? []).length > 0 && <details className="ks-more"><summary>한계 {candidate.limitations!.length}개</summary><small className="ks-muted">{candidate.limitations!.map(l => note(doc, l)).join(" · ")}</small></details>}
      </div>
      {children}
    </div>
  );
}

/**
 * The paths that start in node infrastructure, folded under the list they were
 * taken out of (closed at first): what they are, what can be done in general,
 * then the list itself. Their scores and grades stay as they are.
 */
export function InfraGroup({count, grades, children}: {count: number; grades?: string; children?: ReactNode}) {
  return (
    <details className="ks-infra">
      <summary>
        <ChevronDown size={14} className="ks-infra-chevron" aria-hidden="true" />
        <b>{INFRA_TEXT.title}</b>
        <span className="ks-infra-count">{count}개{grades ? ` · ${grades}` : ""}</span>
      </summary>
      <div className="ks-infra-body">
        <p>{INFRA_TEXT.body}</p>
        <div className="ks-infra-do">
          <b>할 수 있는 일</b>
          <ul>{INFRA_TEXT.actions.map(a => <li key={a}>{a}</li>)}</ul>
          <small>{INFRA_TEXT.undecided}</small>
        </div>
        {children}
      </div>
    </details>
  );
}
