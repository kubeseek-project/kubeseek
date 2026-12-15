import type {ReactNode} from "react";
import {Info, ShieldOff} from "lucide-react";
import {api, ApiError, type DigestPath, type Names} from "@/api";
import {type ExamplePath, fixPoints, objectLabel, RELATION_REASONS, relations, type Relations, splitRelations, stepName, uniqueConnections} from "@/lib/paths";
import {candidateIndex, criterionResult, parseRecommendations, pathResult, type Recommendations} from "@/lib/recommend";
import {pathReason, reasonText} from "@/lib/selection";
import {CandidateCard, CriterionSummary, WholeNames} from "@/components/recommendation-parts";
import type {ConnectionDraft} from "@/components/manage";
import {connectionRefs} from "@/lib/exceptions";
import {effectLabel} from "@/lib/effects";
import {EffectName} from "@/components/common";

/** The recommendation document of an evaluation; null when it has none. */
export async function loadRecommendations(id: string, signal: AbortSignal): Promise<Recommendations | null> {
  try {
    return parseRecommendations(await api.recommendations(id, signal));
  } catch (error) {
    if (error instanceof ApiError && error.code === "no_recommendations") return null;
    throw error;
  }
}

function PathRecommendation({doc, scenario, path}: {doc: Recommendations; scenario: string; path: string}) {
  const result = pathResult(doc, scenario, path);
  if (!result) return <p>이 경로의 추천 결과가 없습니다.</p>;
  const index = candidateIndex(doc);
  return (
    <div className="grid gap-3">
      <dl className="ks-kv ks-kv-row">
        <dt>위험도</dt><dd>{result.risk?.score ?? "—"} {result.risk?.basis && <span className="ks-muted">({result.risk.basis})</span>}</dd>
        <dt>영향</dt><dd>{result.impact?.label ?? "—"} {result.impact?.severity && <span className="ks-muted">· {result.impact.severity} · {result.impact.score}</span>}</dd>
        <dt>가능성</dt><dd>{result.likelihood?.level ?? "—"} {typeof result.likelihood?.score === "number" && <span className="ks-muted">· {result.likelihood.score}</span>}</dd>
        {result.residual && result.residual.length > 0 && <><dt>남는 한계</dt><dd>{result.residual.map(r => doc.limitation_notes?.[r] ?? r).join(" · ")}</dd></>}
      </dl>
      {doc.criteria.map(c => {
        const r = criterionResult(result, c.criterion);
        if (!r) return null;
        const first = r.top_candidates?.[0];
        const why = first ? pathReason(r, first) : undefined;
        return (
          <div key={c.criterion} className="grid gap-2">
            <CriterionSummary doc={doc} result={r} label={c.label} />
            {why && <p className="rec-why">1순위인 이유: {reasonText(why)}</p>}
            {/* the first-ranked candidates side by side, not one full-width card each */}
            <div className="ks-card-grid">
              {(r.top_candidates ?? []).map(key => {
                const candidate = index.get(key);
                return candidate ? <CandidateCard key={key} doc={doc} candidate={candidate} risk={c.criterion === "RISK"} /> : <code key={key}>{key}</code>;
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}

/** A long list shows its first few and folds the rest. */
const SHOWN = 4;
function Lines({items}: {items: string[]}) {
  const line = (s: string) => <li key={s}>{s}</li>;
  return (
    <>
      <ul className="ks-lines">{items.slice(0, SHOWN).map(line)}</ul>
      {items.length > SHOWN + 1 && <details className="ks-more"><summary>외 {items.length - SHOWN}개</summary><ul className="ks-lines">{items.slice(SHOWN).map(line)}</ul></details>}
      {items.length === SHOWN + 1 && <ul className="ks-lines">{items.slice(SHOWN).map(line)}</ul>}
    </>
  );
}

/** Relations shown before the rest fold. */
const RELATIONS_SHOWN = 10;

/** One witness of a pair step by step, folded under its line. */
function RelationExample({example}: {example: ExamplePath}) {
  return (
    <details className="ks-relation-example">
      <summary>가는 길 예시{example.model && ` (모델 ${example.model}의 증인 하나)`}</summary>
      <ol className="ks-lines">
        {example.steps.map((s, i) => (
          <li key={i}>
            <b>{stepName(s.step)}</b>
            {s.action && <> <code>{s.action}</code></>}
            {s.request && <span className="ks-muted"> ({s.request})</span>}
            {s.objects.length > 0 && <>: {s.objects.map(o => o.label).join(", ")}</>}
          </li>
        ))}
      </ol>
    </details>
  );
}

/**
 * Every start and target the path holds from, under the fix points (its
 * points are their numbers): one line each, the rest folded.
 */
function PathRelations({rel}: {rel: Relations | undefined}) {
  if (!rel) {
    return (
      <div className="ks-relations">
        <h4>성립 관계 (시작 → 목표)</h4>
        <p>이 평가에는 시작·목표 목록이 없습니다. 목록을 만들기 전 엔진으로 평가한 결과입니다.</p>
      </div>
    );
  }
  const head = rel.complete ? `${rel.total}쌍, 빠짐없음`
    : `${rel.total}쌍 이상, 빠졌을 수 있음: ${rel.reasons.map(r => RELATION_REASONS[r] ?? r).join(", ")}`;
  const line = (r: Relations["items"][number], i: number) => {
    const tail = [
      typeof r.witnesses === "number" ? `증인 ${r.witnesses}개` : "",
      r.models.length ? `모델 ${r.models.join(", ")}` : "",
      r.points.length ? `지점 ${r.points.map(n => n + 1).join(", ")}에서 끊김` : "",
    ].filter(Boolean).join(" · ");
    return (
      <li key={i}>
        {r.source ?? <span className="ks-muted">시작 선택 없음</span>} → <b>{r.target ?? <span className="ks-muted">목표를 정하지 못함</span>}</b>{r.targetInfra && <span className="ks-muted"> (노드 인프라)</span>}
        {r.targetVariants && <span className="ks-muted" title="엔진이 이름 끝(노드·생성 이름)만 다른 목표를 한 줄로 묶었습니다"> (실제 목표 {r.targetVariants.toLocaleString("ko-KR")}개{r.targetVariants >= 4096 ? " 이상" : ""})</span>}
        {tail && <span className="ks-detail">{tail}</span>}
        {r.example && <RelationExample example={r.example} />}
      </li>
    );
  };
  // pairs the engine marked as starting in node infrastructure fold away, counted, as those paths do
  const {open, infra} = splitRelations(rel.items);
  const listed = rel.listed < rel.total ? ` (보고서에는 ${rel.listed}쌍만 나열)` : "";
  return (
    <div className="ks-relations">
      <h4>성립 관계 (시작 → 목표)</h4>
      <p>{infra.length ? `노드 인프라 출발을 뺀 ${open.length}쌍 · 전체 ${head}${listed}` : `${head}${listed}`}.</p>
      {open.length ? <ul className="ks-lines">{open.slice(0, RELATIONS_SHOWN).map(line)}</ul>
        : <p className="ks-muted">노드 인프라 구성 요소에서 시작하지 않는 쌍은 없습니다.</p>}
      {open.length > RELATIONS_SHOWN && (
        <details className="ks-more">
          <summary>외 {open.length - RELATIONS_SHOWN}쌍</summary>
          <ul className="ks-lines">{open.slice(RELATIONS_SHOWN).map((r, i) => line(r, RELATIONS_SHOWN + i))}</ul>
        </details>
      )}
      {infra.length > 0 && (
        <details className="ks-more ks-relations-infra">
          <summary>노드 인프라 구성 요소에서 시작하는 쌍 {infra.length}개</summary>
          <p className="ks-muted">엔진이 노드 인프라(호스트 접근 DaemonSet, 컨트롤 플레인)로 표시한 시작점입니다.</p>
          <ul className="ks-lines">{infra.map((r, i) => line(r, open.length + i))}</ul>
        </details>
      )}
    </div>
  );
}

/** The "분석 근거" tab: why the path holds or not, where it can be cut, what to do. */
/** onException: a connection row asks for an exception on that connection only. */
/** children (the path's exception panel) go under the evidence, in its column when the tab is laid out side by side. */
export function PathEvidence({path: p, names, recs, recsError, onException, children}: {
  children?: ReactNode;
  path: DigestPath;
  names: Names;
  recs: Recommendations | null | undefined;
  recsError?: Error;
  onException?: (draft: ConnectionDraft) => void;
}) {
  if (p.value === "FALSE") {
    return (
      <div className="attack-evidence-tab">
        <div className="attack-path-detail"><h3>판정</h3><p>이 평가의 입력에서 경로가 성립하지 않습니다.</p><small>{p.definition_ref}</small></div>
        {children}
      </div>
    );
  }
  if (p.value === "UNKNOWN") {
    const reasons = p.reasons ?? [];
    return (
      <div className="attack-evidence-tab">
        <div className="attack-path-detail">
          <h3>판단하지 못한 이유</h3>
          <p>엔진이 반환한 사유 코드입니다. 필요한 자료가 수집되지 않았거나 현재 엔진이 평가할 수 없는 조건입니다.</p>
          {reasons.length ? <ul className="ks-list">{reasons.map(r => <li key={r}><code className="break-all">{r}</code></li>)}</ul> : <p>사유가 없습니다.</p>}
          <small>{p.definition_ref}</small>
        </div>
        {children}
      </div>
    );
  }
  const connections = uniqueConnections(p.connections);
  const fixes = fixPoints(p, names);
  return (
    <div className="attack-evidence-tab">
      <section className="attack-original-evidence">
        <div className="attack-path-detail">
          <h3>경로 성립 근거</h3>
          <p>경로 효과 <EffectName code={p.effect} /> · 서로 다른 연결 {connections.length}개</p>
          <div className="ks-connections">
          {connections.map(({connection: c, count}, i) => {
            const title = `${objectLabel(c.source, names)} → ${c.target ? objectLabel(c.target, names) : c.effect ? effectLabel(c.effect) : "—"}`;
            const refs = connectionRefs(c, names);
            const nameable = !!(refs.source || refs.target || refs.via.length);
            return (
              <details key={i}>
                <summary>{title}{count > 1 ? ` · 증인 ${count}개` : ""}</summary>
                <dl className="ks-kv">
                  <dt>효과</dt><dd><EffectName code={c.effect} /></dd>
                  <dt>시작</dt><dd>{objectLabel(c.source, names)}</dd>
                  {(c.via ?? []).length > 0 && <><dt>신원</dt><dd>{(c.via ?? []).map(v => objectLabel({uid: v}, names)).join(" → ")}</dd></>}
                  <dt>도달</dt><dd>{c.target ? objectLabel(c.target, names) : "대상 객체 없음"}</dd>
                </dl>
                {onException && (
                  <div className="workflow-buttons ks-connection-actions">
                    <button className="text-button" disabled={!nameable} title={nameable ? undefined : "이 연결의 객체 이름을 알 수 없어 조건을 만들 수 없습니다"}
                      onClick={() => onException({title, ...refs})}><ShieldOff size={13} />이 연결만 예외 요청</button>
                  </div>
                )}
              </details>
            );
          })}
          </div>
          <small>{p.definition_ref}</small>
          {children && <div className="ks-in-column">{children}</div>}
        </div>
        <div className="attack-path-detail">
          <h3>끊을 수 있는 지점</h3>
          <p>
            관측된 증인 기준입니다{fixes.basis ? ` (${fixes.basis}` : ""}{typeof fixes.witnesses === "number" ? `, 증인 ${fixes.witnesses}개` : ""}{fixes.basis ? ")" : ""}.
            각 지점의 대안 중 하나를 적용하면 해당 지점을 지나는 증인이 차단됩니다.
          </p>
          {fixes.points.length === 0 ? <p>찾은 지점이 없습니다.</p> : fixes.points.map((pt, i) => (
            <div key={i} className="ks-fix">
              <b>지점 {i + 1}{typeof pt.covers === "number" && <span className="ks-muted"> · 증인 {pt.covers}개 차단</span>}{pt.alternatives.length > 1 && <span className="ks-muted"> · 대안 {pt.alternatives.length}개 중 하나</span>}</b>
              <div className="ks-card-grid">
              {pt.alternatives.map((a, j) => (
                <div key={j} className="ks-alt">
                  <div className="ks-alt-head"><code>{a.kind}</code><b>{a.fix}</b>{a.assumed && <span className="ks-note">가정: {a.assumed}</span>}</div>
                  <dl className="ks-kv">
                    {/* one object, setting or request a line, as the 경로 요약 lists them */}
                    <dt>대상</dt><dd>{a.objects.length ? <ul className="ks-lines">{a.objects.map(o => <li key={o}><WholeNames text={o} /></li>)}</ul> : "—"}</dd>
                    {a.settings.length > 0 && <><dt>설정</dt><dd><ul className="ks-lines mono">{a.settings.map(s => <li key={s}>{s}</li>)}</ul></dd></>}
                    {a.requests.length > 0 && <><dt>차단되는 요청</dt><dd><Lines items={a.requests} /></dd></>}
                  </dl>
                </div>
              ))}
              </div>
            </div>
          ))}
          <PathRelations rel={relations(p)} />
        </div>
        <div className="attack-path-detail">
          <h3>조치 추천</h3>
          {recsError ? <div className="attack-limitations"><Info size={14} /><span>조치 추천을 읽지 못했습니다. {recsError.message}</span></div>
            : recs === undefined ? <p>불러오는 중…</p>
            : recs === null ? <p>이 평가에는 조치 추천이 없습니다. 평가 정보의 경고를 확인하세요.</p>
            : <PathRecommendation doc={recs} scenario={p.scenario} path={p.path} />}
        </div>
      </section>
    </div>
  );
}
