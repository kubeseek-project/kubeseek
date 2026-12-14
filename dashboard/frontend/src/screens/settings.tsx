import {useEffect, useState, type FormEvent} from "react";
import {Database, Network, Save, ShieldCheck} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {Input} from "@/components/ui/input";
import {Table, TableBody, TableCell, TableHead, TableHeader, TableRow} from "@/components/ui/table";
import {api, type AuditRecord, type Settings} from "@/api";
import {refreshAll, useLoad} from "@/lib/use-load";
import {latestSucceeded} from "@/lib/latest";
import {KindStatus} from "@/screens/assets";
import {unserved} from "@/lib/posture";
import {AUDIT_LABEL, dateTime} from "@/lib/format";
import {ErrorNote, FieldSelect, Loading, PageIntro, Panel} from "@/components/common";
import {usePrefs} from "@/lib/prefs";

type FieldErrors = {quiet?: string; interval?: string};

function SettingsForm({onSaved}: {onSaved: () => void}) {
  const current = useLoad(signal => api.settings(signal), []);
  const [form, setForm] = useState<{auto: boolean; quiet: string; interval: string}>();
  const [saving, setSaving] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});

  useEffect(() => {
    const s = current.data;
    if (s) setForm({auto: s.auto, quiet: String(s.quiet_period_seconds), interval: String(s.min_interval_seconds)});
  }, [current.data]);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!form) return;
    const quiet = Number(form.quiet), interval = Number(form.interval);
    const found: FieldErrors = {};
    if (form.quiet.trim() === "" || !Number.isInteger(quiet) || quiet < 0 || quiet > 86400) found.quiet = "0부터 86400까지의 정수로 입력하세요.";
    if (form.interval.trim() === "" || !Number.isInteger(interval) || interval < 0 || interval > 604800) found.interval = "0부터 604800까지의 정수로 입력하세요.";
    setErrors(found);
    const first = found.quiet ? "settings-quiet" : found.interval ? "settings-interval" : "";
    if (first) return void document.getElementById(first)?.focus();
    const next: Settings = {auto: form.auto, quiet_period_seconds: quiet, min_interval_seconds: interval};
    setSaving(true);
    try {
      await api.saveSettings(next);
      toast.success("설정을 저장했습니다.");
      current.reload();
      onSaved();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "저장하지 못했습니다.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="자동 평가">
      <ErrorNote error={current.error}>설정을 읽지 못했습니다.</ErrorNote>
      {!form ? (current.loading && <Loading />) : (
        <form className="ks-form" onSubmit={save} noValidate>
          <label className="ks-check">
            <input type="checkbox" checked={form.auto} onChange={e => setForm({...form, auto: e.target.checked})} />
            <span>변경이 관측되면 자동 평가</span>
          </label>
          <label>
            <span>안정화 대기 시간 (초)</span>
            <Input id="settings-quiet" type="number" min={0} max={86400} value={form.quiet} onChange={e => setForm({...form, quiet: e.target.value})}
              aria-invalid={!!errors.quiet || undefined} aria-describedby={errors.quiet ? "settings-quiet-error settings-quiet-help" : "settings-quiet-help"} />
            {errors.quiet && <small id="settings-quiet-error" className="ks-field-error">{errors.quiet}</small>}
            <small id="settings-quiet-help">마지막 변경 이후 이 시간 동안 추가 변경이 없으면 평가를 실행합니다.</small>
          </label>
          <label>
            <span>최소 간격 (초)</span>
            <Input id="settings-interval" type="number" min={0} max={604800} value={form.interval} onChange={e => setForm({...form, interval: e.target.value})}
              aria-invalid={!!errors.interval || undefined} aria-describedby={errors.interval ? "settings-interval-error settings-interval-help" : "settings-interval-help"} />
            {errors.interval && <small id="settings-interval-error" className="ks-field-error">{errors.interval}</small>}
            <small id="settings-interval-help">자동 평가 사이에 두는 최소 시간입니다. 수동 평가에는 적용하지 않습니다.</small>
          </label>
          <div><Button type="submit" className="primary-button" disabled={saving}><Save /> 저장</Button></div>
        </form>
      )}
    </Panel>
  );
}

/** What the screens show and count first, kept in this browser; applied at once. */
function DisplayDefaults() {
  const [prefs, set] = usePrefs();
  return (
    <Panel title="표시 기본값">
      <div className="ks-form settings-prefs">
        <label>
          <span>노드 인프라 점검 항목</span>
          <FieldSelect label="노드 인프라 점검 항목" value={prefs.infra} onChange={v => set({infra: v === "show" ? "show" : "hide"})}
            options={[{value: "hide", label: "숨기기"}, {value: "show", label: "보기"}]} />
          <small>취약 객체가 모두 노드 인프라(CNI·kube-proxy DaemonSet, 컨트롤 플레인 Pod)인 점검 항목을 설정 점검 목록·요약, 홈 대시보드, 사이드바 개수에 넣을지 정합니다. 설정 점검 화면의 보기·숨기기는 그 화면에서만 바꿉니다.</small>
        </label>
        <label>
          <span>설정 점검 요약 단위</span>
          <FieldSelect label="설정 점검 요약 단위" value={prefs.checksUnit} onChange={v => set({checksUnit: v === "object" ? "object" : "check"})}
            options={[{value: "check", label: "점검 단위"}, {value: "object", label: "객체 단위"}]} />
          <small>설정 점검 화면의 요약이 처음 세는 단위입니다.</small>
        </label>
        <label>
          <span>점검 내보내기의 노드 인프라 객체</span>
          <FieldSelect label="점검 내보내기의 노드 인프라 객체" value={prefs.exportInfra ? "include" : "exclude"} onChange={v => set({exportInfra: v !== "exclude"})}
            options={[{value: "include", label: "포함"}, {value: "exclude", label: "제외"}]} />
          <small>보고서 화면에서 설정 점검 CSV·OCSF·ASFF를 내보낼 때 처음 고른 값입니다.</small>
        </label>
        <p className="settings-prefs-note">이 브라우저에만 저장되며, 바꾸면 바로 적용됩니다.</p>
      </div>
    </Panel>
  );
}

const PAGE = 50;

export function Audit({version}: {version: number}) {
  const first = useLoad(signal => api.audit({limit: PAGE}, signal), [version], 10000);
  const [older, setOlder] = useState<AuditRecord[]>([]);
  const [end, setEnd] = useState(false);
  const [busy, setBusy] = useState(false);
  const head = first.data?.records ?? [];
  const seen = new Set(head.map(r => r.seq));
  const rows = [...head, ...older.filter(r => !seen.has(r.seq))];
  useEffect(() => { if (first.data && first.data.records.length < PAGE) setEnd(true); }, [first.data]);

  async function more() {
    const last = rows[rows.length - 1];
    if (!last) return;
    setBusy(true);
    try {
      const page = await api.audit({limit: PAGE, before: last.seq});
      setOlder(o => [...o, ...page.records]);
      if (page.records.length < PAGE) setEnd(true);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "더 불러오지 못했습니다.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel title="감사 기록" extra={<span className="subtle">작업 내용, 시각, 요청 출처(주소)를 기록합니다. 로그인 기능이 없어 사용자 계정은 기록하지 않습니다.</span>}>
      <ErrorNote error={first.error}>감사 기록을 읽지 못했습니다.</ErrorNote>
      {first.loading && !first.data ? <Loading /> : rows.length === 0 ? <p className="ks-muted">기록이 없습니다.</p> : (
        <>
          {/* scrolls inside the window; reaching its end loads the older page, as "더 보기" does */}
          <div className="list-scroll list-scroll-short" role="region" aria-label="감사 기록 목록" tabIndex={0}
            onScroll={ev => { const s = ev.currentTarget; if (!end && !busy && s.scrollHeight - s.scrollTop - s.clientHeight < 80) void more(); }}>
          <Table aria-label="감사 기록">
            <TableHeader>
              <TableRow><TableHead>시각</TableHead><TableHead>작업</TableHead><TableHead>대상</TableHead><TableHead>출처</TableHead><TableHead>내용</TableHead></TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(r => (
                <TableRow key={r.seq}>
                  <TableCell className="whitespace-nowrap">{dateTime(r.at)}</TableCell>
                  <TableCell>{AUDIT_LABEL[r.action] ?? r.action}</TableCell>
                  <TableCell className="mono">{r.target ?? "—"}</TableCell>
                  <TableCell className="mono">{r.source ?? "—"}</TableCell>
                  <TableCell className="ks-wrap">{r.detail || "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </div>
          {!end && <div className="ks-more"><Button variant="outline" onClick={more} disabled={busy}>더 보기</Button></div>}
        </>
      )}
    </Panel>
  );
}

const SOURCE_LABEL: Record<string, string> = {files: "파일 입력 (고정 스냅샷)", collect: "평가마다 수집", watch: "상주 관측"};

function Connection() {
  const status = useLoad(signal => api.status(signal), [], 10000);
  const s = status.data;
  return (
    <Panel title="서버 연결">
      <ErrorNote error={status.error}>서버에 연결하지 못했습니다.</ErrorNote>
      <div className="settings-grid">
        <div><span>연결 상태</span><strong>{s ? "연결됨" : status.error ? "연결 오류" : "연결 중"}</strong></div>
        <div><span>서버 버전</span><strong>{s?.version ?? "—"}</strong></div>
        <div><span>입력 방식</span><strong>{s ? SOURCE_LABEL[s.source] ?? s.source : "—"}</strong></div>
        {/* the id is long: a line of its own, so the narrower panel does not break it */}
        <div className="settings-wide"><span>클러스터 ID</span><strong className="mono" title="kube-system 네임스페이스의 UID로 정한 식별자입니다">{s?.cluster_id ?? "—"}</strong></div>
      </div>
      <div className="settings-actions"><Button variant="outline" onClick={() => { refreshAll(); toast.success("화면을 새로고침했습니다."); }}>새로고침</Button></div>
    </Panel>
  );
}

function DataFlow() {
  return (
    <Panel title="데이터 흐름">
      <div className="privacy-row"><Network size={20} /><div><b>클러스터 → 스냅샷</b><p>수집기가 Kubernetes API 객체를 허용 목록 기준으로 선별 추출해 스냅샷 하나로 봉인합니다. Secret 본문·ConfigMap 값·환경변수 값·명령줄은 담지 않습니다.</p></div></div>
      <div className="privacy-row"><ShieldCheck size={20} /><div><b>스냅샷 → 엔진 평가</b><p>이미지에 고정된 엔진과 시나리오가 스냅샷 전체를 평가해 보고서·경로 요약·조치 추천을 만듭니다. 대시보드는 엔진 결과를 다시 판정하지 않습니다.</p></div></div>
      <div className="privacy-row"><Database size={20} /><div><b>결과 저장</b><p>평가마다 서버 데이터 디렉터리에 저장합니다(SQLite 색인 + 파일). 프로젝트·예외·조치 상태도 같은 저장소에 남고, 변경 내역은 감사 이력에 남습니다.</p></div></div>
    </Panel>
  );
}

function Collection() {
  const latest = useLoad(signal => latestSucceeded(signal), []);
  const list = useLoad(signal => (latest.data ? api.assets(latest.data.id, signal) : Promise.resolve(null)), [latest.data?.id ?? ""]);
  return (
    <Panel title="종류별 수집 상태" extra={list.data && <span className="subtle">평가 {list.data.evaluation} · 수집 {dateTime(list.data.collected_at)}</span>}>
      <ErrorNote error={latest.error ?? list.error}>수집 상태를 읽지 못했습니다.</ErrorNote>
      {latest.data === null ? <p className="ks-muted">완료된 평가가 없습니다.</p> : !list.data ? <Loading /> : (
        <div className="list-scroll list-scroll-short" role="region" aria-label="종류별 수집 상태 목록" tabIndex={0}>
        <Table aria-label="종류별 수집 상태">
          <TableHeader><TableRow><TableHead>종류</TableHead><TableHead>API 버전</TableHead><TableHead>범위</TableHead><TableHead>상태</TableHead><TableHead>객체 수</TableHead></TableRow></TableHeader>
          <TableBody>
            {list.data.kinds.map(k => (
              <TableRow key={k.type}>
                <TableCell>{k.kind}{!k.listed && <small className="ks-muted"> (자산 목록 제외)</small>}</TableCell>
                <TableCell className="mono">{k.api_version ?? "—"}</TableCell>
                {/* a kind the cluster does not serve has no scope or count to tell */}
                <TableCell>{unserved(k) ? "—" : k.namespaced ? "네임스페이스" : "클러스터"}</TableCell>
                <TableCell><KindStatus k={k} /></TableCell>
                <TableCell>{unserved(k) ? "—" : k.count.toLocaleString()}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        </div>
      )}
    </Panel>
  );
}

export function SettingsView() {
  const [version, setVersion] = useState(0);
  return (
    <>
      <PageIntro title="설정">서버 연결, 자동 평가, 표시 기본값, 수집 상태와 감사 기록입니다.</PageIntro>
      {/* three short panels side by side rather than full-width bands */}
      <div className="settings-two">
        <Connection />
        <SettingsForm onSaved={() => setVersion(v => v + 1)} />
        <DisplayDefaults />
      </div>
      <DataFlow />
      <Collection />
      <Audit version={version} />
    </>
  );
}
