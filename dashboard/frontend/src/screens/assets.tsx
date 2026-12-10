import {useEffect, useMemo, useRef, useState} from "react";
import {Box, Boxes, Check, ChevronRight, Download, Info, Layers, Network, Search, Server} from "lucide-react";
import {toast} from "sonner";
import {Button} from "@/components/ui/button";
import {Input} from "@/components/ui/input";
import {Table, TableBody, TableCell, TableHead, TableHeader, TableRow} from "@/components/ui/table";
import {Tabs, TabsContent, TabsList, TabsTrigger} from "@/components/ui/tabs";
import {api, type AssetKind, type AssetList, type DigestPath, type Evaluation} from "@/api";
import {assetGraph, assetsCSV, download, pathsByAsset, stamp, type AssetGraph} from "@/lib/assets";
import {dateTime} from "@/lib/format";
import {useEvaluationOrLatest} from "@/lib/latest";
import {href, type AssetTab} from "@/lib/route";
import {useLoad} from "@/lib/use-load";
import {reasonLabel, unserved} from "@/lib/posture";
import {AssetExplorer, AssetIcon, AssetSheet} from "@/components/asset-explorer";
import {AreaTrend, Donut, type TrendPoint} from "@/components/charts";
import {ErrorNote, Loading, NoData, Panel, Picker, useTopOnPage} from "@/components/common";

const VALUE_ORDER: Record<string, number> = {TRUE: 0, UNKNOWN: 1, FALSE: 2};

const STATUS_LABEL: Record<string, string> = {COMPLETE: "수집 완료", PARTIAL: "부분 수집", FAILED: "수집 실패", UNKNOWN: "상태 미상"};

export function CollectionStatus({value}: {value: string}) {
  const complete = value === "COMPLETE";
  return <span className={`status ${complete ? "complete" : "partial"}`}>{complete ? <Check size={13} /> : <Info size={13} />} {STATUS_LABEL[value] ?? value}</span>;
}

/** Collection status of a kind by its type; types the snapshot does not list read UNKNOWN. */
export function statusLookup(kinds: AssetKind[]): (type: string) => string {
  const map = new Map(kinds.map(k => [k.type, k.status]));
  return type => map.get(type) ?? "UNKNOWN";
}

/** A kind's collection state, with the reason when it was not read whole; an API the cluster lacks reads so, not as a gap. */
export function KindStatus({k}: {k: AssetKind}) {
  if (unserved(k)) return <span className="status absent">{reasonLabel(k)}</span>;
  const why = reasonLabel(k);
  return <>{<CollectionStatus value={k.status} />}{why && <small className="ks-muted"> {why}</small>}</>;
}

/** Kinds not collected completely; kinds the cluster does not serve are not among them (the settings table lists them). */
export function incompleteKinds(kinds: AssetKind[]): AssetKind[] {
  return kinds.filter(k => k.status !== "COMPLETE" && !unserved(k));
}

/** "Secret(읽기 권한 없음)": an incomplete kind with why. */
export function incompleteText(k: AssetKind): string {
  return `${k.kind}(${reasonLabel(k) ?? STATUS_LABEL[k.status] ?? k.status})`;
}

// An evaluation is one cluster, so there is no cluster count to show.
const STAT_KINDS = [
  {name: "네임스페이스", kind: "Namespace", icon: Layers},
  {name: "노드", kind: "Node", icon: Server},
  {name: "디플로이먼트", kind: "Deployment", icon: Boxes},
  {name: "파드", kind: "Pod", icon: Box},
  {name: "서비스", kind: "Service", icon: Network},
];

/** Five count cards (namespace, node, deployment, pod, service); each opens the asset list. */
export function StatCards({list, evaluation}: {list: AssetList; evaluation?: string}) {
  const count = (kind: string) => list.assets.filter(a => a.kind === kind).length;
  const partial = (kind: string) => incompleteKinds(list.kinds).some(k => k.kind === kind);
  return (
    <div className="stat-grid">
      {STAT_KINDS.map(s => (
        <a className="stat-card" key={s.kind} href={href({name: "assets", evaluation, tab: "resources", kind: s.kind})}>
          <div className="stat-top"><span>{s.name}</span><s.icon size={19} /></div>
          <div className="stat-value">{count(s.kind).toLocaleString()}<span>개</span></div>
          <div className="stat-bottom"><span>{partial(s.kind) ? "수집된 항목 기준" : "현재 수집 결과"}</span><ChevronRight size={15} /></div>
        </a>
      ))}
    </div>
  );
}

/** Asset counts of the succeeded evaluations that recorded one, oldest first. */
export function assetTrend(evaluations: Evaluation[]): TrendPoint[] {
  return evaluations
    .filter(e => e.state === "SUCCEEDED" && typeof e.summary?.assets === "number")
    .slice()
    .reverse()
    .map(e => {
      // labelled by when the evaluation ran, like the path trend (a fixed snapshot keeps one collection time)
      const at = dateTime(e.finished_at ?? e.collected_at);
      return {label: at.slice(5, 16), value: e.summary!.assets!, title: `${at} 평가 · 수집 ${dateTime(e.collected_at)} · ${e.id}`};
    });
}

export function AssetHistory({evaluations, height}: {evaluations: Evaluation[] | undefined; height?: number}) {
  if (!evaluations) return <Loading />;
  const points = assetTrend(evaluations);
  if (points.length < 2) return <NoData title="비교할 이력이 없습니다">자산 수를 기록한 평가가 두 번 이상 있으면 변화 추이를 볼 수 있습니다.</NoData>;
  return <AreaTrend points={points} height={height} />;
}

/** The kubelet versions the nodes report, a slice per version: a cluster mid-upgrade shows more than one. */
export function KubeletVersions({list}: {list: AssetList}) {
  const nodes = list.assets.filter(a => a.kind === "Node");
  const counts = new Map<string, number>();
  for (const n of nodes) counts.set(n.version || "미확인", (counts.get(n.version || "미확인") ?? 0) + 1);
  const data = [...counts].sort((a, b) => b[1] - a[1]).map(([name, value]) => ({name, value}));
  return <Donut data={data} center={String(data.length)} label="버전" />;
}

function versionOf(list: AssetList): string {
  const versions = [...new Set(list.assets.filter(a => a.kind === "Node" && a.version).map(a => a.version!))].sort();
  return versions.length ? versions.join(", ") : "미확인";
}

/** Everything the asset screens read for one evaluation. */
export function useAssetData(id: string | undefined) {
  const evaluation = useEvaluationOrLatest(id);
  const e = evaluation.data ?? undefined;
  const list = useLoad(signal => (e ? api.assets(e.id, signal) : Promise.resolve(null)), [e?.id ?? ""]);
  const paths = useLoad(signal => (e ? api.paths(e.id, {}, signal) : Promise.resolve(null)), [e?.id ?? ""]);
  return {evaluation, list, paths};
}

const PAGE = 15;

function ResourceList({list, kind, setKind, onOpen}: {list: AssetList; kind: string; setKind: (k: string) => void; onOpen: (uid: string) => void}) {
  const [query, setQuery] = useState("");
  const [namespace, setNamespace] = useState("all");
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [query, kind, namespace]);
  const top = useRef<HTMLDivElement>(null);
  useTopOnPage(top, page);
  const statusOf = useMemo(() => statusLookup(list.kinds), [list]);
  const rows = list.assets.filter(a =>
    (kind === "all" || a.kind === kind) &&
    (namespace === "all" || (a.namespace ?? "") === (namespace === "__cluster" ? "" : namespace)) &&
    [a.name, a.kind, a.namespace ?? ""].join(" ").toLowerCase().includes(query.toLowerCase()));
  const relationCount = useMemo(() => {
    const g = assetGraph(list.assets);
    const out = new Map<string, number>();
    const add = (id: string) => out.set(id, (out.get(id) ?? 0) + 1);
    for (const [c, p] of g.parent) { add(c); add(p); }
    for (const e of g.selects) { add(e.source); add(e.target); }
    return out;
  }, [list]);
  function exportCSV() {
    const name = `kubeseek-assets-${stamp()}.csv`;
    download(name, assetsCSV(rows, statusOf), "text/csv;charset=utf-8");
    recordExport(name, "CSV");
    toast.success("자산 CSV를 내려받았습니다.");
  }
  const kinds = [...new Set(list.assets.map(a => a.kind))].sort();
  const namespaces = [...new Set(list.assets.map(a => a.namespace ?? ""))].sort();
  return (
    <Panel title={`수집된 자산 ${rows.length.toLocaleString()}개`} extra={<button className="text-button" onClick={exportCSV}><Download size={15} /> CSV</button>}>
      <div className="table-toolbar" ref={top}>
        <div className="search-input"><Search size={17} /><Input placeholder="자산 이름, 유형 검색" value={query} onChange={e => setQuery(e.target.value)} aria-label="자산 검색" /></div>
        <Picker label="자산 유형" value={kind} onChange={setKind} items={[{value: "all", label: "모든 자산 유형"}, ...kinds.map(k => ({value: k, label: k}))]} />
        <Picker label="네임스페이스" value={namespace} onChange={setNamespace} items={[{value: "all", label: "모든 네임스페이스"}, ...namespaces.map(n => ({value: n || "__cluster", label: n || "클러스터 범위"}))]} />
      </div>
      <Table aria-label="자산 목록">
        <TableHeader><TableRow><TableHead>자산 이름</TableHead><TableHead>유형</TableHead><TableHead>네임스페이스</TableHead><TableHead>관계</TableHead><TableHead>수집 상태</TableHead></TableRow></TableHeader>
        <TableBody>
          {rows.slice((page - 1) * PAGE, page * PAGE).map(a => (
            <TableRow key={a.uid}>
              <TableCell><button className="table-link resource-link" onClick={() => onOpen(a.uid)}><span className="resource-icon"><AssetIcon kind={a.kind} size={16} /></span>{a.name}</button></TableCell>
              <TableCell><span className="kind-badge">{a.kind}</span></TableCell>
              <TableCell>{a.namespace || "—"}</TableCell>
              <TableCell>{relationCount.get(a.uid) ?? 0}</TableCell>
              <TableCell><CollectionStatus value={statusOf(a.type)} /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {!rows.length && <NoData title="일치하는 자산이 없습니다">검색어나 필터를 바꿔 보세요.</NoData>}
      <div className="pagination-bar">
        <span>{rows.length ? `${(page - 1) * PAGE + 1}–${Math.min(page * PAGE, rows.length)}` : "0"} / {rows.length}개</span>
        <div>
          <Button variant="outline" size="sm" disabled={page === 1} onClick={() => setPage(p => p - 1)}>이전</Button>
          <span>{page} / {Math.max(1, Math.ceil(rows.length / PAGE))}</span>
          <Button variant="outline" size="sm" disabled={page * PAGE >= rows.length} onClick={() => setPage(p => p + 1)}>다음</Button>
        </div>
      </div>
    </Panel>
  );
}

/** What the counts don't say: version, collection state and time. */
function CollectionLine({list}: {list: AssetList}) {
  const incomplete = incompleteKinds(list.kinds);
  return (
    <div className="collection-line">
      <span>Kubernetes <span className="version-badge">{versionOf(list)}</span></span>
      <span>{dateTime(list.collected_at)} 수집</span>
      <CollectionStatus value={incomplete.length ? "PARTIAL" : "COMPLETE"} />
      {incomplete.length > 0 && <small>완전히 수집되지 않은 리소스 유형: {incomplete.map(incompleteText).join(", ")}</small>}
    </div>
  );
}

function AssetOverview({list, evaluations}: {list: AssetList; evaluations: Evaluation[] | undefined}) {
  const byKind = new Map<string, number>();
  for (const a of list.assets) byKind.set(a.kind, (byKind.get(a.kind) ?? 0) + 1);
  const top = [...byKind].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([name, value]) => ({name, value}));
  return (
    <>
      <StatCards list={list} evaluation={list.evaluation} />
      <div className="assets-overview">
        <Panel title="자산 개수 변화"><AssetHistory evaluations={evaluations} /></Panel>
        <Panel title="자산 유형"><Donut data={top} center={String(list.assets.length)} label="전체 자산" /><p className="panel-note">상위 4개 자산 유형</p></Panel>
        <Panel title="노드 버전"><KubeletVersions list={list} /><p className="panel-note">노드 {list.assets.filter(a => a.kind === "Node").length}개에서 수집한 kubelet 버전</p></Panel>
      </div>
    </>
  );
}

// Downloads made in this browser tab, shown on the reports screen.
export type ExportRecord = {name: string; type: string; at: string};
const exportLog: ExportRecord[] = [];
const EXPORT_EVENT = "kubeseek:export";
export function recordExport(name: string, type: string) {
  exportLog.unshift({name, type, at: new Date().toISOString()});
  window.dispatchEvent(new Event(EXPORT_EVENT));
}
export function useExportLog(): ExportRecord[] {
  const [, setTick] = useState(0);
  useEffect(() => {
    const changed = () => setTick(t => t + 1);
    window.addEventListener(EXPORT_EVENT, changed);
    return () => window.removeEventListener(EXPORT_EVENT, changed);
  }, []);
  return exportLog;
}

type Props = {tab?: AssetTab; evaluation?: string; uid?: string; kind?: string};

export function AssetsView({tab, evaluation: evaluationID, uid, kind: kindParam}: Props) {
  const {evaluation, list, paths} = useAssetData(evaluationID);
  const history = useLoad(signal => api.evaluations({limit: 30}, signal), []);
  const projects = useLoad(signal => api.projects(signal), []);
  const [assetTab, setAssetTab] = useState<AssetTab>(tab ?? "overview");
  const [kind, setKind] = useState(kindParam ?? "all");
  const [open, setOpen] = useState<string | null>(null);
  const [listOpen, setListOpen] = useState(!!tab);
  useEffect(() => { if (tab) { setAssetTab(tab); setListOpen(true); } }, [tab]);
  useEffect(() => { setKind(kindParam ?? "all"); }, [kindParam]);
  useEffect(() => {
    if (listOpen && tab) document.querySelector(".inventory-details")?.scrollIntoView({block: "start"});
  }, [listOpen, tab, list.data]);
  const data = list.data;
  const graph: AssetGraph | undefined = useMemo(() => (data ? assetGraph(data.assets) : undefined), [data]);
  const byAsset = useMemo(() => {
    const sorted: DigestPath[] = [...(paths.data?.paths ?? [])].sort((a, b) => VALUE_ORDER[a.value] - VALUE_ORDER[b.value]);
    return pathsByAsset(sorted);
  }, [paths.data]);
  const statusOf = useMemo(() => statusLookup(data?.kinds ?? []), [data]);

  if (evaluation.error) return <ErrorNote error={evaluation.error}>평가를 읽지 못했습니다.</ErrorNote>;
  if (evaluation.data === null) {
    return <NoData title="완료된 평가가 없습니다" icon={Boxes}>“지금 평가”로 평가를 시작하세요. 평가가 성공하면 그 스냅샷의 자산이 여기에 표시됩니다.</NoData>;
  }
  if (list.error) return <ErrorNote error={list.error}>자산을 읽지 못했습니다.</ErrorNote>;
  if (!data || !graph) return <Loading />;
  const reload = () => { list.reload(); paths.reload(); projects.reload(); };

  return (
    <>
      {evaluationID && <div className="explorer-hint"><Info size={14} />평가 <span className="mono">{data.evaluation}</span>의 스냅샷({dateTime(data.collected_at)})을 보고 있습니다. <a className="table-link" href={href({name: "assets"})}>최신 평가로</a></div>}
      <ErrorNote error={paths.error}>경로를 읽지 못해 경로 배지를 보이지 않습니다.</ErrorNote>
      <AssetExplorer
        graph={graph}
        evaluation={data.evaluation}
        projects={projects.data?.projects ?? []}
        paths={byAsset}
        settingsAvailable={data.settings_available}
        statusOf={statusOf}
        focusUid={uid}
        onRefresh={reload}
      />
      <details className="inventory-details" open={listOpen} onToggle={e => setListOpen((e.currentTarget as HTMLDetailsElement).open)}>
        <summary>전체 자산 목록 · 수집 상태</summary>
        <div className="page-intro">
          <CollectionLine list={data} />
          <span className="inventory-total">총 <strong>{data.assets.length}</strong>개 자산</span>
        </div>
        <Tabs value={assetTab} onValueChange={v => setAssetTab(v as AssetTab)} className="main-tabs">
          <TabsList>
            <TabsTrigger value="overview">개요</TabsTrigger>
            <TabsTrigger value="resources">전체 자산</TabsTrigger>
          </TabsList>
          <TabsContent value="overview"><AssetOverview list={data} evaluations={history.data?.evaluations} /></TabsContent>
          <TabsContent value="resources"><ResourceList list={data} kind={kind} setKind={setKind} onOpen={setOpen} /></TabsContent>
        </Tabs>
      </details>
      <AssetSheet graph={graph} evaluation={data.evaluation} selectedId={open} onSelect={setOpen} paths={byAsset} settingsAvailable={data.settings_available} statusOf={statusOf} />
    </>
  );
}
