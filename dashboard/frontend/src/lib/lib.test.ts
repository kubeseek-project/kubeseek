import {test} from "node:test";
import assert from "node:assert/strict";
import {href, parseRoute, type Route} from "./route.ts";
import {ago, dateTime, duration, phaseText} from "./format.ts";
import {addDismissed} from "./dismissed.ts";
import {countValues, fixPoints, groupByScenario, objectLabel, RELATION_REASONS, relations, splitRelations, searchPaths, sortPaths, stepName, uniqueConnections} from "./paths.ts";
import {containView, groupGraph, groupMarks, pathBounds, pathGraph, pathLayout, pathLayoutFor, recommendationMarks, routeOf, traceThrough} from "./graph.ts";
import {byRisk, infraPaths, parseRecommendations, pathResult, riskBasis, riskReasons, severityLine, topCounts, unrankedCandidates, type Recommendations} from "./recommend.ts";
import {ApiError, createClient} from "../api/client.ts";
import {ancestors, assetGraph, KIND_GROUP, kindGroupId, csv, csvCell, foldStructure, inProject, nameLines, neighborhood, pathsByAsset, kindStacks, satellitePoint, selectorMatches, serviceAnchors, stackPoint, startNamespace, structureLayout} from "./assets.ts";
import type {Asset} from "../api/client.ts";
import type {DigestPath} from "../api/client.ts";
import {assumedSentence, assumptionText, byCategory, pathAssumptions, restsOnVulnerable} from "./assumptions.ts";
import {pathStory, scenarioParts} from "./story.ts";
import {comparisonRule, pathReason, reasonsLine, reasonText, selectionReasons} from "./selection.ts";
import {acceptanceNote, acceptanceOf, connectionRefs, countAcceptance, endRef, matchLines} from "./exceptions.ts";
import {checksToFix, coverage as checkCoverage, filterChecks, infraChecks, infraOnly, linked, passRate, percent, pick, severityCounts, sortChecks, sortChecksBy, tally} from "./checks.ts";
import type {CheckRow} from "../api/client.ts";
import {DEFAULT_PREFS, parsePrefs} from "./prefs.ts";
import {EFFECT_LABEL, effectLabel} from "./effects.ts";
import {kindFamily} from "./kind-color.ts";
import {evaluatedAt, evaluationTime, lastDays, localDay, periodStart, rangeBounds, withinPeriod} from "./period.ts";
import {buildTrend, trendChange, trendClusters, trendCSV, trendWindow, type TrendEvaluation} from "./trend.ts";
import {adminChain, adminMap, chainModels, edgeTag, parseChains, reachedStates, reachRows, shortLabel, stateLabel, stateParts} from "./chains.ts";
import {CLUSTER_SCOPE, composition, concentration, coverage, gains, pathTrend, reasonLabel, remediationProgress, starts, thinTrend, unserved} from "./posture.ts";

test("routes round-trip", () => {
  const routes: Route[] = [
    {name: "overview"},
    {name: "evaluations"},
    {name: "settings"},
    {name: "record", id: "20261207T080245Z-5cf991"},
    {name: "evaluation", id: "20261207T080245Z-5cf991", filter: {value: "TRUE", scenario: undefined, q: "pod/a b", project: "0123456789ab", ns: undefined, accepted: undefined, infra: undefined, view: undefined}},
    {name: "evaluation", id: "20261207T080245Z-5cf991", filter: {value: undefined, scenario: undefined, q: undefined, project: undefined, ns: undefined, accepted: "show", infra: "show", view: "chains"}},
    {name: "recommendations", id: "20261207T080245Z-5cf991", criterion: "EASE", tab: "paths"},
    {name: "recommendations", id: "20261207T080245Z-5cf991", criterion: undefined, tab: undefined},
    {name: "path", id: "20261207T080245Z-5cf991", scenario: "KubeSeek-043", path: "p/0 1", filter: {value: undefined, scenario: "KubeSeek-043", q: undefined, project: undefined, ns: "default", accepted: undefined, infra: undefined, view: undefined}},
    {name: "graph"},
    {name: "latest-recommendations"},
    {name: "assets", tab: "resources", evaluation: "20261207T080245Z-5cf991", uid: "u-1", kind: "Pod"},
    {name: "assets", tab: undefined, evaluation: undefined, uid: undefined, kind: undefined},
    {name: "reports"},
    {name: "operations", tab: "compare", base: "20261207T080245Z-5cf991", head: "20261208T080245Z-aaaaaa"},
    {name: "operations", tab: "trend", base: undefined, head: undefined},
    {name: "operations", tab: undefined, base: undefined, head: undefined},
  ];
  assert.equal((parseRoute("#/evaluations/x?view=bogus") as {filter: {view?: string}}).filter.view, undefined);
  assert.equal((parseRoute("#/operations?tab=bogus") as {tab?: string}).tab, undefined);
  assert.equal((parseRoute("#/assets?tab=bogus") as {tab?: string}).tab, undefined);
  assert.equal((parseRoute("#/evaluations/x/recommendations?tab=bogus") as {tab?: string}).tab, undefined);
  for (const r of routes) assert.deepEqual(parseRoute(href(r)), r);
  assert.deepEqual(parseRoute(""), {name: "overview"});
  assert.equal(parseRoute("#/nothing").name, "not-found");
  assert.equal(parseRoute("#/evaluations/x/paths/only").name, "not-found");
  assert.equal(parseRoute("#/evaluations/%E0%A4%A").name, "not-found");
});

test("format", () => {
  assert.equal(dateTime(undefined), "—");
  assert.equal(dateTime("garbage"), "garbage");
  assert.equal(duration("2026-12-07T00:00:00Z", "2026-12-07T00:00:12.4Z"), "12초");
  assert.equal(duration("2026-12-07T00:00:00Z", "2026-12-07T00:03:04Z"), "3분 4초");
  assert.equal(duration("2026-12-07T00:00:00Z", "2026-12-07T01:02:00Z"), "1시간 2분");
  assert.equal(duration("2026-12-07T00:00:00Z", undefined), "—");
  assert.equal(phaseText({phase: "engine", progress: {completed_paths: 198, total_paths: 382}}), "경로 평가 중 198/382 (51%)");
  assert.equal(phaseText({phase: "engine"}), "경로 평가 중", "before the engine's first count");
  assert.equal(phaseText({phase: "digest", progress: {completed_paths: 382, total_paths: 382}}), "결과 정리 중");
  assert.equal(phaseText({}), "");
  const now = Date.parse("2026-12-09T12:00:00Z");
  assert.equal(ago("2026-12-09T11:59:40Z", now), "방금");
  assert.equal(ago("2026-12-09T11:48:00Z", now), "12분 전");
  assert.equal(ago("2026-12-08T07:00:00Z", now), "29시간 전");
  assert.equal(ago("2026-12-06T12:00:00Z", now), "3일 전");
  assert.equal(ago(undefined, now), "—");
});

test("posture: composition and path trend", () => {
  const list = (kinds: Record<string, number>, status: Record<string, string> = {}) => ({
    assets: Object.entries(kinds).flatMap(([kind, n]) => Array.from({length: n}, () => ({kind}))),
    kinds: Object.keys({...kinds, ...status}).map(kind => ({kind, status: status[kind] ?? "COMPLETE", count: kinds[kind] ?? 0})),
  });
  const now = list({Node: 3, Deployment: 4, DaemonSet: 1, RoleBinding: 2, ClusterRoleBinding: 5, Pod: 9}, {Secret: "PARTIAL", StatefulSet: "UNKNOWN"});
  const rows = composition(now, list({Node: 3, Deployment: 2, Pod: 12}));
  const row = (label: string) => rows.find(r => r.label === label)!;
  assert.deepEqual([row("노드").n, row("노드").delta], [3, 0]);
  assert.deepEqual([row("워크로드").n, row("워크로드").delta], [5, 3], "Deployment and DaemonSet together");
  assert.deepEqual([row("파드").n, row("파드").delta], [9, -3]);
  assert.equal(row("RBAC 바인딩").n, 7);
  assert.equal(row("시크릿").partial, true, "a kind read in part marks its count");
  assert.equal(row("워크로드").partial, false, "an API the cluster does not serve does not");
  assert.equal(composition(now)[0].delta, undefined, "no change without an earlier snapshot");
  const e = (id: string, state: string, TRUE?: number) => ({id, state, finished_at: "2026-12-09T07:44:01Z", summary: TRUE === undefined ? undefined : {paths: {TRUE, UNKNOWN: 1}}});
  const trend = pathTrend([e("c", "SUCCEEDED", 150), e("x", "CANCELED"), e("b", "FAILED", 9), e("a", "SUCCEEDED", 157)]);
  assert.deepEqual(trend.map(p => [p.id, p.TRUE]), [["a", 157], ["c", 150]], "succeeded only, oldest first");
  const checked = pathTrend([{...e("d", "SUCCEEDED", 3), summary: {paths: {TRUE: 3, UNKNOWN: 0}, checks: {checks: {fail: 19}}}}, e("a", "SUCCEEDED", 157)]);
  assert.deepEqual(checked.map(p => p.FAIL), [undefined, 19], "failing checks where the evaluation has checks");
  const risky = pathTrend([{...e("d", "SUCCEEDED", 3), summary: {paths: {TRUE: 3, UNKNOWN: 0}, checks: {checks: {fail: 19}, fail_objects: 7}}}, {...e("a", "SUCCEEDED", 5), summary: {paths: {TRUE: 5, UNKNOWN: 0}, checks: {checks: {fail: 2}}}}]);
  assert.deepEqual(risky.map(p => p.RISKY), [undefined, 7], "objects failing a check where the server counted them");
});

test("dismissed notices", () => {
  assert.deepEqual(addDismissed(["a", "b"], "a"), ["b", "a"], "closing again moves it to the newest");
  const many = Array.from({length: 60}, (_, i) => `k${i}`).reduce<string[]>(addDismissed, []);
  assert.equal(many.length, 50);
  assert.equal(many[0], "k10", "the oldest are dropped first");
});

const p = (scenario: string, path: string, value: DigestPath["value"], extra: Partial<DigestPath> = {}): DigestPath =>
  ({scenario, definition_ref: "builtin:" + scenario, name: scenario + " name", path, value, ...extra});

test("paths: order, counts, search, groups", () => {
  const paths = [p("KubeSeek-010", "p001", "FALSE"), p("KubeSeek-2", "p002", "UNKNOWN", {reasons: ["rbac_collection_incomplete:x"]}), p("KubeSeek-2", "p001", "TRUE"), p("KubeSeek-10", "p001", "TRUE")];
  assert.deepEqual(sortPaths(paths).map(x => `${x.value} ${x.scenario}/${x.path}`), [
    "TRUE KubeSeek-2/p001", "TRUE KubeSeek-10/p001", "UNKNOWN KubeSeek-2/p002", "FALSE KubeSeek-010/p001",
  ]);
  assert.deepEqual(countValues(paths), {TRUE: 2, FALSE: 1, UNKNOWN: 1});
  assert.deepEqual(searchPaths(paths, "RBAC_collection").map(x => x.path), ["p002"]);
  assert.equal(searchPaths(paths, "  ").length, 4);
  const groups = groupByScenario(paths);
  assert.deepEqual(groups.map(g => [g.scenario, g.counts.TRUE, g.counts.UNKNOWN, g.paths.length]), [["KubeSeek-2", 1, 1, 2], ["KubeSeek-10", 1, 0, 1], ["KubeSeek-010", 0, 0, 1]]);
});

test("paths: names and connections", () => {
  const names = {"pod-app": {kind: "Pod", name: "app", namespace: "default"}};
  assert.equal(objectLabel({uid: "pod-app", kind: "PodContainer", container: "web"}, names), "Pod default/app · 컨테이너 web");
  assert.equal(objectLabel({kind: "Node", name: "n1", namespace: ""}), "Node n1");
  assert.equal(objectLabel({uid: "u1"}), "u1");
  const more = {...names, "node-1": {kind: "Node", name: "w1", namespace: null as unknown as string}, svc: {kind: "Service", name: "web", namespace: "shop"}};
  assert.equal(objectLabel({kind: "HostFile", node_uid: "node-1"}, more), "HostFile (Node w1)");
  assert.equal(objectLabel({kind: "HostFile", node_uid: "gone"}, more), "HostFile (node_uid gone)");
  assert.equal(objectLabel({kind: "ServiceEndpoint", backend_ref: {kind: "Pod", uid: "pod-app"}, service_ref: {kind: "Service", uid: "svc"}}, more),
    "ServiceEndpoint (Pod default/app, Service shop/web)");
  assert.equal(objectLabel({kind: "Receiver", name: "r", port: {}, transport: "TCP", identity: {groups: ["a"]}}), "Receiver r (transport TCP)");
  assert.equal(objectLabel(undefined), "—");
  const c = {effect: "E", source: {uid: "pod-app"}};
  assert.deepEqual(uniqueConnections([c, {...c}, {effect: "F"}, null]).map(x => x.count), [2, 1]);
  assert.deepEqual(uniqueConnections(undefined), []);
});

test("paths: fix points", () => {
  const path = p("KubeSeek-043", "p001", "TRUE", {
    fix_points: {
      basis: "OBSERVED_WITNESSES", witnesses: 12,
      points: [{covers: 12, starts: ["a", "b"], alternatives: [{fix: "disable_static_pod_path", kind: "NODE_SETTING",
        objects: [{kind: "Node", name: "n1", uid: "node-1"}], detail: {settings: ["staticPodPath=/etc/kubernetes/manifests"], assumed: "STATIC_POD_CONFIG"},
        requests: ["kubelet runs static Pod manifests"]}]}],
    },
  });
  assert.equal(fixPoints({...path, fix_points: {points: [{covers: 3, starts: {count: 4}, alternatives: []}]}} as DigestPath).points[0].starts, 4);
  assert.deepEqual(fixPoints(path), {basis: "OBSERVED_WITNESSES", witnesses: 12, points: [{covers: 12, starts: 2, alternatives: [{
    fix: "disable_static_pod_path", kind: "NODE_SETTING", objects: ["Node n1"], settings: ["staticPodPath=/etc/kubernetes/manifests"],
    assumed: "STATIC_POD_CONFIG", requests: ["kubelet runs static Pod manifests"],
  }]}]});
  assert.deepEqual(fixPoints(p("a", "b", "FALSE")), {points: []});
});

test("paths: starts and targets", () => {
  const path = p("KubeSeek-015", "p001", "TRUE", {
    relations: {
      complete: false, incomplete_reasons: ["search_limited"], total: 3, listed: 2, items: [
        {source: {label: "Deployment big-monolith/hunger-check", kind: "Deployment", uid: "d"}, target: {label: "Secret big-monolith/vaultapikey", kind: "Secret", uid: "s"},
          target_basis: "CONNECTION", models: ["general-v1", "vulnerable-v1"], witnesses: 2, points: [0], points_omitted: 0},
        {source: null, target: null, target_basis: "NONE", models: ["general-v1"], witnesses: 1, points: [], points_omitted: 0,
          example_path: {model: "general-v1", omitted: 1, steps: [
            {step: "entry", objects: [{role: "pod", label: "Pod lab/a", kind: "Pod", uid: "p"}, {role: "x", label: "", kind: "Pod", uid: null}]},
            {step: "s01", action: "read_secret", request: "get secrets", objects: []},
            {objects: []},
          ]}},
      ],
    },
  });
  assert.deepEqual(relations(path), {complete: false, reasons: ["search_limited"], total: 3, listed: 2, items: [
    {source: "Deployment big-monolith/hunger-check", target: "Secret big-monolith/vaultapikey", models: ["general-v1", "vulnerable-v1"], witnesses: 2, points: [0]},
    {source: undefined, target: undefined, models: ["general-v1"], witnesses: 1, points: [], example: {model: "general-v1", steps: [
      {step: "entry", objects: [{role: "pod", label: "Pod lab/a"}]},
      {step: "s01", action: "read_secret", request: "get secrets", objects: []},
    ]}},
  ]});
  assert.deepEqual(["entry", "path", "s01", "s12", "other"].map(stepName), ["시작", "경로 대상", "1단계", "12단계", "other"]);
  assert.equal(relations(p("a", "b", "TRUE")), undefined);
  assert.equal(RELATION_REASONS.search_limited, "탐색 한도");
  // the engine's node infrastructure marks: pairs starting there fold away, an app reaching an infrastructure Pod stays
  const marked = relations(p("KubeSeek-023", "p001", "TRUE", {relations: {complete: true, total: 3, listed: 3, items: [
    {source: {label: "DaemonSet kube-system/calico-node", infrastructure: "daemonset_host_access"}, target: {label: "Node n1"}, models: [], points: []},
    {source: {label: "Deployment lab-shop/shop-platform"}, target: {label: "Pod kubescape/node-agent-x", infrastructure: "daemonset_host_access"}, models: [], points: [0]},
    {source: {label: "Pod kube-system/kube-apiserver-cp", infrastructure: "control_plane"}, target: null, models: [], points: []},
  ]}}))!;
  assert.equal(marked.items[0].sourceInfra, "daemonset_host_access");
  assert.equal(marked.items[1].sourceInfra, undefined);
  assert.equal(marked.items[1].targetInfra, "daemonset_host_access");
  const split = splitRelations(marked.items);
  assert.deepEqual(split.open.map(r => r.source), ["Deployment lab-shop/shop-platform"]);
  assert.deepEqual(split.infra.map(r => r.source), ["DaemonSet kube-system/calico-node", "Pod kube-system/kube-apiserver-cp"]);
  // a folded target carries how many concrete targets it stands for; others carry nothing
  const folded = relations(p("KubeSeek-017", "p001", "TRUE", {relations: {complete: true, total: 3, listed: 3, items: [
    {source: {label: "ServiceAccount lab/a"}, target: {label: "Pod lab/kubeseek-cronjob-a-*", uid: null, variants: 12}, models: [], points: []},
    {source: {label: "ServiceAccount lab/a"}, target: {label: "HostFile *:/etc/kubernetes/admin.conf", uid: null, variants: 0}, models: [], points: []},
    {source: {label: "ServiceAccount lab/a"}, target: {label: "Secret lab/s", uid: "s"}, models: [], points: []},
  ]}}))!;
  assert.deepEqual(folded.items.map(r => r.targetVariants), [12, undefined, undefined]);
});

test("assumptions: path list, sentences, supplied ends in the graph", () => {
  const path = {
    assumptions: [{name: "STATIC_POD_CONFIG", category: "GENERAL"}, {name: "HOST_FILE_EXISTS", category: "VULNERABLE"}, {name: "X_NEW", category: "UNCLASSIFIED"}, {name: "HOST_FILE_ACCESS", category: "VULNERABLE"}],
  } as Pick<DigestPath, "assumptions">;
  assert.deepEqual(pathAssumptions(path).map(a => a.name), ["HOST_FILE_ACCESS", "HOST_FILE_EXISTS", "STATIC_POD_CONFIG", "X_NEW"]);
  assert.deepEqual(byCategory(pathAssumptions(path)).map(g => [g.category, g.names.length]), [["VULNERABLE", 2], ["GENERAL", 1], ["UNCLASSIFIED", 1]]);
  assert.ok(restsOnVulnerable(path));
  assert.ok(!restsOnVulnerable({assumptions: [{name: "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER", category: "ATTACKER"}]}));
  assert.ok(!restsOnVulnerable({}));
  assert.equal(assumptionText("X_NEW"), "X_NEW");
  assert.equal(assumedSentence("HOST_FILE_EXISTS"), "노드에 대상 호스트 파일이 있다고 가정했습니다.");
  assert.equal(assumedSentence("HOST_FILE_ACCESS"), "그 호스트 파일을 읽을 수 있다고 가정했습니다.");
  assert.equal(assumedSentence("X_NEW"), "X_NEW 가정을 썼습니다.");

  // an end the engine supplied: the same node whether or not a connection
  // relied on the assumption, marked once any did; never in its label
  const file = {kind: "HostFile", node_uid: "n"};
  const g = pathGraph({connections: [
    {source: {kind: "Pod", uid: "p1"}, target: {...file, assumed: "HOST_FILE_EXISTS"}, assumptions: ["HOST_FILE_EXISTS"]},
    {source: {kind: "Pod", uid: "p2"}, target: file},
  ]}, {n: {kind: "Node", name: "w1"}});
  const files = g.nodes.filter(n => n.kind === "HostFile");
  assert.equal(files.length, 1);
  assert.equal(files[0].assumed, "HOST_FILE_EXISTS");
  assert.equal(files[0].label, "HostFile (Node w1)");
  assert.equal(objectLabel({...file, assumed: "HOST_FILE_EXISTS"}, {n: {kind: "Node", name: "w1"}}), "HostFile (Node w1)");
  assert.equal(g.nodes.find(n => n.uid === "p1")?.assumed, undefined);

  // supplied and observed objects of one kind do not fold together
  const pods = [1, 2, 3, 4, 5, 6].map(i => ({kind: "Pod", uid: `p${i}`}));
  const mixed = pathGraph({connections: pods.map((p, i) => ({source: {kind: "ServiceAccount", uid: "sa"}, target: i < 3 ? {...p, assumed: "A"} : p, effect: "E"}))});
  const folded = groupGraph(mixed).graph.nodes.filter(n => n.members);
  assert.deepEqual(folded.map(n => [n.members!.length, n.assumed ?? ""]).sort(), [[3, ""], [3, "A"]]);
});

test("selection: why a candidate is first, from the engine's own comparison", () => {
  const crit = (ranked: string[][], status: string, deciding: string | undefined, values: Record<string, number[]>) => ({
    criterion: "SERVICE_IMPACT", ranked, top_candidates: ranked[0], metric_order: ["workloads", "subjects"], metric_directions: ["lower", "lower"],
    metric_values: values, selection_reason: {status, deciding_metric: deciding},
  });
  const doc = parseRecommendations({format: "kubeseek.action-recommendations.v1", criteria: [], candidates: [{key: "a"}, {key: "b"}, {key: "c"}], path_results: [
    {path_id: "S/p1", criteria: [crit([["a"], ["b"]], "UNIQUE_TOP", "workloads", {a: [0, 1], b: [1, 1]})]},
    {path_id: "S/p2", criteria: [crit([["a"], ["b"]], "UNIQUE_TOP", "workloads", {a: [0, 1], b: [1, 1]})]},
    {path_id: "S/p3", criteria: [crit([["a", "c"], ["b"]], "TIED_TOP", "subjects", {a: [1, 0], c: [1, 0], b: [1, 2.5]})]},
    {path_id: "S/p4", criteria: [crit([["a", "c"]], "TIED_TOP", undefined, {a: [0, 0], c: [0, 0]})]},
    {path_id: "S/p5", criteria: [crit([["a"]], "ONLY_RANKED", undefined, {a: [0, 0]})]},
    {path_id: "S/p6", criteria: [crit([["b"], ["a"]], "UNIQUE_TOP", "workloads", {a: [1, 1], b: [0, 1]})]},
  ]});
  assert.deepEqual(comparisonRule(doc, "SERVICE_IMPACT").map(s => `${s.label}/${s.direction}`), ["영향받는 워크로드 수/lower", "권한이 바뀌는 주체 수/lower"]);
  const groups = selectionReasons(doc, "SERVICE_IMPACT", "a");
  assert.deepEqual(groups.map(g => [g.paths.length, g.text]), [
    [2, "「영향받는 워크로드 수」 0: 다음 후보(1)보다 낮아 앞섰습니다."],
    [1, "「권한이 바뀌는 주체 수」 0: 다음 후보(2.50)보다 낮아 앞섰습니다. 같은 값인 후보 1개와 함께 1순위입니다."],
    [1, "비교한 후보 2개의 지표가 모두 같아 함께 1순위입니다."],
    [1, "이 기준으로 비교할 수 있는 유일한 후보입니다."],
  ]);
  assert.equal(reasonsLine(groups), "주로 「영향받는 워크로드 수」에서 앞섬 (0 대 1) · 2개 경로, 그 밖의 이유 3가지");
  assert.equal(reasonsLine(groups.slice(1, 2)), "「권한이 바뀌는 주체 수」에서 앞섬 (0 대 2.50 · 동순위 2개)");
  // not first on a path: no reason there
  assert.equal(pathReason(doc.path_results[5].criteria![0], "a"), undefined);
  assert.equal(reasonText({kind: "decided", metric: "max_impact", label: "차단하는 경로의 최고 영향 점수", direction: "higher", own: "9", next: "7", peers: 0}),
    "「차단하는 경로의 최고 영향 점수」 9: 다음 후보(7)보다 높아 앞섰습니다.");
});

test("story: the 경로 요약 of one path from its own result", () => {
  assert.deepEqual(scenarioParts("역할 연결 변경 → 고권한 API 작업"), {method: "역할 연결 변경", outcome: "고권한 API 작업"});
  assert.deepEqual(scenarioParts("Secret 읽기"), {outcome: "Secret 읽기"});
  assert.deepEqual(scenarioParts(undefined), {});
  const names = {
    "sa-1": {kind: "ServiceAccount", name: "op", namespace: "ops"},
    "sec-1": {kind: "Secret", name: "a", namespace: "app"},
    "sec-2": {kind: "Secret", name: "b", namespace: "app"},
  };
  const path = {...p("KubeSeek-002", "p001", "TRUE", {
    effect: "SECRET_READ",
    connections: [
      {effect: "SECRET_READ", source: {kind: "ServiceAccount", uid: "sa-1"}, target: {kind: "Secret", uid: "sec-1"}},
      {effect: "SECRET_READ", source: {kind: "ServiceAccount", uid: "sa-1"}, target: {kind: "Secret", uid: "sec-2"}},
    ],
    fix_points: {points: [{alternatives: [{fix: "remove_or_narrow_bindings", kind: "RBAC_GRANT", objects: [{kind: "ClusterRoleBinding", name: "op"}]}]}]},
  }), name: "고권한 binding → Secret 접근"};
  const s = pathStory(path, pathGraph(path, names), names);
  assert.equal(s.lead, "「고권한 binding」 단계를 거쳐 「Secret 접근」에 이르는 경로가 이 평가의 설정과 권한으로 성립합니다.");
  assert.deepEqual(s.route.map(r => `${r.role} ${r.kind} ${r.name}+${r.more}`), ["시작 ServiceAccount ops/op+0", "도달 Secret app/a+1"]);
  assert.equal(s.reach, "시작 1곳에서 대상 2곳까지 최대 1단계 · 관측된 연결(증인) 2개");
  assert.deepEqual([s.holders, s.points], [["ClusterRoleBinding op"], 1]);
  assert.equal(s.impact, undefined);
  // the recommendations' impact says why it ranks as it does, beside the scenario's own outcome
  const graded = pathStory(path, undefined, names, {label: "클러스터 전체 관리 권한 확보", severity: "Critical"});
  assert.ok(graded.lead.includes("「Secret 접근」에"));
  assert.equal(graded.impact, "위험도 평가에서는 이 경로의 최종 영향을 Critical 등급의 「클러스터 전체 관리 권한 확보」로 분류합니다.");
  // other values say how they stand
  const unknown = pathStory({...path, value: "UNKNOWN"}, undefined, names);
  assert.ok(unknown.lead.includes("판단하지 못했습니다"));
  assert.deepEqual([unknown.route, unknown.reach, unknown.holders], [[], undefined, []]);
});

test("graph: connections become nodes and edges", () => {
  const names = {
    "pod-app": {kind: "Pod", name: "app", namespace: "default"},
    "sa-1": {kind: "ServiceAccount", name: "deployer", namespace: "default"},
    "sec-1": {kind: "Secret", name: "db", namespace: "default"},
  };
  const source = {kind: "PodContainer", uid: "pod-app", container: "web"};
  const g = pathGraph({effect: "SECRET_READ", connections: [
    {effect: "SECRET_READ", source, via: ["sa-1"], target: {kind: "Secret", uid: "sec-1"}},
    {effect: "SECRET_READ", source, via: ["sa-1"], target: {kind: "Secret", uid: "sec-1"}},
    {effect: "POD_EXEC", source},
  ]}, names);
  assert.deepEqual(g.nodes.map(n => `${n.kind} ${n.name} ${n.namespace ?? "-"}`), [
    "PodContainer app/web default", "ServiceAccount deployer default", "Secret db default", "효과 Pod에서 코드 실행 -",
  ]);
  assert.deepEqual(g.edges.map(e => [e.source.split(":")[0], e.target.split(":")[0], e.effects.join(","), e.identity, e.witnesses]), [
    ["ref", "uid", "", true, 2], ["uid", "ref", "SECRET_READ", false, 2], ["ref", "effect", "POD_EXEC", false, 1],
  ]);
  assert.deepEqual([g.starts.length, g.ends.map(n => n.name), g.steps, g.witnesses], [1, ["db", "Pod에서 코드 실행"], 2, 3]);
  // the dashboard's route map: start along the first edge out to an end, the other end counted
  assert.deepEqual(routeOf(g).map(s => `${s.node.name}+${s.more}`), ["app/web+0", "deployer+0", "db+1"]);
  assert.deepEqual(routeOf(pathGraph({connections: []})), []);
  const at = pathLayout(g);
  const [start, sa, secret, effect] = g.nodes.map(n => at.get(n.id)!);
  assert.equal(start.x, 125);
  assert.equal(sa.x, 323);
  assert.equal(secret.x, 521);
  assert.equal(effect.x, 323);
  // a layer of more than six folds into side-by-side columns
  const fan = pathGraph({connections: Array.from({length: 8}, (_, i) => ({effect: "E", source, target: {kind: "Secret", name: `s${i}`}}))}, names);
  const xs = pathLayout(fan);
  assert.deepEqual(fan.nodes.slice(1).map(n => xs.get(n.id)!.x), [323, 323, 323, 323, 323, 323, 521, 521]);
  assert.deepEqual(fan.nodes.slice(7).map(n => xs.get(n.id)!.y), [130 + 4 * 86, 130 + 4 * 86 + 172]);
  // a wide box folds a long layer shorter; the fitted view holds all of it
  const wide = pathGraph({connections: Array.from({length: 15}, (_, i) => ({effect: "E", source, target: {kind: "Secret", name: `s${i}`}}))}, names);
  const rowsOf = (m: Map<string, {y: number}>) => new Set([...m.values()].map(p => p.y)).size;
  assert.ok(rowsOf(pathLayoutFor(wide, 1100, 420)) < rowsOf(pathLayout(wide)));
  const b = pathBounds(pathLayoutFor(wide, 620, 420)), v = containView(b, 620, 420, wide.nodes.length);
  assert.ok(b.left * v.scale + v.x >= -0.5 && b.right * v.scale + v.x <= 620.5);
  assert.ok(b.top * v.scale + v.y >= -0.5 && b.bottom * v.scale + v.y <= 420.5);
  assert.equal(pathGraph({connections: undefined}).nodes.length, 0);
  assert.equal(pathGraph({connections: [{source: {kind: "HostFile", node_uid: "n"}}]}, {n: {kind: "Node", name: "w1"}}).nodes[0].name, "Node w1");
});

test("graph: objects that play the same part fold into one node", () => {
  const sa = {kind: "ServiceAccount", namespace: "tigera-operator", name: "tigera-operator"};
  const pod = (i: number) => ({kind: "PodContainer", namespace: "goat", name: `p${i}/c`});
  const file = (i: number) => ({kind: "HostFile", name: `f${i}`});
  const g = pathGraph({effect: "SECRET_READ", connections: [
    // one source fanning out to many Secrets
    ...Array.from({length: 10}, (_, i) => ({effect: "SECRET_READ", source: sa, target: {kind: "Secret", namespace: `ns${i % 3}`, name: `s${i}`}})),
    // two Secrets reached another way stay apart
    {effect: "SECRET_READ", source: sa, via: ["sa-big"], target: {kind: "Secret", namespace: "goat", name: "goatvault"}},
    {effect: "SECRET_READ", source: sa, via: ["sa-big"], target: {kind: "Secret", namespace: "goat", name: "webhook"}},
    // every Pod reads every host file
    ...Array.from({length: 9}, (_, i) => [0, 1, 2].map(f => ({effect: "HOST_FILE_READ", source: pod(i), target: file(f)}))).flat(),
  ]}, {"sa-big": {kind: "ServiceAccount", namespace: "goat", name: "big-monolith-sa"}});
  const {graph, groupOf, groups, grouped} = groupGraph(g);
  assert.deepEqual([groups, grouped], [3, 22]);
  assert.deepEqual(graph.nodes.map(n => `${n.name}${n.members ? ` [${n.namespace ?? "*"}]` : ""}`).sort(), [
    "HostFile 3개 [*]", "PodContainer 9개 [goat]", "Secret 10개 [*]", "big-monolith-sa", "goatvault", "tigera-operator", "webhook",
  ]);
  const id = (name: string) => graph.nodes.find(n => n.name === name)!.id;
  const edges = graph.edges.map(e => `${graph.nodes.find(n => n.id === e.source)!.name} > ${graph.nodes.find(n => n.id === e.target)!.name} ${e.effects.join(",")} ${e.witnesses}`);
  assert.ok(edges.includes("tigera-operator > Secret 10개 SECRET_READ 10"));
  assert.ok(edges.includes("PodContainer 9개 > HostFile 3개 HOST_FILE_READ 27"));
  assert.equal(graph.edges.length, 5);
  assert.deepEqual(graph.starts.map(n => n.name).sort(), ["PodContainer 9개", "tigera-operator"]);
  assert.equal(groupOf.get(g.nodes.find(n => n.name === "s4")!.id), id("Secret 10개"));
  // marks move onto the group that holds the object
  const moved = groupMarks(new Map([[g.nodes.find(n => n.name === "s4")!.id, [{key: "a", how: "target" as const}]], [g.nodes.find(n => n.name === "s5")!.id, [{key: "a", how: "target" as const}, {key: "b", how: "target" as const}]]]), groupOf);
  assert.deepEqual(moved.get(id("Secret 10개"))?.map(m => m.key), ["a", "b"]);
  // Pods each reading their own file do not fold: which reads which would be lost
  const pairs = pathGraph({connections: Array.from({length: 4}, (_, i) => ({effect: "E", source: pod(i), target: file(i)}))});
  assert.equal(groupGraph(pairs).groups, 0);
  // fewer than three alike stay apart
  assert.equal(groupGraph(pathGraph({connections: [0, 1].map(i => ({effect: "E", source: sa, target: file(i)}))})).groups, 0);
});

test("graph: what runs through a node", () => {
  const e = (source: string, target: string) => ({source, target, effects: [], identity: false, witnesses: 1});
  // a → b → c, a → c (skips b), d → b, c → e
  const edges = [e("a", "b"), e("b", "c"), e("a", "c"), e("d", "b"), e("c", "e")];
  const t = traceThrough({edges}, "b");
  assert.deepEqual([...t.nodes].sort(), ["a", "b", "c", "d", "e"]);
  assert.deepEqual([...t.edges].map(k => k.replace("\u0000", ">")).sort(), ["a>b", "b>c", "c>e", "d>b"]);
  const c = traceThrough({edges}, "e");
  assert.deepEqual([...c.edges].length, 5);
  assert.deepEqual([...traceThrough({edges}, "d").nodes].sort(), ["b", "c", "d", "e"]);
});

test("graph: where recommended fixes land", () => {
  const names = {
    "pod-1": {kind: "Pod", name: "calico-node-abcde", namespace: "calico-system"},
    "pod-2": {kind: "Pod", name: "calico-nodes-x1", namespace: "calico-system"},
    "sa-1": {kind: "ServiceAccount", name: "tigera-operator", namespace: "tigera-operator"},
    "node-1": {kind: "Node", name: "k8s-cp"},
  };
  const g = pathGraph({connections: [
    {effect: "E", source: {kind: "PodContainer", uid: "pod-1", container: "calico-node"}, via: ["sa-1"], target: {kind: "Node", uid: "node-1"}},
    {effect: "E", source: {kind: "PodContainer", uid: "pod-2", container: "calico-node"}},
  ]}, names);
  const {marks, outside} = recommendationMarks(g, [
    {key: "node", targets: [{kind: "Node", name: "k8s-cp", uid: "node-1"}]},
    {key: "rbac", targets: [{kind: "ClusterRoleBinding", name: "tigera-operator", uid: "crb"}], identities: ["system:serviceaccount:tigera-operator:tigera-operator"]},
    {key: "ds", changes: [{object: {kind: "DaemonSet", namespace: "calico-system", name: "calico-node", uid: "ds-1"}, container: "calico-node"}]},
    {key: "elsewhere", targets: [{kind: "Secret", name: "x", uid: "s-x"}]},
  ]);
  const by = (name: string) => marks.get(g.nodes.find(n => n.name === name)!.id)?.map(m => `${m.key}:${m.how}`);
  assert.deepEqual(by("k8s-cp"), ["node:target"]);
  assert.deepEqual(by("tigera-operator"), ["rbac:identity"]);
  assert.deepEqual(by("calico-node-abcde/calico-node"), ["ds:workload"]);
  assert.equal(by("calico-nodes-x1/calico-node"), undefined);
  assert.deepEqual(outside, ["elsewhere"]);
});

const doc = {
  format: "kubeseek.action-recommendations.v1",
  criteria: [{criterion: "RISK", label: "위험도 우선"}],
  candidates: [{key: "b1"}, {key: "r1"}],
  path_results: [
    {path_id: "KubeSeek-014/p001", risk: {score: 35}, criteria: [{criterion: "RISK", top_candidates: ["b1", "r1"]}]},
    {path_id: "KubeSeek-043/p001", risk: {score: 72}, criteria: [{criterion: "RISK", top_candidates: ["b1"]}]},
    {path_id: "KubeSeek-001/p001", criteria: []},
  ],
};

test("recommendations: RISK grounds and unranked candidates", () => {
  const graded = {key: "a", metrics: {RISK: {setting_score: 9, scope: 3, setting_class: "cluster_control", settings: [{row: "R-01", class: "cluster_control", score: 9, scope: 3, setting: "escalate"}], unclassified_settings: ["x"]}}};
  assert.deepEqual(riskBasis(graded), {settingClass: "cluster_control", settingScore: 9, scope: 3, settings: graded.metrics.RISK.settings, unclassified: ["x"]});
  // a document from before the setting table: no grounds to show
  assert.equal(riskBasis({key: "b", metrics: {RISK: {max_score: 72}}}), undefined);
  const doc = parseRecommendations({format: "kubeseek.action-recommendations.v1", criteria: [], candidates: [graded],
    path_results: [
      {path_id: "S/p1", criteria: [{criterion: "RISK", unknown: [{key: "u1", reason: "setting_unclassified"}, {key: "u2", reason: "setting_unclassified"}]}]},
      {path_id: "S/p2", criteria: [{criterion: "RISK", unknown: [{key: "u1", reason: "setting_unclassified"}]}, {criterion: "EASE", unknown: ["u3"]}]},
    ]});
  assert.deepEqual(unrankedCandidates(doc, "RISK"), [{key: "u1", reason: "setting_unclassified"}, {key: "u2", reason: "setting_unclassified"}]);
  assert.deepEqual(unrankedCandidates(doc, "EASE"), [{key: "u3", reason: ""}]);
});

test("recommendations", () => {
  const d = parseRecommendations(doc);
  assert.equal(pathResult(d, "kubeseek-043", "P001")?.risk?.score, 72);
  assert.equal(pathResult(d, "KubeSeek-043", "p002"), undefined);
  assert.deepEqual(byRisk(d.path_results).map(r => r.path_id), ["KubeSeek-043/p001", "KubeSeek-014/p001", "KubeSeek-001/p001"]);
  assert.deepEqual([...topCounts(d, "RISK")], [["b1", 2], ["r1", 1]]);
  assert.throws(() => parseRecommendations({...doc, format: "other"}), /형식/);
  assert.throws(() => parseRecommendations({...doc, candidates: [{}]}), /key/);
  assert.throws(() => parseRecommendations(null));
});

function fakeFetch(status: number, body: string, seen: {url?: string; init?: RequestInit} = {}) {
  return async (url: string, init?: RequestInit) => {
    seen.url = url;
    seen.init = init;
    return new Response(status === 204 ? null : body, {status});
  };
}

test("client: requests and errors", async () => {
  const seen: {url?: string; init?: RequestInit} = {};
  const c = createClient("api/v1/", fakeFetch(200, JSON.stringify({evaluations: []}), seen));
  assert.deepEqual(await c.evaluations({limit: 20, before: undefined}), {evaluations: []});
  assert.equal(seen.url, "api/v1/evaluations?limit=20");
  await createClient("api/v1/", fakeFetch(200, "{}", seen)).paths("x y", {value: "TRUE", scenario: "KubeSeek-1"});
  assert.equal(seen.url, "api/v1/evaluations/x%20y/paths?value=TRUE&scenario=KubeSeek-1");
  await createClient("api/v1/", fakeFetch(200, "{}", seen)).saveSettings({auto: false, quiet_period_seconds: 5, min_interval_seconds: 60});
  assert.equal(seen.init?.method, "PUT");
  assert.equal((seen.init?.headers as Record<string, string>)["Content-Type"], "application/json");
  assert.equal(seen.init?.body, '{"auto":false,"quiet_period_seconds":5,"min_interval_seconds":60}');
  assert.equal(await createClient("api/v1/", fakeFetch(204, "")).remove("x"), undefined);
  assert.equal(await createClient("api/v1/", fakeFetch(202, "")).cancel("x"), undefined);

  await assert.rejects(createClient("api/v1/", fakeFetch(409, JSON.stringify({error: {code: "evaluation_running", message: "busy"}}))).start(),
    (e: unknown) => e instanceof ApiError && e.status === 409 && e.code === "evaluation_running" && e.message === "busy");
  await assert.rejects(createClient("api/v1/", fakeFetch(502, "<html>")).status(), (e: unknown) => e instanceof ApiError && e.code === "bad_response");
  await assert.rejects(createClient("api/v1/", fakeFetch(500, "")).status(), (e: unknown) => e instanceof ApiError && e.code === "http_500");
  await assert.rejects(createClient("api/v1/", async () => { throw new TypeError("down"); }).status(), (e: unknown) => e instanceof ApiError && e.code === "network");
  assert.equal(c.fileURL("a", "report.html"), "api/v1/evaluations/a/files/report.html");
});

const asset = (uid: string, kind: string, name: string, extra: Partial<Asset> = {}): Asset =>
  ({uid, type: `K8S::${kind}`, kind, api_version: "v1", name, labels: {}, owners: [], ...extra});

test("asset graph: owners, namespaces, selection", () => {
  const assets: Asset[] = [
    asset("ns1", "Namespace", "app"),
    asset("n1", "Node", "w1", {version: "v1.31.0"}),
    asset("d1", "Deployment", "web", {namespace: "app", api_version: "apps/v1"}),
    asset("r1", "ReplicaSet", "web-1", {namespace: "app", owners: [{kind: "Deployment", name: "web", uid: "d1", controller: true}]}),
    asset("p1", "Pod", "web-1-a", {namespace: "app", labels: {app: "web"}, owners: [{kind: "ReplicaSet", name: "web-1", uid: "r1", controller: true}]}),
    asset("p2", "Pod", "other", {namespace: "app", labels: {app: "db"}, owners: [{kind: "ReplicaSet", name: "gone", uid: "missing"}]}),
    asset("s1", "Service", "web", {namespace: "app", selector: {app: "web"}}),
    asset("x1", "ConfigMap", "orphan", {namespace: "lost"}),
    // An ownership cycle falls back to the namespace.
    asset("c1", "Pod", "loop-a", {namespace: "app", owners: [{kind: "Pod", name: "loop-b", uid: "c2"}]}),
    asset("c2", "Pod", "loop-b", {namespace: "app", owners: [{kind: "Pod", name: "loop-a", uid: "c1"}]}),
  ];
  const g = assetGraph(assets);
  assert.equal(g.parent.get("p1"), "r1");
  assert.equal(g.parent.get("r1"), "d1");
  assert.equal(g.parent.get("d1"), "ns1");
  assert.ok(!g.parent.has("ns1") && !g.parent.has("n1"), "namespaces and cluster-scoped assets are roots: one evaluation is one cluster");
  assert.ok(!g.nodes.some(x => x.kind === "Cluster"));
  assert.equal(g.parent.get("p2"), "ns1", "an owner not in the snapshot hangs the object on its namespace");
  assert.equal(g.parent.get("x1"), "namespace:lost", "a namespace without its object still groups");
  assert.deepEqual(ancestors("p1", g.parent), ["r1", "d1", "ns1"]);
  for (const id of ["c1", "c2"]) assert.ok(ancestors(id, g.parent).includes("ns1"), "no cycle left");
  assert.deepEqual(g.selects.map(e => [e.source, e.target]), [["s1", "p1"]]);
  assert.equal(selectorMatches({}, {app: "web"}), false, "an empty selector selects nothing here");
  const n = neighborhood(g, "p1");
  assert.deepEqual(n.upper.map(x => x.id).sort(), ["r1", "s1"]);
  const layout = structureLayout(g.nodes.filter(x => ["ns1", "d1", "p1"].includes(x.id)), g.parent);
  assert.ok(layout.get("p1")!.y > layout.get("d1")!.y && layout.get("d1")!.y > layout.get("ns1")!.y, "rows go down by depth; p1 hangs from d1 when r1 is hidden");
  // A Service is a satellite of the workload whose Pods it selects and takes no column of its own.
  const shown = g.nodes.filter(x => ["ns1", "d1", "r1", "p1", "s1", "p2"].includes(x.id));
  const anchors = serviceAnchors(shown, g.parent, g.selects);
  assert.deepEqual([...anchors], [["s1", "d1"]]);
  const beside = structureLayout(shown, g.parent, anchors);
  assert.deepEqual(beside.get("s1"), satellitePoint(beside.get("d1")!, 0));
  assert.equal(Math.abs(beside.get("p2")!.x - beside.get("d1")!.x), 200, "the next sibling is one column away, as if there were no Service");
  assert.equal(serviceAnchors(shown.filter(x => x.id !== "d1"), g.parent, g.selects).get("s1"), "r1", "with d1 hidden it goes beside the shown ancestor of its Pods");
  // What an attached Service owns (EndpointSlices, with common assets) hangs under its workload.
  const owned = assetGraph([...assets, asset("e1", "EndpointSlice", "web-x", {namespace: "app", owners: [{kind: "Service", name: "web", uid: "s1", controller: true}]})]);
  const withSlice = owned.nodes.filter(x => ["ns1", "d1", "r1", "p1", "s1", "e1"].includes(x.id));
  const sliceLayout = structureLayout(withSlice, owned.parent, serviceAnchors(withSlice, owned.parent, owned.selects));
  for (const x of withSlice) assert.ok(sliceLayout.has(x.id), `${x.id} is placed`);
  assert.equal(serviceAnchors(withSlice, owned.parent, owned.selects).get("e1"), "d1", "a Service's EndpointSlice is a satellite of the same workload");
  assert.deepEqual(sliceLayout.get("e1"), satellitePoint(sliceLayout.get("d1")!, 1));
  // Endpoints carry no owner: they belong to the Service of the same name and go with it.
  const eps = assetGraph([...assets, asset("ep1", "Endpoints", "web", {namespace: "app"}), asset("ep2", "Endpoints", "nothing", {namespace: "app"})]);
  assert.equal(eps.parent.get("ep1"), "s1");
  assert.equal(eps.parent.get("ep2"), "ns1", "Endpoints without a Service stay under the namespace");
  const epShown = eps.nodes.filter(x => ["ns1", "d1", "r1", "p1", "s1", "ep1"].includes(x.id));
  assert.equal(serviceAnchors(epShown, eps.parent, eps.selects).get("ep1"), "d1");
  // Three satellites share one column; a fourth starts another and pushes the next sibling right.
  const crowded = assetGraph([...assets, ...["s2", "s3", "s4"].map(id => asset(id, "Service", id, {namespace: "app", selector: {app: "web"}}))]);
  const crowdIds = ["ns1", "d1", "r1", "p1", "s1", "s2", "s3", "p2"];
  const three = crowded.nodes.filter(x => crowdIds.includes(x.id));
  const threeLayout = structureLayout(three, crowded.parent, serviceAnchors(three, crowded.parent, crowded.selects));
  assert.equal(Math.abs(threeLayout.get("p2")!.x - threeLayout.get("d1")!.x), 200);
  const four = crowded.nodes.filter(x => [...crowdIds, "s4"].includes(x.id));
  const fourLayout = structureLayout(four, crowded.parent, serviceAnchors(four, crowded.parent, crowded.selects));
  assert.ok(Math.abs(fourLayout.get("p2")!.x - fourLayout.get("d1")!.x) >= 244);
  // Leaf permission and config assets stack, one column per family, under their namespace.
  const common = assetGraph([
    asset("ns1", "Namespace", "app"),
    asset("d1", "Deployment", "web", {namespace: "app"}),
    ...["sa1", "sa2", "sa3", "ro1", "rb1"].map((id, i) => asset(id, ["ServiceAccount", "ServiceAccount", "ServiceAccount", "Role", "RoleBinding"][i], id, {namespace: "app"})),
    ...["sec1", "cm1"].map((id, i) => asset(id, ["Secret", "ConfigMap"][i], id, {namespace: "app"})),
  ]);
  const commonNodes = common.nodes;
  const stacks = kindStacks(commonNodes, common.parent);
  assert.deepEqual([...stacks].map(([first, rest]) => [first, ...rest]), [["cm1", "sec1"], ["ro1", "rb1", "sa1", "sa2", "sa3"]]);
  const stackLayout = structureLayout(commonNodes, common.parent);
  assert.deepEqual(stackLayout.get("sec1"), stackPoint(stackLayout.get("cm1")!, 1), "the second of a stack sits under the first");
  assert.equal(stackLayout.get("sa3")!.x - stackLayout.get("ro1")!.x, 200, "past STACK_ROWS a stack starts its next column");
  assert.equal(new Set(["d1", "cm1", "ro1"].map(id => stackLayout.get(id)!.x)).size, 3, "seven common assets take two columns");
  // A stack's further column keeps the next sibling clear of it.
  const after = assetGraph([...common.nodes.flatMap(n => n.asset ? [n.asset] : []), asset("zz", "Pod", "zz", {namespace: "app"})]);
  const afterLayout = structureLayout(after.nodes, after.parent);
  assert.ok(afterLayout.get("zz")!.x - afterLayout.get("sa3")!.x >= 200 || afterLayout.get("sa3")!.x - afterLayout.get("zz")!.x >= 200);
  // Siblings stay on one row, however many.
  const many = Array.from({length: 12}, (_, i) => asset(`w${i}`, "Deployment", `w${String(i).padStart(2, "0")}`, {namespace: "app"}));
  const wide = assetGraph([asset("ns1", "Namespace", "app"), ...many]);
  const row = structureLayout(wide.nodes, wide.parent);
  assert.equal(new Set(many.map(m => row.get(m.uid)!.y)).size, 1);
  // A row groups by kind (Deployments, then Jobs, then other kinds), each by name.
  const mixed = assetGraph([
    asset("ns1", "Namespace", "app"),
    asset("j1", "Job", "a-job", {namespace: "app"}),
    asset("d2", "Deployment", "zeta", {namespace: "app"}),
    asset("cm", "ConfigMap", "b-config", {namespace: "app"}),
    asset("d3", "Deployment", "alpha", {namespace: "app"}),
  ]);
  const order = structureLayout(mixed.nodes, mixed.parent);
  assert.deepEqual(["d3", "d2", "j1", "cm"].map(id => order.get(id)!.x).every((x, i, xs) => i === 0 || x > xs[i - 1]), true);
});

test("asset structure view: ReplicaSets stepped over, Pods of a workload as one node", () => {
  const rsOf = (uid: string) => ({owners: [{kind: "ReplicaSet", name: uid, uid, controller: true}]});
  const g = assetGraph([
    asset("ns1", "Namespace", "app"),
    asset("d1", "Deployment", "web", {namespace: "app"}),
    asset("r1", "ReplicaSet", "web-1", {namespace: "app", owners: [{kind: "Deployment", name: "web", uid: "d1", controller: true}]}),
    asset("r0", "ReplicaSet", "web-0", {namespace: "app", owners: [{kind: "Deployment", name: "web", uid: "d1", controller: true}]}),
    ...["p1", "p2", "p3"].map(id => asset(id, "Pod", "web-1-" + id, {namespace: "app", labels: {app: "web"}, ...rsOf("r1")})),
    asset("j1", "Job", "once", {namespace: "app"}),
    asset("jp", "Pod", "once-x", {namespace: "app", owners: [{kind: "Job", name: "once", uid: "j1", controller: true}]}),
    asset("rs", "ReplicaSet", "bare", {namespace: "app"}),
    ...["q1", "q2"].map(id => asset(id, "Pod", "bare-" + id, {namespace: "app", ...rsOf("rs")})),
    asset("lone", "Pod", "lone", {namespace: "app"}),
    asset("lone2", "Pod", "lone2", {namespace: "app"}),
    asset("s1", "Service", "web", {namespace: "app", selector: {app: "web"}}),
  ]);
  const v = foldStructure(g.nodes, g, new Set());
  const ids = v.nodes.map(n => n.id);
  assert.ok(!ids.includes("r1") && !ids.includes("r0"), "a Deployment's ReplicaSets are stepped over");
  assert.ok(ids.includes("rs"), "a ReplicaSet without a Deployment stays");
  const web = v.nodes.find(n => n.id === "pods:d1")!;
  assert.deepEqual(web.members, ["p1", "p2", "p3"]);
  assert.equal(web.name, "Pod 3개");
  assert.equal(v.parent.get("pods:d1"), "d1", "the group hangs from the Deployment itself");
  assert.deepEqual(v.nodes.find(n => n.id === "pods:rs")!.members, ["q1", "q2"]);
  assert.ok(ids.includes("jp"), "a single Pod stays itself");
  assert.ok(ids.includes("lone") && ids.includes("lone2"), "Pods without a workload are not grouped");
  assert.ok(!ids.some(id => ["p1", "p2", "p3", "q1", "q2"].includes(id)));
  assert.deepEqual(v.selects.map(e => [e.source, e.target]), [["s1", "pods:d1"]], "selections point at the group, once");
  assert.equal(serviceAnchors(v.nodes, v.parent, v.selects).get("s1"), "d1", "the Service still sits on its workload");
  const open = foldStructure(g.nodes, g, new Set(["d1"]));
  assert.ok(["p1", "p2", "p3"].every(id => open.nodes.some(n => n.id === id)) && !open.nodes.some(n => n.id === "pods:d1"));
  assert.equal(open.parent.get("p1"), "d1", "open Pods still skip the ReplicaSet");
});

test("project scope, paths by asset, CSV", () => {
  const pod = asset("p1", "Pod", "a", {namespace: "pay", labels: {team: "x"}});
  assert.equal(inProject(pod, {namespaces: ["pay"], labels: {}}), true);
  assert.equal(inProject(pod, {namespaces: ["pay"], labels: {team: "y"}}), false);
  assert.equal(inProject(pod, {namespaces: [], labels: {team: "x"}}), true);
  assert.equal(inProject(asset("n", "Namespace", "pay"), {namespaces: ["pay"], labels: {}}), true);
  const by = pathsByAsset([p("S", "p1", "TRUE", {connections: [{source: {kind: "Pod", uid: "p1"}, via: ["v1"], target: {uid: "t1"}}]})]);
  assert.deepEqual([...by.keys()].sort(), ["p1", "t1", "v1"]);
  assert.equal(csvCell("=1+1"), `"'=1+1"`);
  assert.equal(csvCell('a"b'), `"a""b"`);
  assert.equal(csvCell(undefined), `""`);
  assert.equal(csv([["a", 1], ["-x", "y"]]), `\uFEFF"a","1"\r\n"'-x","y"`);
});

test("assets: node labels fit one short line", () => {
  assert.deepEqual(nameLines("build-code-deployment", "Deployment"), ["build-code"]);
  assert.deepEqual(nameLines("metadata-db-service", "Service"), ["metadata-db"]);
  assert.deepEqual(nameLines("kubernetes-goat-home-deployment", "Deployment"), ["kubernetes-", "goat-home"], "a long name breaks after a hyphen");
  assert.deepEqual(nameLines("ksbc-kubernetes-goat", "Namespace"), ["ksbc-", "kubernetes-go…"]);
  assert.deepEqual(nameLines("batch-check-job-ghckh", "Pod"), ["batch-ch…ghckh"]);
  assert.deepEqual(nameLines("web", "Service"), ["web"]);
  for (const name of ["system-monitor-deployment-7955f4d947-9j8s2", "a".repeat(40)]) assert.ok(nameLines(name, "Pod")[0].length <= 14);
});

test("posture: concentration, gains, starts, progress, coverage", () => {
  const names = {
    sa: {kind: "ServiceAccount", name: "op", namespace: "ops"},
    crb: {kind: "ClusterRoleBinding", name: "op-admin"},
    sec: {kind: "Secret", name: "s", namespace: "app"},
    ns: {kind: "Namespace", name: "app"},
    pod: {kind: "Pod", name: "web", namespace: "app"},
  };
  const conn = (source: string, target: string, via: string[] = []) => ({source: {uid: source, kind: "x"}, target: {uid: target}, via});
  const paths = [
    {scenario: "S1", path: "p1", name: "", definition_ref: "", value: "TRUE", connections: [conn("sa", "sec", ["crb"])]},
    {scenario: "S1", path: "p2", name: "", definition_ref: "", value: "TRUE", connections: [conn("sa", "ns"), conn("sa", "sec")]},
    {scenario: "S2", path: "p1", name: "", definition_ref: "", value: "TRUE", connections: [conn("pod", "sec")]},
  ] as DigestPath[];
  const sev = new Map([["s1/p1", "CRITICAL"], ["s1/p2", "HIGH"], ["s2/p1", "HIGH"]]);
  const c = concentration(paths, names, sev);
  // a path counts once per namespace even through several objects there; a Namespace object is its own namespace
  assert.deepEqual(c.namespaces, [
    {namespace: "app", paths: 3, critical: 1},
    {namespace: "ops", paths: 2, critical: 1},
    {namespace: CLUSTER_SCOPE, paths: 1, critical: 1},
  ]);
  // via objects count; the secret is in every path, the SA in two
  assert.deepEqual(c.assets.slice(0, 2).map(a => [a.name, a.paths]), [["s", 3], ["op", 2]]);
  assert.equal(c.assets.find(a => a.uid === "crb")?.paths, 1);

  const g = gains([
    {path_id: "a", impact: {label: "노드 운영체제 제어", severity: "CRITICAL"}},
    {path_id: "b", impact: {label: "노드 운영체제 제어", severity: "HIGH"}},
    {path_id: "c", impact: {label: "Secret 읽기", severity: "HIGH"}},
    {path_id: "d", impact: {label: "POD_EXEC"}},
    {path_id: "e", impact: {class: "TRAFFIC_REDIRECTION"}},
    {path_id: "f"},
  ]);
  assert.deepEqual(g.named, [{label: "노드 운영체제 제어", n: 2, critical: true}, {label: "Secret 읽기", n: 1, critical: false}]);
  assert.deepEqual(g.codes.map(x => x.code).sort(), ["POD_EXEC", "TRAFFIC_REDIRECTION", "미분류"]);

  assert.deepEqual(starts(paths, names), [{kind: "ServiceAccount", n: 2}, {kind: "Pod", n: 1}]);

  const states = new Map([["k1", {key: "k1", status: "IN_PROGRESS" as const, updated_at: ""}], ["gone", {key: "gone", status: "REPORTED_DONE" as const, updated_at: ""}]]);
  assert.deepEqual(remediationProgress(["k1", "k2", "k3"], states), {OPEN: 2, IN_PROGRESS: 1, REPORTED_DONE: 0});

  // an API the cluster does not serve is not a gap; a forbidden kind is, even with no objects
  const cov = coverage([{status: "COMPLETE", count: 3}, {status: "UNKNOWN", kind: "PodGroup", count: 0, reason: "kind_not_served"},
    {status: "UNKNOWN", kind: "Secret", count: 0, reason: "forbidden"}, {status: "COMPLETE", count: 1}, {status: "PARTIAL", kind: "Pod", count: 4, reason: "list_expired"}] as never);
  assert.equal(cov.complete, 2);
  assert.equal(cov.total, 4);
  assert.deepEqual(cov.incomplete.map(k => k.kind), ["Secret", "Pod"]);
  assert.deepEqual(cov.unserved.map(k => k.kind), ["PodGroup"]);
  assert.equal(reasonLabel({status: "UNKNOWN", count: 0, reason: "forbidden"}), "읽기 권한 없음");
  assert.equal(reasonLabel({status: "PARTIAL", count: 4, reason: "list_expired"}), "list_expired");
  // older snapshots without a reason: UNKNOWN with no objects reads as not served
  assert.equal(unserved({status: "UNKNOWN", count: 0}), true);
  assert.equal(unserved({status: "UNKNOWN", count: 2}), false);
});

test("assets: where the structure opens", () => {
  const nodes = [
    {id: "ns-a", kind: "Namespace", name: "a"}, {id: "ns-default", kind: "Namespace", name: "default"},
    {id: "pod-1", kind: "Pod", name: "p1", namespace: "a"}, {id: "pod-2", kind: "Pod", name: "p2", namespace: "b"}, {id: "pod-3", kind: "Pod", name: "p3", namespace: "b"},
    {id: "sa-1", kind: "ServiceAccount", name: "op", namespace: "kube-system"}, {id: "cr-1", kind: "ClusterRole", name: "admin"},
  ];
  const t = (path: string) => ({scenario: "S", path, value: "TRUE" as const});
  // one path through two objects of a namespace counts once; cluster-scoped objects count nowhere; system namespaces are not skipped
  const byAsset = new Map([["sa-1", [t("p1"), t("p2")]], ["cr-1", [t("p1"), t("p2"), t("p3")]], ["pod-1", [t("p1")]], ["ns-a", [t("p1"), {scenario: "S", path: "p9", value: "FALSE" as const}]]]);
  assert.deepEqual(startNamespace(nodes, byAsset, ["kube-system"]), {namespace: "kube-system", reason: "성립 경로가 가장 많이 지나는 곳 (2개)", basis: "paths"});
  // no TRUE path: the most Pods outside the system list, then default, then all
  assert.equal(startNamespace(nodes, new Map(), ["kube-system"]).namespace, "b");
  assert.equal(startNamespace(nodes.filter(n => n.kind !== "Pod"), new Map(), []).namespace, "default");
  assert.equal(startNamespace([], new Map(), []).namespace, "all");
});

test("exceptions: a connection's names as conditions, acceptance", () => {
  const names = {
    sa: {kind: "ServiceAccount", namespace: "ci", name: "ci-bot"},
    sa2: {kind: "ServiceAccount", namespace: "ci", name: "deployer"},
    pod: {kind: "Pod", namespace: "ci", name: "runner"},
    sec: {kind: "Secret", namespace: "prod", name: "db-cred"},
    svc: {kind: "Service", namespace: "prod", name: "api"},
    node: {kind: "Node", name: "w1"},
  };
  // ends resolve as contracts/exceptions does
  assert.deepEqual(endRef({kind: "Pod", uid: "pod"}, names), {kind: "Pod", namespace: "ci", name: "runner"});
  assert.deepEqual(endRef({kind: "ServiceEndpoint", service_ref: {uid: "svc"}, port: 80}, names), {kind: "Service", namespace: "prod", name: "api"});
  assert.deepEqual(endRef({kind: "HostFile", node_ref: {uid: "node"}}, names), {kind: "Node", name: "w1"});
  assert.deepEqual(endRef({kind: "NodeStart", node_uid: "node"}, names), {kind: "Node", name: "w1"});
  assert.deepEqual(endRef({kind: "Receiver", name: "attacker"}, names), {kind: "Receiver", name: "attacker"});
  assert.deepEqual(endRef({kind: "CloudIdentity", id: "arn:aws:iam::123456789012:role/app", provider: "aws"}, names), {kind: "CloudIdentity", name: "arn:aws:iam::123456789012:role/app"});
  assert.deepEqual(endRef({kind: "CloudIdentity", id: "arn:aws:iam::123456789012:role/node", provider: "aws", mechanism: "ec2_imds", node_uid: "n1"}, names), {kind: "CloudIdentity", name: "arn:aws:iam::123456789012:role/node"});
  assert.equal(endRef({kind: "Pod", uid: "gone"}, names), undefined);
  assert.equal(endRef({kind: "Receiver", name: "x".repeat(254)}, names), undefined);
  const refs = connectionRefs({source: {uid: "pod"}, via: ["pod", "sa", "sa", "sa2"], target: {uid: "sec"}}, names);
  assert.deepEqual(refs.via.map(r => r.name), ["ci-bot", "deployer", "runner"]); // ServiceAccounts first, each once
  assert.deepEqual(refs.target, {kind: "Secret", namespace: "prod", name: "db-cred"});
  assert.deepEqual(matchLines(undefined), []);
  assert.deepEqual(matchLines({via: {kind: "ServiceAccount", namespace: "ci"}}), [["경유 신원", "ServiceAccount ci 네임스페이스 전체"]]);

  const map = {"KubeSeek-022/p001": {state: "partially_accepted" as const, exceptions: ["x1"], connections: 3, matched: 3, why: "witnesses_incomplete" as const}};
  assert.equal(acceptanceOf(map, "kubeseek-022/P001")?.state, "partially_accepted");
  assert.match(acceptanceNote(map["KubeSeek-022/p001"]), /보존하지 않은 증인/);
  assert.match(acceptanceNote({state: "partially_accepted", exceptions: [], connections: 4, matched: 1, why: "connections_unmatched"}), /4개 중 1개/);
  assert.deepEqual(countAcceptance([{state: "accepted", exceptions: [], connections: 0, matched: 0}, map["KubeSeek-022/p001"], undefined, {state: "open", exceptions: [], connections: 2, matched: 0}]), {accepted: 1, partial: 1});
});

test("risk reasons: matched rows with their official bases", () => {
  const doc = {
    format: "kubeseek.action-recommendations.v1", criteria: [], path_results: [],
    setting_basis: {
      cis_benchmark: "CIS Kubernetes Benchmark v2.0", cis: {"5.1.8": "Limit use of the Bind, Impersonate and Escalate permissions", "5.1.2": "Minimize access to secrets"},
      class_labels: {cluster_control: "클러스터 전체 관리 권한 확보", credential_access: "자격증명"},
      rows: {
        "R-01": {doc: "Escalate verb", source: "RBAC", title: "Kubernetes RBAC Good Practices", url: "https://kubernetes.io/docs/concepts/security/rbac-good-practices/#escalate-verb", cis: ["5.1.8"]},
        "R-11": {doc: "(자체 분류: 컨테이너 안 실행)", source: "OWN", cis: []},
        "R-13": {doc: "Listing secrets", source: "RBAC", cis: ["5.1.2"]},
      },
    },
    candidates: [{key: "a", metrics: {RISK: {unclassified_settings: ["x"], settings: [
      {row: "T-01/R-01", class: "cluster_control", score: 9, scope: 3, setting: "T-01/escalate roles (ClusterRoleBinding a)"},
      {row: "T-01/R-01", class: "cluster_control", score: 9, scope: 2, setting: "T-01/escalate roles (RoleBinding n/b)"},
      {row: "T-01/R-13", class: "credential_access", score: 7, scope: 3, setting: "T-01/get secrets (ClusterRoleBinding a)"},
      {row: "T-01/R-11", class: "cluster_control", score: 7, scope: 2, setting: "T-01/create pods/exec (RoleBinding n/b)"},
    ]}}}],
  } as unknown as Recommendations;
  const {reasons, token, unclassified} = riskReasons(doc, doc.candidates[0]);
  assert.equal(token, true);
  assert.equal(unclassified, 1);
  assert.deepEqual(reasons.map(r => [r.row, r.score, r.scope]), [["R-01", 9, "클러스터 전체"], ["R-11", 7, "네임스페이스 전체"], ["R-13", 7, "클러스터 전체"]]);
  assert.equal(reasons[0].settings.length, 2);
  assert.deepEqual(reasons[0].cis, [{id: "5.1.8", title: "Limit use of the Bind, Impersonate and Escalate permissions"}]);
  assert.equal(reasons[0].settings[0], "escalate roles (ClusterRoleBinding a)");
  assert.equal(reasons[1].doc, "컨테이너 안 실행");
  // a document written before the table carried its bases: nothing to show
  assert.deepEqual(riskReasons({...doc, setting_basis: undefined}, doc.candidates[0]).reasons, []);
});

test("structure: common assets of one kind fold into a group", () => {
  const a = (uid: string, kind: string, name: string, namespace?: string) => ({uid, kind, name, namespace, labels: {}, owners: []}) as unknown as Asset;
  const g = assetGraph([
    a("ns", "Namespace", "shop"),
    a("np1", "NetworkPolicy", "deny-all", "shop"), a("np2", "NetworkPolicy", "allow-web", "shop"), a("np3", "NetworkPolicy", "allow-db", "shop"),
    a("r1", "Role", "reader", "shop"),
    a("d1", "Deployment", "web", "shop"), a("d2", "Deployment", "api", "shop"),
  ]);
  const v = foldStructure(g.nodes, g, new Set());
  const id = kindGroupId("ns", "NetworkPolicy");
  const group = v.nodes.find(n => n.id === id);
  assert.ok(group && group.id.startsWith(KIND_GROUP));
  assert.deepEqual([group.kind, group.name, group.members], ["NetworkPolicy", "NetworkPolicy 3개", ["np1", "np2", "np3"]]);
  assert.equal(v.parent.get(id), "ns");
  // a single Role stays itself; workloads never fold
  assert.deepEqual(v.nodes.map(n => n.id).filter(x => x !== id).sort(), ["d1", "d2", "ns", "r1"]);
  // opened, the group shows its members one by one
  const open = foldStructure(g.nodes, g, new Set([id]));
  assert.ok(["np1", "np2", "np3"].every(x => open.nodes.some(n => n.id === x)) && !open.nodes.some(n => n.id === id));
});

test("node infrastructure paths: listed apart, ranked without them", () => {
  const doc = {
    format: "x", criteria: [{criterion: "RISK"}], candidates: [],
    path_results: [
      {path_id: "KubeSeek-064/p001", impact: {severity: "CRITICAL"}, criteria: [{criterion: "RISK", top_candidates: ["ds"]}]},
      {path_id: "KubeSeek-014/p004", impact: {severity: "MEDIUM"}, criteria: [{criterion: "RISK", top_candidates: ["ds"]}]},
      {path_id: "KubeSeek-043/p001", impact: {severity: "HIGH"}, criteria: [{criterion: "RISK", top_candidates: ["rb"]}]},
    ],
    summary: {node_infrastructure_paths: ["KubeSeek-064/p001", "KubeSeek-014/p004"]},
  } as unknown as Recommendations;
  const infra = infraPaths(doc);
  assert.deepEqual([...infra], ["kubeseek-064/p001", "kubeseek-014/p004"]);
  assert.equal(infraPaths({...doc, summary: {}}).size, 0);
  assert.equal(severityLine(doc.path_results.filter(r => infra.has(r.path_id.toLowerCase()))), "Critical 1 · Medium 1");
  assert.deepEqual([...topCounts(doc, "RISK", r => !infra.has(r.path_id.toLowerCase()))], [["rb", 1]]);
  assert.deepEqual([...topCounts(doc, "RISK")], [["ds", 2], ["rb", 1]]);
});

test("checks routes round-trip", () => {
  const routes: Route[] = [
    {name: "latest-checks"},
    {name: "checks", id: "20261207T080245Z-5cf991", filter: {result: "FAIL", group: "pod-security", level: undefined, severity: "HIGH", q: "priv", linked: "1", accepted: "show", infra: undefined, fw: undefined}},
    {name: "checks", id: "20261207T080245Z-5cf991", filter: {result: undefined, group: undefined, level: undefined, severity: undefined, q: undefined, linked: undefined, accepted: undefined, infra: undefined, fw: "isms-p"}, check: "pod.privileged"},
  ];
  for (const r of routes) assert.deepEqual(parseRoute(href(r)), r);
});

function row(id: string, result: CheckRow["result"], over: Partial<CheckRow> = {}): CheckRow {
  return {id, aliases: [], title: {ko: id, en: id}, description: {ko: "", en: ""}, remediation: {ko: "", en: ""}, group: "pod-security",
    level: null, severity: "MEDIUM", basis: [], result, reason: null, counts: {pass: 0, fail: 0, unknown: 0}, mappings: {}, paths: [], infrastructure: 0, ...over};
}

test("checks: the engine's words, rates and order, no judging", () => {
  assert.equal(pick({ko: "", en: "Least Privilege"}), "Least Privilege");
  assert.equal(pick({ko: "최소 권한", en: "Least Privilege"}), "최소 권한");
  // pass rate leaves unknown out; coverage shows how much was judged
  assert.equal(passRate({pass: 3, fail: 1}), 0.75);
  assert.equal(checkCoverage({pass: 3, fail: 1, unknown: 4}), 0.5);
  assert.equal(passRate({pass: 0, fail: 0}), null);
  assert.equal(percent(null), "—");
  const rows = [
    row("a", "PASS"),
    row("b", "FAIL", {severity: "LOW", counts: {pass: 0, fail: 9, unknown: 0}}),
    row("c", "FAIL", {severity: "HIGH", counts: {pass: 0, fail: 1, unknown: 0}}),
    row("d", "FAIL", {severity: "LOW", paths: ["KubeSeek-012/p003"], counts: {pass: 0, fail: 1, unknown: 0}}),
    row("e", "UNKNOWN", {reason: "NOT_COLLECTED"}),
    row("f", "NOT_APPLICABLE", {reason: "NO_OBJECTS", aliases: ["old.f"]}),
  ];
  // on a path first, then severity, then failing objects; unknown after the failures
  assert.deepEqual(sortChecks(rows).map(r => r.id), ["d", "c", "b", "e", "a", "f"]);
  assert.equal(linked(rows[3]), true);
  assert.equal(linked(row("x", "PASS", {paths: ["p"]})), false);
  assert.deepEqual(filterChecks(rows, {linked: "1"}).map(r => r.id), ["d"]);
  assert.deepEqual(filterChecks(rows, {q: "OLD.F"}).map(r => r.id), ["f"]);
  assert.deepEqual(filterChecks(rows, {result: "FAIL", severity: "LOW"}).map(r => r.id), ["b", "d"]);
  assert.deepEqual(tally(rows), {pass: 1, fail: 3, unknown: 1, not_applicable: 1});
  // a check every failing object of which is accepted is left out unless asked for; a partly accepted one stays
  const acc = [row("a1", "FAIL", {acceptance: {state: "accepted", fail: 2, accepted: 2, exceptions: ["x"]}}),
    row("a2", "FAIL", {acceptance: {state: "partially_accepted", fail: 2, accepted: 1, exceptions: ["y"]}}), row("a3", "FAIL")];
  assert.deepEqual(filterChecks(acc, {}).map(r => r.id), ["a2", "a3"]);
  assert.deepEqual(filterChecks(acc, {accepted: "show"}).map(r => r.id), ["a1", "a2", "a3"]);
  // the dashboard's checks to fix: failing ones in the default order, the wholly accepted left out
  assert.deepEqual(checksToFix([...rows, ...acc]).map(r => r.id), ["d", "c", "a2", "a3", "b"]);
  assert.deepEqual(severityCounts(checksToFix(rows)), [{severity: "HIGH", n: 1}, {severity: "MEDIUM", n: 0}, {severity: "LOW", n: 2}]);
  assert.equal(href({name: "checks", id: "e1", filter: {accepted: "show"}}), "#/evaluations/e1/checks?accepted=show");
  // node infrastructure: a failing check whose failing objects are all marked so is set apart; a mixed one stays
  const infra = [row("i1", "FAIL", {counts: {pass: 0, fail: 3, unknown: 0}, infrastructure: 3}),
    row("i2", "FAIL", {counts: {pass: 0, fail: 9, unknown: 0}, infrastructure: 6}),
    row("i3", "PASS", {infrastructure: 0}),
    row("i4", "FAIL", {counts: {pass: 0, fail: 2, unknown: 0}, infrastructure: 2, acceptance: {state: "accepted", fail: 2, accepted: 2, exceptions: ["z"]}})];
  assert.deepEqual(infra.filter(infraOnly).map(r => r.id), ["i1", "i4"]);
  assert.deepEqual(filterChecks(infra, {}).map(r => r.id), ["i2", "i3"]);
  assert.deepEqual(filterChecks(infra, {infra: "show"}).map(r => r.id), ["i1", "i2", "i3"]);
  assert.deepEqual(checksToFix(infra).map(r => r.id), ["i2"]);
  assert.deepEqual(checksToFix(infra, true).map(r => r.id).sort(), ["i1", "i2"], "the settings default to show them");
  // display defaults: unknown or broken values fall back to the defaults
  assert.deepEqual(parsePrefs(null), DEFAULT_PREFS);
  assert.deepEqual(parsePrefs("not json"), DEFAULT_PREFS);
  assert.deepEqual(parsePrefs(JSON.stringify({infra: "show", checksUnit: "object", exportInfra: false, period: "7d"})), {infra: "show", checksUnit: "object", exportInfra: false, period: "7d"});
  assert.deepEqual(parsePrefs(JSON.stringify({infra: "all", checksUnit: 3, period: "1y"})), DEFAULT_PREFS);
  // the period: counted back from now by when an evaluation finished (else collected, else asked for)
  const now = Date.parse("2026-12-14T00:00:00Z");
  const at = (id: string, days: number, finishedToo = true) => ({id, created_at: new Date(now - days * 86400000 - 60000).toISOString(), finished_at: finishedToo ? new Date(now - days * 86400000).toISOString() : null});
  const runs = [at("h", 0.5), at("a", 1.5), at("b", 6.9), at("c", 8), at("d", 29, false), at("f", 400)];
  assert.deepEqual(withinPeriod(runs, "1d", now).map(e => e.id), ["h"]);
  assert.deepEqual(withinPeriod(runs, "7d", now).map(e => e.id), ["h", "a", "b"]);
  assert.deepEqual(withinPeriod(runs, "30d", now).map(e => e.id), ["h", "a", "b", "c", "d"]);
  assert.equal(withinPeriod(runs, "all", now).length, 6);
  assert.equal(periodStart("all", now), null);
  // a long trend keeps the last evaluation of each day; a short one stays as it is
  const pt = (day: number, hour: number) => ({id: `${day}-${hour}`, label: "", title: `2026-12-${String(day).padStart(2, "0")} ${String(hour).padStart(2, "0")}:00`, TRUE: 1, UNKNOWN: 0});
  const many = [1, 2, 3].flatMap(d => Array.from({length: 24}, (_, h) => pt(d, h)));
  assert.deepEqual(thinTrend(many).map(p => p.id), ["1-23", "2-23", "3-23"]);
  assert.equal(thinTrend(many.slice(0, 60)).length, 60);
  assert.deepEqual(infraChecks(infra).map(r => r.id), ["i1"], "a wholly accepted one is off both lists");
  assert.deepEqual(parseRoute("#/evaluations/e1/checks?infra=show"), {name: "checks", id: "e1", filter: {result: undefined, group: undefined, level: undefined, severity: undefined, q: undefined, linked: undefined, accepted: undefined, infra: "show", fw: undefined}});
  // a column sort keeps the default order among ties; rows without a value go last both ways
  assert.deepEqual(sortChecksBy(rows, null).map(r => r.id), sortChecks(rows).map(r => r.id));
  assert.deepEqual(sortChecksBy(rows, {key: "severity", direction: "asc"}).map(r => r.id), ["c", "e", "a", "f", "d", "b"]);
  assert.deepEqual(sortChecksBy(rows, {key: "objects", direction: "asc"}).map(r => r.id), ["b", "d", "c", "e", "a", "f"]);
  assert.deepEqual(sortChecksBy(rows, {key: "paths", direction: "desc"}).map(r => r.id), ["d", "c", "b", "e", "a", "f"]);
  assert.deepEqual(sortChecksBy(rows, {key: "title", direction: "desc"}).map(r => r.id), ["f", "e", "d", "c", "b", "a"]);
});

test("effects and the start kinds without an object read in Korean", () => {
  // every effect a connection may emit (engine connection testdata project-vocabulary.json) has a name
  for (const code of ["HOST_FILE_READ", "INTERNAL_DISCOVERY_REACHABILITY", "NODE_SCOPED_CREDENTIAL_ACCESS", "OTHER_WORKLOAD_EXECUTION", "SCHEDULED_PERSISTENCE", "SECRET_EXFILTRATION", "SECRET_READ", "SERVICE_DENIAL", "WORKLOAD_TEMPLATE_INJECTION",
    "CLOUD_NODE_IAM_ROLE_OBTAINED", "CLOUD_POD_IDENTITY_OBTAINED", "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
    "ADMIN_API_IDENTITY", "AGGREGATED_REQUEST_RESPONSE_CONTROL", "EVENT_EVIDENCE_REDUCTION", "EXTERNAL_REACH", "HOST_FILE_ACCESS", "HOST_ROOT", "MULTI_NODE_EXEC", "MULTI_NODE_RESOURCE_IMPACT", "NATIVE_ADMISSION_MUTATION", "RELOCATED_POD_CREDENTIAL_ACCESS", "SAME_POD_IMAGE_CODE_EXECUTION", "TRAFFIC_REDIRECTION", "TRAFFIC_SNIFFING"]) {
    assert.ok(EFFECT_LABEL[code], code);
  }
  // and every scenario effect_key that is not one of those
  for (const code of ["POD_EXEC", "TARGET_POD_EXEC", "SCHEDULED_EXEC", "SERVICE_REACHABLE", "SECRET_EXPORTED", "INTERNAL_SERVICE_ACCESS"]) assert.ok(EFFECT_LABEL[code], code);
  assert.equal(effectLabel("HOST_ROOT"), "노드 root 확보");
  assert.equal(effectLabel("SOMETHING_NEW"), "SOMETHING_NEW");

  assert.equal(objectLabel({kind: "ExternalNetworkStart"}), "외부 네트워크");
  assert.equal(objectLabel({kind: "User", username: "system:anonymous"}), "사용자 system:anonymous (인증 없는 요청)");
  assert.equal(objectLabel({kind: "User", username: "alice@example.com"}), "사용자 alice@example.com");
  // a node's client credential and a cloud identity, as the HTML report names them
  const nodeNames = {n1: {kind: "Node", name: "worker-1"}};
  const nodeStart = {kind: "NodeClientStart", node_ref: {kind: "Node", uid: "n1"}, identity: {kind: "ConditionalNodeIdentity", username: "system:node:worker-1", groups: ["system:nodes"]}};
  assert.equal(objectLabel(nodeStart, nodeNames), "노드 자격 노드 worker-1 (system:node:worker-1)");
  assert.equal(objectLabel({kind: "CloudIdentity", id: "arn:aws:iam::123456789012:role/app", provider: "aws", mechanism: "eks_irsa", service_account_uid: "sa1"}),
    "클라우드 신원 arn:aws:iam::123456789012:role/app (aws · eks_irsa)");
  for (const kind of ["노드 자격", "클라우드 신원", "NodeClientStart", "ConditionalNodeIdentity"]) assert.equal(kindFamily(kind), "identity", kind);
  assert.equal(kindFamily("IPAddress"), "network");

  const g = pathGraph({effect: "EXTERNAL_REACH", connections: [
    {effect: "EXTERNAL_REACH", source: {kind: "ExternalNetworkStart"}},
    {effect: "SECRET_READ", source: {kind: "User", username: "system:anonymous"}, target: {kind: "Secret", uid: "s1"}},
  ]}, {s1: {kind: "Secret", namespace: "app", name: "db"}});
  const ext = g.nodes.find(n => n.kind === "클러스터 외부")!;
  assert.equal(ext.name, "외부 네트워크");
  assert.equal(kindFamily(ext.kind), "network");
  const user = g.nodes.find(n => n.kind === "사용자")!;
  assert.equal(user.name, "system:anonymous");
  assert.equal(kindFamily(user.kind), "identity");
  const effect = g.nodes.find(n => n.effect)!;
  assert.equal(effect.name, "외부에서 도달");
  assert.equal(effect.label, "효과 외부에서 도달 (EXTERNAL_REACH)");
});

test("trend: one cluster's evaluations, bars that add up to the problems, no record is not zero", () => {
  const ev = (id: string, at: string, cluster: string | undefined, summary: TrendEvaluation["summary"], state = "SUCCEEDED"): TrendEvaluation =>
    ({id, state, created_at: at, finished_at: at, cluster_id: cluster, summary});
  const checks = (fail: number, high: number) => ({checks: {pass: 10, fail, unknown: 1}, fail_by_severity: {HIGH: high, LOW: fail - high}});
  const list = [
    ev("e1", "2026-12-07T12:00:00Z", "c1", {paths: {TRUE: 5, FALSE: 40, UNKNOWN: 2}, assets: 100}),
    ev("e2", "2026-12-08T12:00:00Z", "c1", {paths: {TRUE: 4, FALSE: 41, UNKNOWN: 2}, paths_by_severity: {CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, NONE: 1}, assets: 101, checks: checks(6, 2)}),
    ev("e3", "2026-12-08T12:30:00Z", "c1", {paths: {TRUE: 3, FALSE: 42, UNKNOWN: 2}, paths_by_severity: {CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, NONE: 1}, assets: 101, checks: checks(5, 1)}),
    ev("e4", "2026-12-09T12:00:00Z", "c2", {paths: {TRUE: 9, FALSE: 1, UNKNOWN: 0}}),
    ev("e5", "2026-12-09T13:00:00Z", "c1", null, "FAILED"),
    ev("old", "2026-10-01T12:00:00Z", "c1", {paths: {TRUE: 1, FALSE: 1, UNKNOWN: 0}}),
  ];
  const now = Date.parse("2026-12-10T12:00:00Z");
  assert.deepEqual(trendClusters(list), ["c2", "c1"]);
  const week = {start: periodStart("7d", now), end: null};

  const paths = buildTrend(list, {group: "paths", unit: "each", ...week, cluster: "c1"});
  assert.deepEqual(paths.columns.map(c => c.id), ["e1", "e2", "e3"]);
  // every column reads its date and time
  assert.match(paths.columns[1].label, /^12-08 \d\d:\d\d$/);
  assert.match(paths.columns[0].label, /^12-07 \d\d:\d\d$/);
  const bar = (k: string) => paths.bars.find(b => b.key === k)!.values;
  // the first evaluation has no severities: no bar, not 0
  assert.deepEqual(bar("CRITICAL"), [undefined, 1, 1]);
  assert.deepEqual(bar("HIGH"), [undefined, 2, 1]);
  for (let i = 1; i < 3; i++) assert.equal(paths.bars.reduce((n, b) => n + (b.values[i] ?? 0), 0), paths.notes.find(r => r.key === "TRUE")!.values[i]);
  assert.deepEqual(paths.notes.map(r => r.label), ["성립 합계", "판단 불가 경로", "평가한 경로", "자산"]);
  assert.deepEqual(paths.notes.find(r => r.key === "ALL")!.values, [47, 47, 47]);

  const chk = buildTrend(list, {group: "checks", unit: "each", start: null, end: null, cluster: "c1"});
  assert.deepEqual(chk.columns.map(c => c.id), ["old", "e1", "e2", "e3"]);
  // an evaluation without checks has no record; one with checks and no failure at a severity has 0
  assert.deepEqual(chk.bars.map(b => b.values), [[undefined, undefined, 2, 1], [undefined, undefined, 0, 0], [undefined, undefined, 4, 4]]);
  assert.deepEqual(chk.notes.find(r => r.key === "FAIL")!.values, [undefined, undefined, 6, 5]);

  // a day keeps its last evaluation's values, nothing added up
  const days = buildTrend(list, {group: "paths", unit: "day", ...week, cluster: "c1"});
  assert.deepEqual(days.columns.map(c => c.id), ["e1", "e3"]);
  assert.deepEqual(days.columns.map(c => c.label.slice(0, 5)), ["12-07", "12-08"]);
  assert.match(days.columns[1].label, /^12-08 \d\d:\d\d$/);
  assert.match(days.columns[1].title, /^마지막 평가 2026-12-08/);
  const weeks = buildTrend(list, {group: "paths", unit: "week", ...week, cluster: "c1"});
  assert.deepEqual(weeks.columns.map(c => [c.id, c.label]), [["e3", "12-07 주"]]);

  assert.equal(buildTrend(list, {group: "paths", unit: "each", ...week, cluster: "c2"}).columns.length, 1);
  assert.equal(trendChange([undefined, 3, undefined, 1]), -2);
  assert.equal(trendChange([undefined, 3]), undefined);
  const csvText = trendCSV(paths);
  assert.equal(csvText.split("\n")[0], `지표,${paths.columns.map(c => `${c.label} (${c.id})`).join(",")},처음 → 끝`);
  assert.ok(csvText.includes("\nCritical,,1,1,0\n"));
  assert.ok(csvText.includes("\n성립 합계,5,4,3,-2\n"));

  // a range of days keeps both days whole, the later end shut at the midnight after it
  const one = rangeBounds({from: "2026-12-07", to: "2026-12-07"});
  assert.deepEqual(buildTrend(list, {group: "paths", unit: "each", ...one, cluster: "c1"}).columns.map(c => c.id), ["e1"]);
  const span = rangeBounds({from: "2026-12-08", to: "2026-12-07"});
  assert.deepEqual(span, rangeBounds({from: "2026-12-07", to: "2026-12-08"}), "days the wrong way round are swapped");
  assert.deepEqual(buildTrend(list, {group: "paths", unit: "each", ...span, cluster: "c1"}).columns.map(c => c.id), ["e1", "e2", "e3"]);
  // an open start reaches back to the first evaluation; an end that is not a date is open
  assert.deepEqual(buildTrend(list, {group: "paths", unit: "each", ...rangeBounds({from: "", to: "2026-12-07"}), cluster: "c1"}).columns.map(c => c.id), ["old", "e1"]);
  assert.equal(rangeBounds({from: "2026-12-07", to: "언제"}).end, null);
  // the quick spans count today in
  const noon = new Date(2026, 11, 16, 12).getTime();
  assert.deepEqual(lastDays(7, noon), {from: "2026-12-10", to: "2026-12-16"});
  assert.deepEqual(lastDays(null, noon), {from: "", to: localDay(noon)});
});

test("trend window: the latest columns first, every row cut alike", () => {
  const n = 30;
  const trend = {
    columns: Array.from({length: n}, (_, i) => ({id: `e${i}`, label: String(i), title: String(i), at: i})),
    bars: [{key: "HIGH", label: "High", color: "x", values: Array.from({length: n}, (_, i) => i)}],
    notes: [{key: "TRUE", label: "성립 합계", values: Array.from({length: n}, (_, i) => (i % 2 ? i : undefined))}],
  };
  const latest = trendWindow(trend, undefined);
  assert.deepEqual([latest.start, latest.end], [20, 30]);
  assert.deepEqual(latest.trend.columns.map(c => c.id), Array.from({length: 10}, (_, i) => `e${20 + i}`));
  assert.deepEqual(latest.trend.bars[0].values, Array.from({length: 10}, (_, i) => 20 + i));
  assert.equal(latest.trend.notes[0].values.length, 10);
  const earlier = trendWindow(trend, 20);
  assert.deepEqual([earlier.start, earlier.end], [10, 20]);
  // past the first page it stops at the first 10, past the last at the latest
  assert.deepEqual([trendWindow(trend, 3).start, trendWindow(trend, 3).end], [0, 10]);
  assert.deepEqual([trendWindow(trend, 99).start, trendWindow(trend, 99).end], [20, 30]);
  const few = {...trend, columns: trend.columns.slice(0, 5), bars: [{...trend.bars[0], values: [1, 2, 3, 4, 5]}], notes: []};
  assert.deepEqual([trendWindow(few, undefined).start, trendWindow(few, undefined).end], [0, 5]);
});

test("identity chains: parse, rows by model, the admin chain and what a start reaches", () => {
  const rel = (from: string, to: string, models: string[], def = "builtin:KubeSeek-064") =>
    ({from, to, models, via: {kind: "RELATION", definition_ref: def, path_ids: ["p001"], source_use: "POSITION", relation: {source: from, target: to}}});
  const doc = parseChains({
    complete: false, incomplete_reasons: ["self_grant_not_followed"],
    states: [
      {id: "admin", kind: "Admin", label: "cluster admin", uid: null},
      {id: "pod:kube-system/cn", kind: "Pod", label: "Pod kube-system/cn", uid: "u1", node: "cp"},
      {id: "noderoot:cp", kind: "NodeRoot", label: "NodeRoot cp", uid: "n"},
      {id: "pod:op/tigera", kind: "Pod", label: "Pod op/tigera", uid: "u2", node: "cp"},
      {id: "sa:op/tigera", kind: "ServiceAccount", label: "ServiceAccount op/tigera", uid: "u3"},
      {id: "node:cp", kind: "Node", label: "Node cp", uid: "n"},
      {id: "sa:default/rb", kind: "ServiceAccount", label: "ServiceAccount default/rb", uid: "u4"},
      {id: "virtual:default/rb:default:ClusterRole/admin", kind: "VirtualIdentity", label: "x", uid: null,
        grant: {namespace: "default", role: {kind: "ClusterRole", name: "admin"}, namespace_admin: true}},
    ],
    edges: [
      rel("pod:kube-system/cn", "noderoot:cp", ["vulnerable-v1"]),
      {from: "noderoot:cp", to: "pod:op/tigera", via: {kind: "NODE_CONTAINS"}},
      {from: "noderoot:cp", to: "node:cp", via: {kind: "NODE_KUBELET"}},
      {from: "pod:op/tigera", to: "sa:op/tigera", via: {kind: "TOKEN_MOUNT"}},
      rel("sa:op/tigera", "admin", ["general-v1", "vulnerable-v1"], "builtin:KubeSeek-001"),
      {from: "sa:default/rb", to: "virtual:default/rb:default:ClusterRole/admin", models: ["general-v1"],
        via: {kind: "SELF_GRANT", grant: {namespace: "default", role: {kind: "ClusterRole", name: "admin"}, namespace_admin: true}}},
    ],
    reach: [
      {start: "pod:kube-system/cn", models: ["vulnerable-v1"], admin: true, admin_depth: 2, admin_chain: [0, 1, 3, 4], reached_states: 5, chain_only_paths: ["builtin:KubeSeek-001/p001"], complete: true},
      {start: "sa:default/rb", models: ["general-v1", "vulnerable-v1"], admin: false, admin_depth: null, admin_chain: [], reached_states: 1, chain_only_paths: [], complete: false},
    ],
  })!;
  assert.ok(doc);
  assert.deepEqual(chainModels(doc), ["general-v1", "vulnerable-v1"]);
  assert.deepEqual(reachRows(doc, "general-v1").map(r => r.start), ["sa:default/rb"]);
  assert.deepEqual(reachRows(doc, "vulnerable-v1").map(r => r.start), ["pod:kube-system/cn", "sa:default/rb"]);
  const row = reachRows(doc, "vulnerable-v1")[0];
  assert.deepEqual(adminChain(doc, row).map(e => e.to), ["noderoot:cp", "pod:op/tigera", "sa:op/tigera", "admin"]);
  assert.deepEqual(adminChain(doc, {...row, admin_chain: [0, 99]}), []);
  // fixed rules cost no depth; the start's own states are not listed
  const reached = reachedStates(doc, "pod:kube-system/cn", "vulnerable-v1");
  assert.deepEqual(reached.map(r => `${r.id}@${r.depth}`), ["node:cp@1", "noderoot:cp@1", "pod:op/tigera@1", "sa:op/tigera@1", "admin@2"]);
  assert.equal(reached.length, row.reached_states);
  // under the default model the escape does not hold, so nothing is reached from the Pod
  assert.deepEqual(reachedStates(doc, "pod:kube-system/cn", "general-v1"), []);
  assert.deepEqual(reachedStates(doc, "sa:default/rb", "general-v1").map(r => r.id), ["virtual:default/rb:default:ClusterRole/admin"]);
  const label = (id: string) => stateLabel(doc.states.find(s => s.id === id)!);
  assert.equal(label("admin"), "클러스터 관리자");
  assert.equal(label("noderoot:cp"), "노드 cp root");
  assert.equal(label("node:cp"), "노드 cp kubelet 신원");
  assert.equal(label("virtual:default/rb:default:ClusterRole/admin"), "default/rb + default 네임스페이스 관리자");
  assert.equal(parseChains({states: []}), null);
  assert.deepEqual(shortLabel("HostFile *:/var/lib/kubelet/pods/dd3f/volumes/kubernetes.io~projected/kube-api-access-rhs8z/token").text, "HostFile *:…/kube-api-access-rhs8z/token");
  assert.equal(shortLabel("Node cp").text, "Node cp");
  assert.deepEqual(stateParts(doc.states.find(s => s.id === "pod:op/tigera")!), {name: "tigera", sub: "Pod · op · 노드 cp"});
  assert.deepEqual(stateParts(doc.states.find(s => s.id === "noderoot:cp")!), {name: "노드 cp", sub: "root 권한"});
  assert.equal(edgeTag({kind: "RELATION", definition_ref: "builtin:KubeSeek-064"}), "064");
  assert.equal(edgeTag({kind: "NODE_CONTAINS"}), "Pod 진입");
});

test("identity chains: the admin map draws the engine's chains once, farthest first, same routes folded", () => {
  const rel = (from: string, to: string, def: string) =>
    ({from, to, models: ["vulnerable-v1"], via: {kind: "RELATION", definition_ref: def, path_ids: ["p001"]}});
  const pod = (name: string) => ({id: `pod:ks/${name}`, kind: "Pod", label: `Pod ks/${name}`, uid: name, node: "cp"});
  const row = (start: string, chain: number[]) =>
    ({start, models: ["vulnerable-v1"], admin: true, admin_depth: 2, admin_chain: chain, reached_states: 3, chain_only_paths: [], complete: true});
  const mk = (extra: string[]) => parseChains({
    complete: true, incomplete_reasons: [],
    states: [{id: "admin", kind: "Admin", label: "a", uid: null}, {id: "noderoot:cp", kind: "NodeRoot", label: "n", uid: "n"},
      pod("agent"), pod("etcd"), pod("a1"), pod("a2"), ...extra.map(pod)],
    edges: [
      rel("pod:ks/agent", "admin", "builtin:KubeSeek-014"),
      {from: "noderoot:cp", to: "pod:ks/agent", via: {kind: "NODE_CONTAINS"}},
      rel("pod:ks/etcd", "admin", "builtin:KubeSeek-014"),
      rel("pod:ks/a1", "noderoot:cp", "builtin:KubeSeek-064"),
      rel("pod:ks/a2", "noderoot:cp", "builtin:KubeSeek-064"),
      ...extra.map(n => rel(`pod:ks/${n}`, "noderoot:cp", "builtin:KubeSeek-064")),
    ],
    reach: [row("pod:ks/agent", [0]), row("pod:ks/etcd", [2]), row("pod:ks/a1", [3, 1, 0]), row("pod:ks/a2", [4, 1, 0]),
      ...extra.map((n, i) => row(`pod:ks/${n}`, [5 + i, 1, 0]))],
  })!;
  const ids = (m: ReturnType<typeof adminMap>) => m.columns.map(c => c.map(n => n.id));
  const two = adminMap(mk([]), "vulnerable-v1");
  assert.deepEqual(ids(two), [["pod:ks/a1", "pod:ks/a2"], ["noderoot:cp"], ["pod:ks/agent", "pod:ks/etcd"], ["admin"]]);
  // the shared last step is one arrow, carried by every start that takes it
  const last = two.edges.find(e => e.from === "pod:ks/agent")!;
  assert.deepEqual(last.starts.sort(), ["pod:ks/a1", "pod:ks/a2", "pod:ks/agent"]);
  assert.equal(two.edges.length, 5);
  assert.deepEqual(two.through.get("noderoot:cp"), ["pod:ks/a1", "pod:ks/a2"]);
  assert.equal(two.through.get("admin")!.length, 4);
  // a start inside another chain is a start and a step at once
  assert.equal(two.columns[2][0].start, true);
  // three starts on the very same route are one box
  const three = adminMap(mk(["a3"]), "vulnerable-v1");
  assert.equal(three.columns[0].length, 1);
  assert.deepEqual(three.columns[0][0].members, ["pod:ks/a1", "pod:ks/a2", "pod:ks/a3"]);
  assert.equal(three.edges.filter(e => e.to === "noderoot:cp").length, 1);
  // a model with no admin chain draws nothing
  assert.deepEqual(adminMap(mk([]), "general-v1").columns, []);
});

test("evaluation time: the server's order time, else as an older server's list went", () => {
  const imported = {created_at: "2026-12-16T09:00:00Z", finished_at: "2026-12-16T09:00:05Z", collected_at: "2026-12-10T01:00:00Z", evaluated_at: "2026-12-10T01:00:00Z"};
  assert.equal(evaluatedAt(imported), Date.parse("2026-12-10T01:00:00Z"));
  // without the field: when it finished, else was collected, else was asked for
  assert.equal(evaluationTime({...imported, evaluated_at: undefined}), "2026-12-16T09:00:05Z");
  assert.equal(evaluationTime({created_at: "2026-12-16T09:00:00Z", finished_at: null, collected_at: ""}), "2026-12-16T09:00:00Z");
  // a week back from the import, the six-day-old scan is in and the earlier one is out
  const now = Date.parse("2026-12-16T10:00:00Z");
  const old = {...imported, evaluated_at: "2026-12-01T00:00:00Z"};
  assert.deepEqual(withinPeriod([imported, old], "7d", now), [imported]);
});