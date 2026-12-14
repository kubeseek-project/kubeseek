# recommend/ — 조치 우선순위 추천

Go 모듈 `github.com/kubeseek-project/kubeseek/recommend`. 보고서(`kubeseek.scenario-report.v1`)의 T 경로 `witness_coverage.fix_points`와 그 보고서의 snapshot·supplement로 조치 후보를 만들고, **T 경로마다** 그 경로의 후보를 기준별로 순위 매겨(그 경로의 조치 우선순위) `action-recommendations.json`을 쓴다. 기본 기준은 네 가지(위험도 우선, 서비스 영향 최소, 차단 효과 최대, 조치 용이성 우선)이고, 사용자가 기준 파일로 새 기준을 더할 수 있다. 사용자가 기준 하나를 고르면(`--select`) 경로마다 그 기준으로 조치 대상을 추천한다. 모든 후보를 한꺼번에 정렬한 클러스터 전체 순위는 내지 않는다.

```
action-recommendation --report report.json --snapshot snapshot.json [--supplement supplement.json] \
    [--impact impact.yaml] [--procedures procedures.yaml] [--likelihood likelihood.yaml] [--setting-impact setting-impact.yaml] [--criteria criteria.json] \
    [--select CRITERION] --out action-recommendations.json
```

| 패키지 | 내용 |
| --- | --- |
| `adapter/` | 보고서 → T 경로와 고칠 지점. `contracts/wire`로 읽는다. 엔진 패키지는 import하지 않는다 |
| `cluster/` | snapshot 색인: 바인딩 subject, 역할 참조, SA → Pod → 소유 워크로드, Service selector, 노드 인프라 Pod 판별(`infra.go`) |
| `candidate/` | 대안 × 변형(바인딩 제거, 규칙 축소) 후보와 경로별 기록, 한계 |
| `criteria/` | 기준 등록 목록(`registry.go`의 `Builtins`), 네 기본 기준의 지표와 UNKNOWN 이유, 지표 목록(catalog) |
| `custom/` | 기준 파일(사용자 선언 기준): 검증, 순서형·가중형 계산 |
| `rank/` | 사전식 순위, 동순위, selection_reason |
| `setting/` | 후보가 없애는 설정(RBAC 규칙, 호스트 접근 설정, kubelet 설정, 토큰의 권한)의 영향 분류와 범위 |
| `likelihood/` | 경로별 가능성: 증인의 시작 위치·단계 수·가정 수로 가장 쉬운 증인을 골라 점수(3~9). 경로 위험도 = 영향 × 가능성 |
| `policy/` | `impact.yaml`(시나리오 영향 등급표, 정의 해시 고정), `likelihood.yaml`(경로 가능성표), `setting-impact.yaml`(설정 → 영향 분류 대응표, 위험도 기준의 1·2순위), `procedures.yaml`(절차표). 모두 embed. 표의 `status`가 `APPROVED`일 때만 점수에 쓴다 |
| `examples/` | 기준 파일 예시 |
| `cmd/action-recommendation/` | 실행 파일 |

- 보고서의 `snapshot_sha256`·`supplement_sha256`가 넘겨받은 파일과 다르면 실행을 거부한다(종료 코드 2). 기준 파일이 잘못됐거나 `--select`가 없는 기준이어도 종료 코드 2다. `--check-criteria FILE [--select ID]`는 기준 파일만 검사하고 끝난다(scan이 수집 전에 쓴다).
- 출력 계약은 [`contracts/report/action-recommendations-v1.json`](../contracts/report/action-recommendations-v1.json)(JSON Schema 2020-12)이다. CLI는 쓰기 전에 출력을 이 스키마로 검사하고, 스키마로 적을 수 없는 키 참조(경로 순위·제외·UNKNOWN의 키가 그 경로의 후보를 겹침 없이 빠짐없이 나누는지, `top_candidates`가 첫 층인지, 경로 결과가 기준 목록 `criteria[]`와 같은 기준을 같은 순서로 갖는지, `selected_criterion`이 그 목록에 있는지)도 `CheckReferences`로 검사한다. 어긋나면 파일을 쓰지 않고 종료 코드 1로 끝난다.
- `kubeseek scan`이 보고서 뒤에 이 도구를 실행하고, 서버는 평가마다 실행해 대시보드가 결과를 보인다.
- 조치 종류: RBAC_GRANT(바인딩 제거, 규칙 축소), WORKLOAD_SECURITY(워크로드 호스트 접근 설정 제거), NODE_SETTING(kubelet `staticPodPath` 비우기), TOKEN_EXPOSURE(Pod 템플릿이나 ServiceAccount에서 토큰 자동 마운트 끄기). PSA·네트워크 조치는 엔진이 그 고칠 지점을 내게 되면 family와 절차를 더한다. 그때까지 그 종류만 있는 경로는 `summary.t_paths_with_unsupported_points_only`에 적는다.
- 고칠 지점은 `contracts/report/fix-points-v1.json`으로 검사한 뒤 읽는다. 엔진이 최소 차단으로 고르지 않은 지점도 후보가 되고, 경로 기록의 `covers`는 그 지점 혼자 덮는 증인 수다. 계약 이전 보고서(`cut_points` 없음)도 읽는다.

## 기준 추가 (포트)

기본 네 기준은 늘 계산한다. 새 기준은 두 가지 방법으로 더한다.

- **기준 파일 (코드 수정 없음).** `--criteria`로 [`contracts/report/recommend-criteria-v1.json`](../contracts/report/recommend-criteria-v1.json) 형식의 파일을 넘긴다. 예시는 [examples/criteria.example.json](examples/criteria.example.json)이다. 파일의 기준은 출력의 기준 목록 `criteria[]`에 기본 기준 뒤로 붙고, 경로별 순위(`path_results[].criteria[]`)에도 같은 순서로 들어간다. `--select`로 고를 수도 있다.
- **기본 기준 등록 (코드).** 스냅샷에서 새 사실을 계산해야 하는 기준은 `criteria/registry.go`의 `Builtins`에 `Provider`를 하나 더한다. 경로별 순위·동순위·선정 이유·출력은 그대로 붙고, `Exposed`에 적은 지표는 지표 목록에 올라 기준 파일에서도 쓸 수 있다.

### 기준 파일

```json
{"format": "kubeseek.recommend.criteria.v1", "criteria": [
 {"id": "least-change", "kind": "lexicographic", "name": "최소 변경",
  "metrics": [{"metric": "ease.resources"}, {"metric": "ease.steps"}, {"metric": "service.workloads"}]},
 {"id": "balanced", "kind": "weighted", "name": "균형",
  "weights": {"RISK": 25, "BLOCKING_EFFECT": 25, "least-change": 40, "PREFERENCE": 10},
  "action_scores": {"rbac.binding.remove": 70}, "excluded": ["networkpolicy.create"]}
]}
```

- **순서형(`lexicographic`):** 지표 목록에서 지표를 골라 순서대로 비교한다. `direction`(`higher`/`lower`)을 빼면 지표 목록의 방향을 쓴다. 지표가 하나라도 없는 후보는 그 지표를 낸 기본 기준의 이유로 UNKNOWN이다. 결과 모양은 기본 기준과 같고, 쓴 지표의 기본 기준 한계를 함께 붙인다.
- **가중형(`weighted`):** 다른 기준(기본 기준, 같은 파일의 순서형 기준)의 순위 층 점수와 family 선호 점수(`PREFERENCE`)의 가중 평균이다. 순위 층 점수는 그 경로의 순위에서 1층 1점, 마지막 층 0점이다. 순위를 못 낸 기준은 0점이고 `missing_criteria`에 적는다. 가중치를 준 기준이 모두 순위를 못 내고 선호 점수도 없으면 UNKNOWN이다. 후보별 점수와 구성은 `candidate_scores`에 있다.
- **후보 지표:** 기본 기준의 후보별 값은 `candidates[].metrics`에 기준 ID별로 있다.
- **노드 인프라 시작:** 경로마다 `start_scope`(`node_infrastructure`|`workload`)와 `summary.node_infrastructure_paths`. 점수는 그대로이고, 화면이 기본 보기에서 나눌 때 쓴다(`startscope.go`).
- **지표 목록:** 출력의 `metric_catalog`. 지금은 `risk.*`(setting_score, scope, max_impact가 위험도 기준의 순위 지표. max_score(경로 위험도 = 영향 × 가능성), paths_at_max, max_score_touched, graded_paths는 참고용. 설정 등급은 policy/setting-impact.yaml), `service.*`(services, workloads, subjects, removed_verbs, restarted_pods, pods, removed_settings, service_accounts), `blocking.*`(cut_paths, path_share, touched_paths), `ease.*`(grade, resources, steps, changes)다.
- **공통:** `excluded`는 추천하지 않을 family다(전부 제외 불가). family는 `rbac.binding.remove`, `rbac.rule.narrow`, `workload.security`, `node.setting`, `admission.psa`, `serviceaccount.automount`, `networkpolicy.create`, `cloud.iam_trust`, `cloud.pod_identity`이고, `admission.psa`와 `networkpolicy.create`는 엔진이 그 고칠 지점을 내야 후보가 나온다. `id`는 영문·숫자·`.`·`_`·`-` 100자 이내이고 기본 기준 ID·`PREFERENCE`와 겹칠 수 없다. `name`은 40자, `description`은 300자 이내다. `deleted: true`인 기록은 건너뛰고, 서버가 붙이는 `created_by`·`created_at`·`updated_by`·`updated_at`은 무시한다.
- 기준 파일 해시는 출력의 `policy.criteria_sha256`이다.
