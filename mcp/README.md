# kubeseek-mcp — KubeSeek MCP 서버와 SIEM 룰 엔진

시나리오 엔진의 공격 경로를 Kubernetes 감사 로그용 Sigma 룰로 바꾸고, Splunk SPL·Elastic ES|QL/Lucene·Microsoft Sentinel KQL로 컴파일합니다. 감사 로그가 보지 못하는 단계(토큰 파일 읽기, 호스트 마운트 접근, nsenter 탈출, kubelet API, 런타임 소켓 …)는 **런타임 텔레메트리 룰**(Falco 필드 기반 Sigma → Falco 룰·Tetragon TracingPolicy·SIEM 쿼리)로 덮습니다. MCP 서버(stdio·Streamable HTTP)와 같은 기능을 하는 CLI를 함께 제공합니다.

- 입력 1: KubeSeek에 내장된 시나리오 정의(`scenarios/definitions/KubeSeek-*.yaml`, `github.com/kubeseek-project/kubeseek/scenarios` 모듈이 embed). `--definitions DIR`로 다른 디렉터리를 읽을 수 있습니다.
- 입력 2 (선택): 엔진 리포트 `kubeseek.scenario-report.v1` JSON (`kubeseek scan`·`scenario-engine`이 쓴 것)
- 출력: Sigma YAML(단계별 + 경로 전체 상관 룰), lineage manifest, SIEM 쿼리, **바로 import 가능한 SIEM 패키지**, coverage gap, 감사 정책, **Falco 룰 파일·Tetragon TracingPolicy**
- 검증: **공격 재현(replay) 점수표**(변형별 탐지율, 하루 오탐 수, 시퀀스 탐지, 자동 튜닝 패치)와 **detection-as-code 검사**(전 경로 빌드, 회귀 diff, 실제 Elasticsearch에서 ES|QL 차등 시험)

## 구조

엔진 모듈(`github.com/kubeseek-project/kubeseek/engine`)과 분리된 Go 모듈(`github.com/kubeseek-project/kubeseek/mcp`)입니다. 엔진 코드를 import하지 않고 엔진의 산출물(정의 YAML, 리포트 JSON)만 읽습니다. 의존성은 내장 정의를 주는 `github.com/kubeseek-project/kubeseek/scenarios`와 공식 MCP SDK(`github.com/modelcontextprotocol/go-sdk`)뿐입니다.

```text
mcp/
├─ cmd/kubeseek-mcp/          # CLI + `mcp serve`
└─ internal/
   ├─ mcp/                     # MCP 서버(공식 go-sdk, stdio/HTTP), 도구(결과 조회 6~8개, SIEM 룰 15개), 리소스, 프롬프트, 샌드박스, build/diff
   ├─ esqlcheck/               # 실제 Elasticsearch에서 ES|QL 결과를 기준 평가기와 비교
   ├─ yamlx/                   # 안전한 YAML 서브셋 파서·출력기 (별칭·태그 거부)
   ├─ version/                 # 생성기 버전 (-ldflags로 주입)
   └─ siem/
      ├─ definition/           # 엔진 정의·리포트 어댑터 (리포트는 정의 바인딩대로 읽음)
      ├─ sigma/                # Sigma 룰 모델
      ├─ diag/                 # 진단 코드
      ├─ config/               # 워크스페이스 설정 (.kubeseek/siem.yaml)
      ├─ chain/                # 감사+런타임 워크로드 체인 상관 룰
      ├─ deploy/               # SIEM 패키지 (Splunk·Elastic·Sentinel)
      ├─ catalog/              # 액션 보강 카탈로그 (k8s_audit.yaml)
      ├─ ir/                   # Detection IR 추출
      ├─ generate/             # 결정론적 Sigma 초안, 룰 번들
      ├─ tune/                 # Tuning Patch
      ├─ validate/             # 검증 규칙 (E-/W- 코드)
      ├─ eval/                 # 기준 평가기 (fixture 시험)
      ├─ replay/               # 공격 재현: 클라이언트 행위 모델, 정상 클러스터 하루, 점수·튜닝 제안
      ├─ runtime/              # 런타임 텔레메트리: 카탈로그(catalog.yaml), 단계 커버리지, Falco·Tetragon 생성, 런타임 replay
      ├─ compile/              # SPL, ES|QL, Lucene, KQL, Falco 조건
      ├─ profiles/             # SIEM 필드 프로필
      ├─ policy/               # 감사 정책 생성
      ├─ fields/               # 허용 필드 화이트리스트 (감사 필드 + Falco 런타임 필드, 텔레메트리 구분)
      └─ fixtures/data/        # 액션별 positive/negative 감사 이벤트
```

## 룰이 만들어지는 방식

1. 경로의 각 step이 쓰는 엔진 액션의 `requests.selected`에서 `verb`, `resource`, `subresource`를 그대로 가져옵니다.
2. 값이 `$bindings.proposal.resource` 같은 변수면 카탈로그의 `defaults`로 채웁니다. 기본값이 없으면 UNMAPPED gap으로 남깁니다.
3. `operation`만 있는 비 API 행위(`read`, `authenticate`, `EXPORT_DATA`, `connect` …)는 감사 로그에 남지 않으므로 coverage gap으로 돌립니다. 예외는 `IMPERSONATE_REQUEST`로, `impersonatedUser.username` 존재 여부로 탐지합니다.
4. `bind`, `escalate` 요청은 RBAC 권한 검사용이라 감사 로그 verb가 아닙니다. `selected` 요청만 씁니다.
5. 리포트를 주면 경로 판정(TRUE/FALSE/UNKNOWN)으로 level 상한을 정합니다(TRUE→high, UNKNOWN·판정 없음→medium, FALSE→low). 리포트의 `scenario_file_sha256`이 읽은 정의 파일과 다르면 그 시나리오의 리포트를 쓰지 않고 오류(`E-REPORT`)·`report_mismatch`로 알립니다.
6. 리포트의 witness 후보는 정의의 바인딩대로 읽습니다. 요청 필드 `$bindings.<binding>.<path>`를 그 step의 `choices["<step>.<binding>"]`에서 풀어, 엔진이 실제로 고른 resource·verb·namespace·이름이 카탈로그 기본값보다 우선합니다(예: `create_workload`가 7종 워크로드 대신 바인딩된 `deployments`만 봄). 이름은 클러스터에서 관측된 객체(uid 있음)일 때만 씁니다. 엔진이 새로 지을 이름은 룰 범위에 넣지 않습니다. 주체는 시작 신원(`entry`)과 `type: Identity` 입력에서, 범위 namespace는 시작 namespace와 바인딩된 요청에서 가져옵니다. 값(Secret data, 토큰)은 읽지 않습니다.
7. 정의가 subresource를 비워 두면 `objectRef.subresource|exists: false`를 붙입니다. 이게 없으면 "Pod 생성" 룰이 스케줄러의 `pods/binding`(하루 수십~수백 건), `pods/eviction`, `pods/status`에도 울립니다(replay가 찾은 버그).
8. 새 객체를 만드는 `create` 단계에는 `verb: patch` + `responseStatus.code: 201` 선택을 OR로 붙입니다. `kubectl apply --server-side`로 만든 객체는 감사 로그에 patch로 남기 때문입니다.
9. 룰 ID는 `uuid5(ns, "detection|<scenario>|<path>|<signal_ids>")`라 생성기를 올려도 바뀌지 않습니다. 같은 입력이면 출력이 바이트 단위로 같습니다.

## 경로 전체 상관 룰 (`grouping: sequence`)

단계별 룰은 노이즈가 많습니다. `sequence`는 단계별 룰에 더해 Sigma v2 `temporal_ordered` correlation 룰을 만듭니다. **같은 주체가 경로의 단계를 순서대로, timespan(기본 30m) 안에 수행할 때만** 울립니다.

- 그룹 키는 `user.username`입니다. 감사 로그에서 impersonation 요청은 원래 사용자로 남으므로 KubeSeek-006 같은 경로는 한 주체로 묶입니다.
- 토큰 탈취처럼 중간에 신원이 바뀌는 단계(`use_token_for_api`, `issue_client_certificate`, `relocate_victim_pod` — 카탈로그 `identity_changing_actions`)에서 경로를 끊습니다. 같은 신원 구간에 관측 가능한 단계가 2개 이상일 때만 상관 룰을 만들고, 못 만든 이유는 번들 `notes`에 남깁니다.
- SPL, ES|QL, KQL로 컴파일합니다. 단계마다 첫 발생 시각을 구한 뒤 순서와 기간을 검사합니다. 한 이벤트가 여러 단계를 만족할 수 있습니다(가장된 exec). Lucene은 순서를 표현할 수 없어 제외합니다.
- `kubeseek_test_sigma_rule`은 단계 fixture로 시퀀스 시험을 자동으로 만듭니다: 순서대로(일치), 역순, 다른 주체, timespan 초과(불일치).

## 공격 재현 검증 (`kubeseek_replay_attack`, `replay`)

룰을 fixture 몇 개가 아니라 **공격자가 실제로 남기는 감사 이벤트**로 채점합니다.

1. **공격 이벤트 합성.** 경로의 각 step이 선언한 요청(정의, 리포트 바인딩, 카탈로그 기본값 순)을 클라이언트 행위 모델로 이벤트로 바꿉니다. 이 모델은 카탈로그와 **독립적**이라, 카탈로그가 클라이언트 동작을 잘못 알면 점수에서 드러납니다.
   - exec/attach/portforward: WebSocket(`get`, 101)과 SPDY(`create`, 101)
   - get → list·watch 변형, create → server-side apply(`patch`, 201), patch ↔ update, delete → deletecollection
   - 특권 워크로드: privileged 컨테이너, hostPID, hostNetwork, hostPath, **privileged initContainer**, Deployment 템플릿(대체 기법)
   - 가장(impersonation) 이후 요청에는 `impersonatedUser`를 붙이고, 신원이 바뀌는 단계 뒤에는 주체를 바꿉니다. 노드 신원 단계는 Node authorizer가 허용하는 get만 만듭니다.
   - 거부된 시도(403)는 탐지 대상이 아니라 정보용 probe로 따로 셉니다.
2. **정상 하루와 섞기.** kubelet 토큰·Secret 마운트, 리더 선출, 컨트롤러, 스케줄러 binding, cert-manager, external-secrets, Argo CD, Prometheus(노드 프록시 메트릭 포함), CI 배포, 엔지니어 조회 등 약 1,800건의 결정론적 하루를 만듭니다. 엔지니어의 kubectl exec, 노드 디버그 파드처럼 **같은 기법의 정당한 사용(lookalike)**은 따로 셉니다. `baseline_path`로 실제 감사 로그 export(NDJSON, Elastic `kubernetes.audit` 래핑 허용)를 더할 수 있습니다.
3. **채점.** step·변형별 탐지 여부, 룰별 TP/누락/오탐(잡음·lookalike·실제 baseline), 시퀀스 룰의 체인별 탐지와 정상 데이터 위 오탐, 첫 탐지 step과 탐지까지 걸린 시간, A~F 등급을 냅니다.
4. **튜닝 제안.** 오탐을 내는 `user.username`에 대해 정확한 이름·`system:serviceaccount:<ns>:`·`system:node:` 접두어 필터를 찾아 **공격·probe·lookalike 이벤트를 하나도 잃지 않는 것만** `kubeseek.tuning-patch.v1`로 제안합니다. 공격자와 같은 신원 계층(같은 네임스페이스의 SA, 노드)은 필터하지 않습니다. 그런 룰은 `R-UNTUNABLE`로 알려 줍니다.
5. **표본 외 측정.** 튜닝은 정상 1일차에서 찾고, 점수는 독립적으로 뽑은 2일차에서 잽니다. 실제 baseline도 번갈아 반으로 나눕니다. 그래서 "튜닝 후 오탐 0"이 자기 데이터에 맞춘 결과가 아닙니다.

```bash
./kubeseek-mcp replay --scenario KubeSeek-006 --path p001 --apply-suggestions
```

## 런타임 텔레메트리 (`kubeseek_runtime_rules`, `runtime`, `build`)

감사 로그는 API 서버를 지나는 요청만 봅니다. 내장 정의에서 감사 로그가 못 보는 단계는 대부분 컨테이너·노드 안에서 일어납니다(SA 토큰 읽기, 탈취 토큰으로 API 접속, 호스트 파일 읽기, 익명 kubelet 실행, 데이터 반출, 채굴 …). 단계 수는 `build`의 `runtime/coverage.json`에 나옵니다. 이 단계들을 액션 이름으로 런타임 카탈로그(`internal/siem/runtime/catalog.yaml`)에 연결합니다.

- **Sigma 우선**: 기법마다 Sigma 룰 하나(`logsource: product linux, service falco, category file_access|process_creation|network_connection|syscall`). 필드는 Falco 필드 이름(`evt.type`, `fd.name`, `proc.name`, `fd.sip`, `container.image.repository` …)이고, 감사 룰과 런타임 룰은 서로의 필드를 쓰면 E-FLD-001로 막힙니다.
- **Falco 룰**: 조건을 Falco 문법으로 컴파일(`in (...)`, `startswith`, `glob`, `cidr`→`fd.snet`). 업스트림 매크로 없이 자체 완결이고, 조건에 쓴 모든 필드를 출력에 넣어 SIEM에서도 같은 값을 봅니다.
- **Tetragon TracingPolicy**: 룰에 필요한 커널 이벤트(파일 읽기·쓰기 경로, 연결 포트, ptrace·모듈 적재 syscall)를 켜는 관찰 전용 정책. 프로세스 실행은 기본 이벤트라 정책이 필요 없습니다.
- **SIEM 쿼리**: falcosidekick이 보낸 Falco 알림(`output_fields.*`)을 읽는 Splunk·ES|QL·KQL. 프로필 `splunk-falco`, `elastic-falcosidekick`, `sentinel-falco-custom`.
- **런타임 replay**: 기법별 실제 도구 변형(cat·python·head로 토큰 읽기, nsenter 긴 옵션, kubeletctl, 이름 바꾼 채굴기 …)과 정상 런타임 하루(컨트롤러의 토큰 읽기, 운영자의 API 호출, node-exporter, 모니터링 에이전트의 런타임 소켓 …)로 재현율·하루 오탐·lookalike를 냅니다. 튜닝은 day 0에서 (이미지, 프로세스) 쌍 필터를 제안하고 day 1에서 측정하며, 공격 변형이나 lookalike(같은 기법을 쓰는 정당한 사람·도구)는 절대 걸러내지 않습니다.
- **클라우드 자격 증명 엔드포인트**: 노드 IMDS(`169.254.169.254:80`, KubeSeek-074 `query_cloud_imds`)와 EKS Pod Identity Agent(`169.254.170.23:80`, KubeSeek-073 `obtain_cloud_pod_identity`)에 컨테이너 안의 손으로 치는 도구(curl, aws, python …)가 연결하는 것을 봅니다. 노드 에이전트(VPC CNI, EBS CSI 드라이버)는 자기 프로세스 이름으로 IMDS를 부르므로 걸리지 않고, Pod Identity를 쓰는 Python·Node SDK 앱의 자격 증명 갱신은 같은 연결이라 오탐으로 셉니다. 포트 80은 모든 HTTP 연결을 이벤트로 만들므로 Tetragon 연결 정책에는 넣지 않습니다(Falco는 정책 없이 connect를 봅니다).
- **일부러 남긴 미탐 변형**: 커스텀 경로에 투영한 토큰, 관리형 컨트롤 플레인의 공개 엔드포인트, 특이한 호스트 마운트 경로, python 소켓 스윕, 직접 넣은 바이너리로 부르는 IMDS·Pod Identity Agent. 점수표에 그대로 드러나도록 남겼습니다.
- `run_from_schedule`은 감사 로그에서 CronJob 컨트롤러의 Job 생성으로 보이므로 감사 카탈로그가 맡고(행위자는 컨트롤러, 신원 전환 단계), `run_static_pod`·`mutate_admission_request`·`connect_internal_service`·`reduce_service_availability`는 이유와 함께 사각지대로 남깁니다.

## 워크로드 체인: 감사 + 런타임 교차 상관 (`kubeseek_attack_chains`, `build`)

내장 경로 대부분은 감사 단계와 런타임 단계가 섞여 있습니다. 하나씩 보면 흔한 행위(Deployment 생성, 컨테이너 안의 `cat token`, Secret 조회)도 **같은 워크로드에서 순서대로** 일어나면 공격 경로 그대로입니다. 이를 하나의 Sigma 상관 룰로 묶습니다.

```text
create_workload (audit)  →  read_provided_token (Falco)  →  use_token_for_api (Falco)  →  read_secret (audit, 그 Pod의 토큰)
```

- **조인 키 = 워크로드 엔티티** `<namespace>/<workload>`. 이벤트 종류마다 이렇게 얻습니다(`internal/siem/fields/entity.go`).
  - `kubeseek.workload.objectref`: Pod·워크로드 객체를 만들거나 patch·exec하는 감사 요청. `objectRef.namespace` / `objectRef.name`
  - `kubeseek.workload.token`: Pod에 바인딩된 SA 토큰으로 보낸 감사 요청. API 서버가 `user.extra["authentication.kubernetes.io/pod-name"]`에 Pod 이름을 남깁니다. 네임스페이스는 `system:serviceaccount:<ns>:<sa>`에서 가져옵니다.
  - `kubeseek.workload.runtime`: Falco 알림. `k8s.ns.name` / `k8s.pod.name`(모든 KubeSeek Falco 룰이 출력에 넣음)
  - workload(): 생성 접미사를 지웁니다. `checkout-6c9f7d8b5-x2kq4`·`checkout`은 모두 `checkout`이 되고, `etl-x2kq4`는 `etl`, `nightly-29481120-x2kq4`는 `nightly`, `db-0`은 `db`가 됩니다. 쿠버네티스 생성 문자 집합(모음·0·1·3 없음)만 지우므로 `kube-proxy`는 그대로 남습니다.
- **한 이벤트가 여러 단계에 맞을 때**: 각 단계는 그 단계의 키로 셉니다. 탈취한 토큰으로 DaemonSet을 만드는 요청은 첫 단계 "SA가 붙은 컨트롤러 생성"에도 맞지만, 그 단계로는 `objectref` 키(새 DaemonSet)에, 마지막 단계로는 `token` 키(토큰을 빼앗긴 워크로드)에 들어갑니다. 쿼리는 키 종류마다 값을 한 번 계산해 행으로 펼친 뒤(`MV_EXPAND`/`mvexpand`/`mv-expand`) 단계 조건과 "그 단계의 키 = 행의 키"를 함께 봅니다.
- **Sigma 표준 형태**: `correlation.type: temporal_ordered`, `group-by: [workload]`, `aliases.workload.<rule_id>: kubeseek.workload.*`(Sigma v2 correlation aliases). 검증기는 별칭이 엔티티 키인지, 그 키가 참조 룰의 텔레메트리와 맞는지 확인합니다(E-COR-005).
- **체인 분할 규칙**
  - 런타임 단계는 현재 워크로드 안에서 일어난 것으로 봅니다.
  - 워크로드를 만들거나 patch·exec하는 감사 단계가 워크로드 이름을 정합니다. 런타임 단계 전이면 마지막 것만 남깁니다.
  - `read_provided_token` 다음 `use_token_for_api`가 오면, 이후 감사 요청은 Pod 토큰으로 이어 붙입니다(token).
  - 그 토큰으로 새 워크로드를 만들면 체인을 끝냅니다(다음 런타임 단계는 새 Pod에서 일어나므로).
  - 레거시 Secret 토큰이나 TokenRequest 토큰에는 Pod 이름이 없어 이어 붙일 수 없습니다.
- **컴파일**: 감사 인덱스와 Falco 인덱스를 한 쿼리로 읽습니다. Splunk는 `(index=kube_audit …) OR (index=falco …)`, ES|QL은 `FROM logs-kubernetes.audit_logs-*, falco*`, Sentinel은 `union (AKSAudit), (Falco_CL)`입니다. 이벤트마다 처음 맞은 단계의 키로 `ks_entity`를 계산하고, 워크로드별 단계 첫 시각으로 순서와 timespan을 판정합니다.
- **체인 replay**
  - 경로의 감사 replay 체인(primary, 클라이언트 변형마다)이 각각 독립 네임스페이스의 인스턴스가 됩니다.
  - 인스턴스마다 감사 이벤트(Deployment면 Pod 이름에 해시·랜덤 접미사, 토큰 요청에는 `user.extra` Pod 이름)와 Falco 이벤트를 같은 워크로드로 만듭니다.
  - 디코이: 첫 단계만 워크로드 A, 나머지는 같은 네임스페이스의 워크로드 B에서 일어나게 합니다. 디코이에서 체인이 울리면 조인이 깨진 것이라 **빌드 게이트**에서 실패합니다.
  - 기존 감사·런타임 말뭉치와 섞어 평가하므로, 재생한 체인 밖에서 울린 알림도 셉니다.
- **CI 검증**: esql-check가 체인 이벤트를 `kubeseek-ci-chain-audit`·`kubeseek-ci-chain-falco`에 넣고, 네 인덱스를 함께 읽는 ES|QL 체인 쿼리 결과(`ks_entity`)를 기준 평가기(`chain.Evaluate`)와 비교합니다.

## Detection-as-code 검사 (`build`, `diff`, `esql-check`)

CI는 `go build`, `go vet`, 단위 시험만 자동으로 돌립니다. 단위 시험에는 내장 정의 전체의 IR·초안·검증·replay(`TestEngineDefinitions`)와 stdio MCP 클라이언트 시험이 들어 있습니다. 아래 검사는 실제 Elasticsearch나 Falco가 필요해 직접 실행합니다. `build`를 먼저 돌리면 나머지가 그 산출물을 씁니다.

| 검사 | 명령 | 하는 일 |
| --- | --- | --- |
| 전 경로 빌드 | `make build-mcp` 후 `bin/kubeseek-mcp build --out detections --date YYYY-MM-DD --fail-on-high` | 모든 경로를 초안(sequence) → replay → 튜닝 → 검증 → 컴파일 → 패키지. 무효 룰·high finding이면 실패 |
| ES\|QL 차등 시험 | `bin/kubeseek-mcp esql-check --dir detections --es http://localhost:9200 --out detections/esql-check.json` | Elasticsearch(보안을 끈 단일 노드)에 replay 말뭉치를 넣고, 모든 ES\|QL 쿼리 결과가 기준 평가기와 같은지 비교. 런타임 룰은 falcosidekick 모양 문서(`kubeseek-ci-falco`)로, 워크로드 체인은 감사·Falco·체인 인덱스 네 개를 함께 읽는 쿼리로 확인 |
| Falco 검증 | `falco -V detections/runtime/falco/kubeseek_rules.yaml` | 생성된 Falco 룰 파일을 실제 Falco 바이너리로 검증 |
| 회귀 비교 | `bin/kubeseek-mcp diff --old BASE/manifest.json --new detections/manifest.json --out detections/scorecard-diff.md` | 기준 브랜치에서 같은 `build`를 한 결과(`BASE`)와 비교해 룰 추가·삭제·변경과 경로별 회귀(재현율 하락, 등급 하락, high finding 증가)를 점수표로 |

`build --out detections`가 만드는 것:

```text
detections/
├─ manifest.json            # kubeseek.build-manifest.v1: 정의 해시, 경로별 점수, 룰 sha, 게이트 결과 (diff 입력)
├─ scorecard.md             # MR용 요약
├─ rules/<시나리오>/<경로>/  # bundle.json, <rule_id>.yml, queries.json
├─ replay/<시나리오>/<경로>.json
├─ dist/{splunk,elastic,sentinel}/  # 같은 쿼리는 한 번만 배포 (경로 간 중복 제거)
├─ corpus/{attack,benign}.ndjson    # 정답 라벨이 붙은 감사 이벤트
├─ esql/cases.json          # CI 인덱스 대상 ES|QL과 기대 auditID/그룹 (런타임 포함)
└─ runtime/
   ├─ falco/kubeseek_rules.yaml     # falco_rules.yaml 옆에 넣는 룰 파일
   ├─ tetragon/*.yaml               # TracingPolicy
   ├─ sigma/<rule_id>.yml
   ├─ rules.json, coverage.json     # 룰·점수·튜닝, 경로 단계별 audit/runtime/blind
   └─ corpus/{attack,benign}.ndjson
└─ chains/
   ├─ sigma/<rule_id>.yml           # 워크로드 체인 (aliases로 감사·런타임 룰 연결)
   ├─ chains.json                   # 체인 단계·키, 인스턴스, recall, 디코이, 체인 밖 알림
   └─ corpus/{audit,runtime}/attack.ndjson  # 재현한 체인 이벤트
```

게이트: `--fail-on-high`(주 경로 미탐, 룰 없는 관측 가능 step), `--min-recall 0.8`, `--max-noise 50`(튜닝 후 하루 오탐). 무효 체인 룰과 디코이에서 울린 체인은 항상 실패입니다. 다중값 필드(`user.groups`, `sourceIPs`, `requestObject…[]`)는 ES|QL 비교 연산자가 null을 돌려주므로 `MV_CONCAT`+`LIKE`(문자열), `MV_MAX/MV_MIN`(불리언)으로 "원소 중 하나" 의미를 맞추고, esql-check가 실제 결과로 확인합니다.

## SIEM 패키지

`kubeseek_package_rules`(또는 export)는 검증된 룰을 각 SIEM이 그대로 import하는 파일로 만듭니다. **모두 비활성 상태로 나가므로** 검토 후 켜야 합니다.

| SIEM | 파일 | 내용 |
| --- | --- | --- |
| Splunk | `splunk/savedsearches.conf` | cron, 조회 기간(주기 + 5분 지연 + 상관 timespan), alert.severity, 주체별 suppression, `disabled = 1` |
| Elastic | `elastic/kubeseek-detection-rules.ndjson` | ES|QL 탐지 룰, risk_score·severity, ATT&CK threat(전술·기법·하위기법), 비집계 쿼리에 `METADATA _id, _index, _version`, `enabled: false` |
| Sentinel | `sentinel/kubeseek-analytics-rules.yaml` | Scheduled 분석 룰, queryFrequency/Period, tactics·relevantTechniques·subTechniques, Account 엔터티 매핑, `enabled: false` |

## 워크스페이스 설정 (`.kubeseek/siem.yaml`, 선택)

```yaml
format: kubeseek.siem-config.v1
defaults:
  targets: [splunk, elastic, sentinel]
  grouping: sequence
  elastic_language: esql
profiles:
  sentinel: aks-resource-specific
sources:
  splunk:
    index: k8s_audit
    sourcetype: 'kube:apiserver:audit'
schedule:
  interval: 10m
baseline_filters:            # 모든 초안에 자동 적용되는 조직 공통 예외
  - name: filter_kube_system
    field: user.username
    modifier: startswith
    values: ['system:serviceaccount:kube-system:']
    reason: 정상 컨트롤러
```

기준 필터가 리포트에 나온 공격 경로의 주체를 가리게 되면 그 필터는 적용하지 않고 번들 `baseline_filters`에 이유를 남깁니다.

## MCP 서버

### 쓰는 법 (권장)

`kubeseek` CLI가 등록과 실행을 맡습니다. 따로 띄워 둘 서버는 없습니다. 클라이언트가 켜질 때 `kubeseek mcp serve`를 자식 프로세스로 실행하고, 클라이언트를 끄면 같이 끝납니다.

```bash
kubeseek mcp install --client claude-code       # claude mcp add --scope user
kubeseek mcp install --client claude-desktop    # claude_desktop_config.json (이전 파일은 .bak)
kubeseek mcp install                            # 다른 클라이언트에 붙여 넣을 mcpServers 항목 출력
kubeseek mcp install --client claude-code --context prod --siem   # serve 플래그도 함께 등록
```

Claude Code에서는 플러그인으로도 씁니다. 저장소 루트가 플러그인 마켓플레이스이고 플러그인은 `plugins/kubeseek`에 있습니다(설정값과 스킬은 [plugins/kubeseek/README.md](../plugins/kubeseek/README.md)). 위의 `--client claude-code` 등록과 함께 쓰면 도구가 두 번 보이므로 하나만 남기세요.

```bash
claude plugin marketplace add kubeseek-project/kubeseek
claude plugin install kubeseek@kubeseek
```

`kubeseek mcp serve`가 데이터를 고르는 방식(`--source`):

| source | 읽는 곳 | 접근 |
| --- | --- | --- |
| `auto` (기본) | 서버가 있으면 `server`, 없으면 `local` | |
| `server` | `kubeseek install --dashboard`로 띄운 클러스터 안 KubeSeek 서버, 없으면 같은 클러스터를 스캔하는 이 컴퓨터의 대시보드(`kubeseek serve`)의 평가, 설정 점검, 위험 수용, 조치 진행 | 클러스터 안 서버는 내 kubeconfig·context로 127.0.0.1에 `kubectl port-forward`(끊기면 다시 엶). 이 컴퓨터의 대시보드는 `kubeseek serve`가 설정 폴더에 남긴 주소(`serve/<포트>.json`)에서 API 서버 주소가 같은 것을 찾음(클라이언트가 `kubeseek mcp serve`를 실행할 때). API는 GET만 |
| `local` | 이 컴퓨터의 `kubeseek scan` 결과 폴더(`--results`, 기본 `./kubeseek-results`) | `kubeseek` CLI 읽기 명령 |

도구는 묶음으로 켭니다. 기본은 결과 조회뿐이고, `--siem`이면 탐지 룰 도구도 켭니다. `kubeseek-mcp`를 직접 실행할 때는 `--tools results,siem`(기본 둘 다)과 `--server URL`(127.0.0.1의 http나 https만)로 같은 것을 고릅니다. `kubeseek mcp serve`의 port-forward도 `kubeseek dashboard`처럼 127.0.0.1에만 열리지만, 서버 API에는 아직 로그인이 없으므로 이 컴퓨터의 다른 사용자도 그 포트에 접속할 수 있습니다.

### kubeseek-mcp 직접 실행

저장소 루트에서 빌드합니다(루트 `go.work` 사용). 결과는 `bin/kubeseek-mcp`입니다. `build.ps1`은 `-Mcp`를 줘야 이것을 빌드합니다.

```bash
make build-mcp                       # 또는 Windows: .\build.ps1 -Mcp
bin/kubeseek-mcp mcp serve \
  --workspace ~/kubeseek-work \
  --report reports/latest.json      # 선택: 엔진 리포트 (workspace 기준 상대경로)

# 원격 클라이언트용 Streamable HTTP (상태 없는 JSON 모드, POST /mcp)
# 토큰은 환경변수(KUBESEEK_MCP_TOKEN)나 --token-file로 줍니다. --token 인자는 프로세스 목록에 보입니다.
export KUBESEEK_MCP_TOKEN="$(openssl rand -hex 24)"
bin/kubeseek-mcp mcp serve --transport http --listen 127.0.0.1:8765 --workspace ~/kubeseek-work

# 다른 호스트에서 접속할 때: TLS 인증서가 필요합니다
bin/kubeseek-mcp mcp serve --transport http --listen 0.0.0.0:8765 --allow-remote \
  --token-file /etc/kubeseek/mcp-token --tls-cert tls.crt --tls-key tls.key --workspace ~/kubeseek-work
```

프로토콜 처리는 공식 Go SDK(`modelcontextprotocol/go-sdk`)가 맡습니다. HTTP 규칙은 다음과 같습니다.

- 16자 이상 Bearer 토큰이 항상 필요합니다. loopback에서만 `--no-auth`로 끌 수 있습니다. 같은 호스트의 다른 사용자도 loopback에 접속할 수 있으므로 공유 호스트에서는 끄지 마세요.
- 기본적으로 loopback에만 붙습니다. 외부 바인딩은 `--allow-remote`와 TLS(`--tls-cert`/`--tls-key`, TLS 1.2 이상)가 있어야 합니다. TLS를 종료하는 프록시 뒤에서만 `--allow-plaintext`로 TLS 없이 띄웁니다.
- 브라우저 Origin은 loopback이나 `--allowed-origins`만 허용합니다(DNS rebinding 방지). 토큰은 상수 시간으로 비교합니다.
- 도구 호출은 한 번에 4개까지 실행합니다. 호출마다 10초 제한이 있고, 제한을 넘긴 작업도 실제로 끝날 때까지 자리를 차지합니다. 자리가 나지 않으면 `E-BUSY`를 돌려줍니다.
- 요청 본문은 8 MiB, 헤더는 64 KiB까지 받고, 읽기 30초·쓰기 60초·유휴 2분 제한이 있습니다.

Claude Desktop / Cursor 등록 예:

```json
{
  "mcpServers": {
    "kubeseek": {
      "command": "/path/to/kubeseek/bin/kubeseek-mcp",
      "args": ["mcp", "serve", "--workspace", "/path/to/kubeseek-work"]
    }
  }
}
```

### 스캔 결과 조회 (담당자용, `results` 묶음)

MCP는 판정하지 않습니다. 서버나 CLI가 낸 결과를 그대로 골라 보여 줍니다.

**서버에서 읽을 때(`--server`)** 는 서버 API를 GET으로만 읽고, 객체는 서버가 평가의 스냅숏에서 찾은 이름으로 보입니다. 끝난 평가의 문서는 최근 12개를 캐시합니다.

| 도구 | 하는 일 |
| --- | --- |
| `kubeseek_list_results` | 서버의 평가 목록(상태, 시각, 경로·점검 개수, 경고) |
| `kubeseek_scan_summary` | 평가 하나(기본: 최신 성공)의 경로를 위험도 순으로(시작·도달 객체 이름, 위험도, 심각도, 미확정 사유, 수용 여부). 노드 인프라에서만 시작하는 경로는 CLI처럼 빼고 개수만 알림(`include_infra`) |
| `kubeseek_explain_path` | 경로 하나: 연결 전부, 기댄 가정, 미확정 사유, 증인 보존 상태, 끊을 수 있는 지점, 수용 여부, 조치 추천(위험도·영향·가능성, 기준별 1순위와 순위 확실성, 후보의 설명·객체·설정·차단 요청·한계, 객체를 보는 kubectl 명령, 기록된 조치 진행) |
| `kubeseek_posture_checks` | 설정 점검 실패·판단 불가와 걸린 TRUE 경로, 점검 하나와 그 객체(관측값), ISMS-P·NIST 800-53 통제 결과(참고용) |
| `kubeseek_compare_results` | 두 평가 비교(기본: 최신과 그 직전): 새로 성립, 끊김, 유지, 판정 변화, 바뀐 객체, 점검 변화 |
| `kubeseek_list_assets` | 스냅숏 객체와 완전히 읽지 못한 종류, uid 하나와 그 객체가 실패한 점검 |
| `kubeseek_list_exceptions` | 서버에 기록된 위험 수용(대상, 조건, 사유, 상태, 만료) |
| `kubeseek_remediation_status` | 조치 진행 기록(OPEN, IN_PROGRESS, REPORTED_DONE). 완료 보고는 판정이 아님 |

**이 컴퓨터의 결과 폴더를 읽을 때** 는 `kubeseek scan`이 남긴 폴더(report.json, action-recommendations.json, checks.json, snapshot.json)를 `kubeseek` CLI의 읽기 명령(`report`, `checks`, `diff`, `assets`)으로 읽습니다. 그래서 CLI·대시보드와 같은 판정·순위·문구가 나옵니다. 결과 폴더는 `--workspace` 안에 있어야 합니다.

| 도구 | 하는 일 |
| --- | --- |
| `kubeseek_list_results` | workspace 안 결과 폴더(최신순)와 각 폴더에 조치 추천·설정 점검·스냅숏·위험 수용 파일이 있는지 |
| `kubeseek_scan_summary` | 성립·미확정·불성립 수, 성립 경로를 위험도 순으로(시작·도달·위험도), 설정 점검 요약, 조치 추천 상위. `format: table`이면 경로마다 한 줄(판정·심각도·위험도·효과·시작·도달·미확정 사유). 시나리오·네임스페이스·심각도·판정·검색어로 좁힘 |
| `kubeseek_explain_path` | 경로 하나: 성립 여부와 한 줄 설명, 경로(시작·경유·도달), 성립 근거(관측된 연결, 기댄 가정), 미확정이면 판단하지 못한 이유, 끊을 수 있는 지점(대안·RBAC 객체·설정·차단되는 요청), 조치 추천(위험도 = 영향 × 가능성, 기준별 1순위 후보와 위험한 이유, 공식 근거, 확인·수정 kubectl 명령). `format: json`은 `kubeseek.path-detail.v1` |
| `kubeseek_posture_checks` | 설정 점검(PSS, RBAC, 네트워크 등)의 실패·판단 불가 항목과 객체, 점검 하나 상세, ISMS-P·NIST 800-53 매핑(참고용) |
| `kubeseek_compare_results` | 두 결과 사이에 새로 성립·더는 성립 안 함·판정이 바뀐 경로 |
| `kubeseek_list_assets` | 스냅숏의 객체(종류·네임스페이스·이름·uid·라벨). 경로에 나온 uid를 이름으로 찾을 때 |

CLI는 `--kubeseek PATH`, 없으면 `kubeseek-mcp` 옆의 `kubeseek`, 없으면 PATH에서 찾습니다. 문구 언어는 `--lang ko|en`(도구 인자 `lang`이 우선). CLI는 셸 없이 `--flag=값` 형태로만 실행하고(값이 다른 플래그로 읽히지 않음), 모델이 준 값은 `-`로 시작하거나 제어 문자가 있으면 거부합니다. 실행은 9초, 출력은 1 MiB로 제한하며, 클러스터에 접속하거나 파일을 쓰지 않습니다.

### SIEM 룰 (`siem` 묶음)

| 도구 | 하는 일 |
| --- | --- |
| `kubeseek_list_scenarios` | 시나리오 목록, 관측 가능 액션 비율, (리포트 있으면) 경로 판정 |
| `kubeseek_get_scenario` | 경로·step·요청·관측성 (offset/limit 페이지) |
| `kubeseek_extract_detection_ir` | Detection IR, coverage gap, 필요한 감사 정책 |
| `kubeseek_draft_sigma_rule` | 결정론적 Sigma 초안 번들 + tuning hints |
| `kubeseek_apply_tuning_patch` | 허용 op만 있는 패치 적용 (필터, 범위, 문구, 태그, level) |
| `kubeseek_validate_sigma_rule` | 구조·서브셋·필드·level 상한·과장 문구·민감값·조건 약화 검증 |
| `kubeseek_test_sigma_rule` | 내장 fixture와 사용자 이벤트로 매칭 시험 |
| `kubeseek_compile_siem_query` | SPL / ES\|QL / Lucene / KQL |
| `kubeseek_generate_audit_policy` | `audit.k8s.io/v1` Policy (Secret은 항상 Metadata) |
| `kubeseek_coverage_report` | 내장 시나리오 전체의 탐지 커버리지: 룰 있는 경로, 상관 룰 가능 경로, 사각지대 액션과 필요한 텔레메트리, (리포트 있으면) 룰이 없는 TRUE 경로 |
| `kubeseek_package_rules` | Splunk·Elastic·Sentinel import 파일 |
| `kubeseek_export_rule_bundle` | workspace에 룰·lineage·쿼리·패키지·gap·정책 파일 저장 (유일한 쓰기 도구) |
| `kubeseek_replay_attack` | 공격 재현 점수표: 변형별 탐지, 시퀀스 탐지, 하루 오탐, findings, 공격을 잃지 않는 튜닝 패치 |
| `kubeseek_runtime_rules` | 경로·시나리오·전체의 단계를 audit/runtime/blind로 나누고, 런타임 Sigma·Falco 룰·Tetragon 정책·SIEM 쿼리와 런타임 replay 점수 반환 |
| `kubeseek_attack_chains` | 시나리오·경로의 감사 단계와 런타임 단계를 워크로드 단위 체인으로 묶은 Sigma 상관 룰, 감사+Falco 교차 쿼리(SPL·ES\|QL·KQL), 체인 replay(변형별 인스턴스, 디코이) 결과 반환 |

리소스: `kubeseek://coverage`, `kubeseek://scenarios`, `kubeseek://scenarios/{id}`, `kubeseek://scenarios/{id}/paths/{path}/ir`, `kubeseek://catalog/kubernetes_audit`, `kubeseek://fields/kubernetes_audit`, `kubeseek://profiles/{siem}/{profile}`
프롬프트: `generate_siem_rules`, `review_detection_coverage`

보안: 리포트·출력 경로는 `--workspace` 안에서만 열립니다(`os.Root`, 심볼릭 링크 탈출 차단). 정의 디렉터리와 `kubeseek` CLI 위치는 운영자만 지정합니다. 외부 프로세스는 스캔 결과 조회 도구가 실행하는 `kubeseek` CLI 읽기 명령뿐이고, 호출당 10초로 제한하며, stderr에 입력 해시만 남깁니다.

## CLI (CI용)

정의는 기본으로 내장된 것을 씁니다. 다른 정의 디렉터리는 모든 명령에 `--definitions DIR`로 줍니다.

```bash
K=bin/kubeseek-mcp
$K scenarios
$K draft    --scenario KubeSeek-006 --path p001 --date 2026-11-30 --grouping sequence > bundle.json
$K validate --bundle bundle.json --strict
$K compile  --bundle bundle.json --elastic both --profile sentinel=aks-resource-specific
$K package  --bundle bundle.json --interval 10m
$K export   --bundle bundle.json --out detections
$K coverage --report reports/latest.json
$K replay   --scenario KubeSeek-022 --path p001 --baseline exports/audit.ndjson
$K runtime  --scenario KubeSeek-009 --targets elastic
$K build    --out detections --date 2026-11-30 --fail-on-high
$K diff     --old base/manifest.json --new detections/manifest.json --out scorecard.md
$K esql-check --dir detections --es http://localhost:9200
```

종료 코드: 0 성공, 1 검증 실패, 2 입력 오류, 3 내부 오류.

## 시험

```bash
cd mcp
go test ./...                       # fixture, golden, 검증기, 패치, 리포트 어댑터, MCP(stdio·HTTP), 샌드박스
go test ./internal/siem -update     # golden 갱신 (diff를 검토할 것)
go test ./internal/siem -run TestEngineDefinitions -v
```

`TestEngineDefinitions`는 내장 정의 전체를 IR → 초안 → 검증 → replay까지 돌리고, 기본값 없는 변수 때문에 UNMAPPED가 된 액션이 있으면 실패합니다.

## 알려진 한계

- 리포트 어댑터는 result가 true인 witness 후보만 읽습니다. witness가 없는 경로(보통 FALSE·UNKNOWN)는 정의와 카탈로그 기본값만으로 룰을 만듭니다.
- 상관 룰은 단계별 첫 발생 시각으로 순서를 판정합니다. 같은 단계가 여러 번 반복되는 복잡한 순서는 근사합니다(W-CMP-004).
- Elastic·Splunk 프로필은 실제 인덱스로 확인하기 전까지 `verified: false`이며, 컴파일 결과에 W-CMP-003이 붙습니다.
- 실제 SIEM 실행 시험은 Elasticsearch(ES|QL)만 CI에서 합니다. Splunk SPL·Sentinel KQL은 라이선스·클라우드가 필요해 문법 생성까지만 검증합니다. Lucene과 다중값 `cidr`은 ES|QL 차등 시험 대상이 아닙니다.
- replay 점수는 합성 공격과 합성 정상 하루로 낸 값이라 **룰 버전끼리 비교**하는 용도입니다. 실제 클러스터 예측치가 아니며, 실제 export를 `--baseline`으로 넣을수록 의미가 커집니다.
- Deployment 템플릿 안의 privileged 컨테이너는 대체 기법으로만 보고(R-MISS-VARIANT low), 아직 룰을 따로 만들지 않습니다.
- 워크로드 체인의 조인은 이름 기반입니다. 이름이 생성 접미사만 다른 두 워크로드는 하나로 보고(W-CMP-005), `generateName`만 쓰고 이름 없이 만든 객체, 레거시 Secret 토큰·TokenRequest 토큰으로 보낸 요청은 이어 붙이지 못합니다. Pod UID(`authentication.kubernetes.io/pod-uid`)로 잇는 방식은 Falco가 Pod UID를 기본 출력하지 않아 쓰지 않았습니다.
- 체인은 한 워크로드 안의 연쇄만 잇습니다. 탈취한 토큰으로 **다른** 워크로드를 만든 뒤 이어지는 단계는 새 체인이 되고, 둘 사이(부모 Pod → 자식 워크로드)는 아직 잇지 않습니다. 노드 탈출 뒤 다른 Pod로 넘어가는 단계도 마찬가지입니다.
- 체인 replay의 오탐 측정은 합성 정상 데이터 위에서 하므로, 정상 하루에 같은 워크로드가 감사·런타임 양쪽에 겹쳐 나오는 경우가 드뭅니다. 특이도는 디코이(같은 단계를 두 워크로드로 나눔)로 확인합니다. 실제 오탐은 CI 러너 Pod 안의 kubectl처럼 워크로드가 자기 토큰으로 API를 쓰는 정상 운영에서 나옵니다.
- Falco 룰은 CI에서 `falco -V`로 문법·필드만 검증합니다. 커널 드라이버가 필요한 실제 syscall 재현은 하지 않고, 런타임 replay가 합성 이벤트로 판정합니다.
- Tetragon 정책은 이벤트를 켜는 용도입니다. Tetragon 이벤트 스키마(`process_kprobe`)용 SIEM 쿼리는 만들지 않습니다.
- Sentinel의 Falco 테이블(`Falco_CL`)과 Splunk sourcetype은 수집 경로마다 다르므로 프로필 source를 사이트에 맞게 바꿔야 합니다.
- Sentinel에서 EKS 감사 로그를 읽는 프로필은 `eks-custom`입니다. CloudWatch Logs `/aws/eks/<cluster>/cluster`의 `kube-apiserver-audit-*` 스트림 메시지(감사 이벤트 JSON 한 건)를 DCR로 커스텀 테이블 `EKSAudit_CL`의 `AuditEvent` 열에 통째로 넣는다고 가정하고, 모든 필드를 `parse_json(tostring(AuditEvent)).<경로>`로 읽습니다(`verified: false`, 테이블·열 이름은 수집 경로에 맞게 바꿔야 함). Microsoft Sentinel AWS EKS 커넥터의 테이블(`AWSEKSLogs_CL`)은 `RawEvent`에도 verb·사용자 이름·`namespace/resource/name` 문자열·응답 코드만 남기고 subresource·API 그룹·groups·user.extra·요청 본문을 버리므로, KubeSeek 룰을 표현할 수 없어 프로필을 두지 않습니다. 워크로드 체인 쿼리는 `compile.ChainSources.AuditProfile`로 이 프로필을 고를 수 있지만 CLI·MCP 옵션은 아직 없습니다.
- 클라우드 신원 경로(KubeSeek-072~074)의 Pod·컨트롤러 생성 룰은 요청 본문의 ServiceAccount나 hostNetwork를 보지 않아 그 리소스의 모든 생성에 맞습니다. 기본 SA로 도는 Pod는 요청에 `serviceAccountName`을 쓰지 않고, 컨트롤러마다 Pod 스펙 깊이가 다르며, 본문 조건은 Request 수준 감사가 있어야 하므로 미탐이 생길 수 있기 때문입니다. IMDS는 hostNetwork 없이도(IMDSv1, 홉 한도 2 이상) 닿습니다. 리포트의 네임스페이스로 범위를 좁히세요(tuning hint `scope-by-namespace`).
