# 엔진 입력 계약 (입력 의존 목록)

이 문서는 시나리오 엔진이 판정에 읽는 수집기 입력을 모두 적는다. 대상 패키지는 `internal/observation`, `internal/facts`, `internal/operators`, `internal/engine`이다. 시험 `internal/contract/inputs_test.go`가 엔진 소스를 분석해 이 목록과 대조한다.

- 판정 의미는 바꾸지 않는다. 이 문서는 지금 코드가 읽는 것을 적을 뿐이다.
- 수집기를 바꾸거나 새 입력 출처를 붙일 때, 만들어야 할 값을 이 목록으로 정한다.
- 필수 데이터와 마스킹 허용 범위, 새 데이터셋 제안은 [`required-data.md`](required-data.md)에 있다.

## 1. 표기법과 자동 점검

### 1.1 계약 항목 표기

항목은 `<영역>:<경로>`로 쓴다.

| 영역 | 뜻 |
|---|---|
| `snapshot` | 스냅샷 문서(`kubeseek.snapshot.v1`) 최상위부터의 경로. `datasets`도 여기에 속한다 |
| `row` | `snapshot:inventory.resources[]` 한 행 |
| `properties` | 행의 `properties`. 수집한 API 객체의 필드다 |
| `supplement` | supplement 문서(`kubeseek.scenario-supplement.v*`) 최상위부터의 경로 |
| `item` | `supplement:items[]` 한 항목 |
| `field` | 항목의 `fields.<이름>`. 이름에 점이 있으면 `["status.phase"]`처럼 쓴다 |
| `kind` | 엔진이 inventory에서 꺼내는 kind |
| `probes` | admission probe 문서(`kubeseek.admission-probes.v1`) |
| `aws` | AWS EKS 보충 문서(`kubeseek.aws-supplement.v1`) |

경로 규칙은 다음과 같다.

- 세그먼트는 `.`로 잇는다. 식별자가 아닌 키는 `["kubernetes.io/config.mirror"]`처럼 따옴표로 감싼다.
- 목록 원소는 따로 표시하지 않는다. `spec.containers.name`은 각 컨테이너의 `name`이다.
- `*`는 실행 중에 정해지는 키다. 계약의 `*`는 동적 키 읽기만 덮는다.
- `**`는 그 아래 전체다. 판정이 하위 구조를 통째로 쓰는 곳(셀렉터, CEL 식, securityContext)에만 쓴다.
- `{a,b}`는 세그먼트 하나의 대안이다.
- 표에는 가장 깊은 경로만 적는다. 깊은 경로를 읽으면 그 상위 경로도 읽은 것으로 본다.

### 1.2 출처 열 범례

**현재 출처**

- API 원본: 기존 수집기가 API 객체를 LIST해 넣은 값.
- 수집기 가공: 기존 수집기가 원본에서 계산한 값(CEL 입력 형태, 해석 상태 등).
- 노드 수집: 노드에서 읽은 값(프로세스 인자, 파일 권한, kubelet 설정).
- 프로필: supplement의 선택 프로필(`*-v1`)이 만든 값.
- 봉투: 문서 형식·식별자·무결성 값.

**표시**

- **[계약 밖 의존 표시]**: 계약에 없어야 할 입력을 읽는 코드다.

### 1.3 자동 점검 (`internal/contract/inputs_test.go`)

| 시험 | 실패 조건 |
|---|---|
| `TestInputContract` | 엔진이 아래 2절 표에 없는 입력 경로를 읽는다. 또는 표의 항목을 더는 아무 코드도 읽지 않는다 |
| `TestMaskableDataUnread` | 엔진이 `required-data.md`의 "가려도 되는 데이터" 경로를 읽는다 |
| `TestCollectorMarkersUnread` | 엔진이 아래 4절의 수집기 투영 표시를 읽는다 |
| `TestContractExtractor` | 경로 표기·매칭 규칙이 바뀐다 |

추출 방식은 정적 grep이 아니라 Go AST 분석이다. grep으로는 `spec := get(p.Properties, "spec")` 다음 줄의 `spec["containers"]`처럼 변수를 거친 접근을 잡지 못하기 때문이다.

- 입력의 뿌리를 선택자로 찾는다: `.Properties`, `.Supplement.Fields`, `.Snapshot.Doc`, `.Supplement.Doc`, `.Row`, `ParseSnapshot`·`ParseSupplement`·`ParseAdmissionProbes`의 문서 인자.
- 값을 지역 변수, 블록 범위, `range`, 타입 단언, `get(m, "a", "b")` 경로 헬퍼, 구조체 필드 저장(예: RBAC 뷰의 `Doc: r.Properties`)을 따라 추적한다.
- 함수마다 요약을 만든다. 맵으로 쓰인 매개변수와 키로 쓰인 매개변수는 호출 지점의 인자와 문자열 리터럴로 바꾼다(`supplementField(r, "scenarioCELInput")`, `observedField(r, "status.used")`, `objectSpec(r, names...)`). 패키지 사이 호출(`facts.PodSpec` 등)도 따라간다.
- 시나리오 정의 YAML의 `resources.<Kind>`도 kind 읽기로 더한다. 정의는 `properties`나 supplement 필드를 직접 읽지 않는다(이 시험을 만들 때 확인함).

한계는 다음과 같다.

- 흐름을 구분하지 않는 근사다. 같은 변수에 여러 값이 들어가면 합친다. 그래서 실제로는 나오지 않는 조합(`spec.ingress.to`처럼)이 일부 섞인다. 계약은 이 근사 결과를 덮도록 적었다.
- 함수 값·인터페이스를 거친 호출, 4개 패키지 밖의 읽기는 보지 않는다. 범위 밖 읽기는 5절에 적었다.

목록을 다시 뽑으려면 다음을 실행한다. 경로별 사용 위치가 JSON으로 나온다.

```powershell
. .\env.ps1; $env:KUBESEEK_CONTRACT_DUMP="$PWD\contract-reads.json"; go test ./internal/contract/ -run TestInputContract -count=1
```

새 입력을 판정에 쓰려면 먼저 2절 표에 행을 넣고 현재 출처를 적는다. 필수 데이터라면 `required-data.md`에도 적는다.

## 2. 계약 목록

### 2.1 snapshot 봉투

스냅샷 문서의 최상위 값이다. `observation` 패키지가 형식·봉인·바인딩을 검사할 때 읽는다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `snapshot:{format,schema_version,schema_profile}` | `observation/observation.go:ParseSnapshot` | 봉투 |
| `snapshot:{snapshot_id,cluster_id}` | `observation/observation.go:ParseSnapshot` | 봉투 |
| `snapshot:{collection_run,raw_bundle_sha256}` | `observation/observation.go:Bind` | 봉투 (무결성·출처) |
| `snapshot:collected_at` | `operators/resources.go:nativeQuotaUsage` | 봉투 |
| `snapshot:inventory.resources` | `observation/observation.go:ParseSnapshot` | 봉투 |
| `snapshot:inventory.collections.*.{status,reason,count}` | `observation/observation.go:ParseSnapshot` | 수집기 가공 (kind별 LIST 완전성) |

<!-- contract:end -->

네임스페이스로 제한된 수집(2026-12-15, `docs/namespace-scoped-collection-design.md`): 전체 LIST가 거부된 kind는 읽은 네임스페이스의 행만 담고 상태가 `PARTIAL_SELECTOR`다. 엔진은 행이 있어도 이 컬렉션을 완전하다고 보지 않는다(`Collection.Decided`). 그래서 없는 객체로 F를 내지 않고, 읽은 행으로 찾은 T는 전체 클러스터에서도 T다(`engine/nsscope_test.go`가 메타모픽으로 확인한다). 수집기가 붙이는 `collections.*.namespaces`(읽은·거부된 네임스페이스)와 `collector.cluster_id_basis`는 판정에 읽지 않는다.

### 2.2 inventory 행

`inventory.resources[]` 한 행의 값이다. `properties`는 2.8에서 따로 다룬다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `row:{uid,kind,name,namespace,api_version,resource_version,id,snapshot_id}` | `observation/observation.go:ParseSnapshot` | API 원본 (metadata) + 봉투 |
| `row:labels` | `observation/observation.go:ParseSnapshot` | API 원본 (`metadata.labels`) |
| `row:properties` | `observation/observation.go:ParseSnapshot` | API 원본 (수집기 투영) |
| `row:owner_references.{controller,kind,name,uid}` | `facts/entry.go:IsMirrorPod`, `facts/method_relocate.go:RecreatingOwner`, `facts/workloadsets.go:topOwner`, `operators/podimage.go:ownedByNode` | API 원본 (`metadata.ownerReferences`) |
| `row:type_aliases` | `observation/observation.go:servedAs` | 수집기 가공 (같은 uid를 여러 API 그룹이 제공할 때) |
| `row:attacker_defined` | `facts/entry.go:hostAccessEvidence` | 엔진 내부 (가상 공격자 Pod 표시) |

<!-- contract:end -->

### 2.3 snapshot datasets

노드·컨트롤플레인 관측에서 수집기가 가공한 데이터셋이다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `snapshot:datasets["cluster.anonymous_authentication"].items.enabled.{state,value,source}` | `facts/entry.go:anonymousDatasetState` (`facts.Sourced`: 출처 값 봉투, 맨 값이면 레거시 수집기의 PRESENT) | 노드 수집 → 수집기 가공 (apiserver 인자 해석) |
| `snapshot:datasets["cluster.anonymous_authentication"].items.authentication_config.{state,value,source}` | `facts/entry.go:anonymousDatasetState` (`enabled`가 ABSENT이고 이 값도 ABSENT면 `--anonymous-auth` 기본값 true) | 노드 수집 → 수집기 가공 (apiserver 인자 `--authentication-config` 참조) |
| `snapshot:datasets["cluster.anonymous_authentication"].items.resolution.status` | `facts/entry.go:anonymousDatasetState` | 수집기 가공 (resolved/unresolved) |
| `snapshot:datasets["components.process_arguments"].items.{labels,values,resolution}.**` | `operators/rbac.go:computeAuthorizationModes` | 노드 수집 (컴포넌트 실행 인자; 현재 `authorization-mode`만 읽음) |
| `snapshot:datasets["network.external_endpoints"].items.{endpoint_kind,address_type,node_uid,ip_mode}` | `facts/exposure.go:nodeAddresses`, `facts/exposure.go:datasetLBIngress` | 수집기 가공 (required-data.md 3.8: NODE_ADDRESS·LOAD_BALANCER_INGRESS 행) |
| `snapshot:datasets["network.external_endpoints"].items.{address,hostname}.value` | `facts/exposure.go:nodeAddresses`, `facts/exposure.go:datasetLBIngress` | 수집기 가공 (required-data.md 3.8) |
| `snapshot:datasets["network.external_endpoints"].items.service_ref.uid` | `facts/exposure.go:datasetLBIngress` | 수집기 가공 (required-data.md 3.8) |
| `snapshot:datasets["network.external_endpoints"].items.resolution.status` | `facts/exposure.go:externalEndpointRows` | 수집기 가공 (resolved/unresolved) |
| `snapshot:datasets["cluster.admission_configuration"].items.resolution.status` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 → 수집기 가공 (required-data.md 3.3 형식). 기존 수집기는 unresolved 행만 만든다 |
| `snapshot:datasets["cluster.admission_configuration"].items.content.state` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (`--admission-control-config-file` 내용) |
| `snapshot:datasets["cluster.admission_configuration"].items.content.value.plugins.{name,path}` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (AdmissionConfiguration `plugins[]`) |
| `snapshot:datasets["cluster.admission_configuration"].items.content.value.plugins.configuration.defaults.{enforce,enforce-version}` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (PodSecurity 인라인 설정) |
| `snapshot:datasets["cluster.admission_configuration"].items.content.value.plugins.configuration.exemptions.{usernames,namespaces,runtimeClasses}` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (PodSecurity 인라인 설정) |
| `snapshot:datasets["cluster.admission_configuration"].items.referenced_files.{plugin,path}` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (플러그인 `path`가 가리키는 파일) |
| `snapshot:datasets["cluster.admission_configuration"].items.referenced_files.content.state` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (플러그인 `path`가 가리키는 파일) |
| `snapshot:datasets["cluster.admission_configuration"].items.referenced_files.content.value.defaults.{enforce,enforce-version}` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (PodSecurity 설정 파일) |
| `snapshot:datasets["cluster.admission_configuration"].items.referenced_files.content.value.exemptions.{usernames,namespaces,runtimeClasses}` | `facts/psaconfig.go:PodSecurityConfiguration` | 노드 수집 (PodSecurity 설정 파일) |
| `snapshot:datasets["cluster.authentication_configuration"].items.resolution.status` | `facts/entry.go:authConfigAnonymous` | 노드 수집 → 수집기 가공 (required-data.md 3.3 형식). 기존 수집기는 만들지 않는다 |
| `snapshot:datasets["cluster.authentication_configuration"].items.content.state` | `facts/entry.go:authConfigAnonymous` | 노드 수집 (`--authentication-config` 내용) |
| `snapshot:datasets["cluster.authentication_configuration"].items.content.value.anonymous.enabled` | `facts/entry.go:authConfigAnonymous` | 노드 수집 (AuthenticationConfiguration `anonymous`; 수집되면 플래그 데이터셋 대신 익명 인증 상태를 정함) |
| `snapshot:datasets["cluster.authentication_configuration"].items.content.value.anonymous.conditions.path` | `facts/entry.go:authConfigAnonymous` | 노드 수집 (AuthenticationConfiguration `anonymous.conditions[].path`) |
| `snapshot:datasets["host.files"].collection.status` | `facts/hostfiles.go:hostFiles` | 노드 수집 |
| `snapshot:datasets["host.files"].items.{path,exists,mode,owner,node_uid}` | `facts/hostfiles.go:hostFiles` | 노드 수집 (파일 존재·권한·소유자) |
| `snapshot:datasets["host.files"].items.{labels,metadata,resolution}.**` | `facts/hostfiles.go:hostFiles` | 수집기 가공 (용도 라벨·행 식별·해석 상태) |

<!-- contract:end -->

### 2.4 supplement 봉투

supplement 문서의 최상위 값이다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `supplement:{format,cluster_id,collection_run,raw_bundle_sha256,items}` | `observation/observation.go:Bind`, `observation/observation.go:ParseSupplement` | 봉투 |
| `supplement:api_metadata.kubernetes_version.state` | `facts/components.go:apiserverVersion`, `facts/context.go:APIServerVersion` | API 원본 (`/version`) |
| `supplement:api_metadata.kubernetes_version.value.{gitVersion,emulationMajor,emulationMinor}` | `facts/components.go:apiserverVersion`, `facts/context.go:APIServerVersion` | API 원본 (`/version`) |
| `supplement:product_policy_sets.profile` | `operators/netplane.go:supplementProfile` | 제품 프로필 (`calico-policy-set-v1`) |
| `supplement:product_policy_sets.collections.*.{apiVersion,kind,items,state}` | `operators/netplane.go:policyObjects` | 제품 프로필 (Calico CR 목록) |
| `supplement:product_policy_sets.collections.*.items.metadata.namespace` | `operators/netplane.go:policyNamespaces` | 제품 프로필 (Calico 네임스페이스 NetworkPolicy의 네임스페이스) |
| `supplement:product_policy_sets.collections.{networkpolicies,globalnetworkpolicies}.items` | `observation/observation.go:CalicoPolicyCount` | 제품 프로필 (Calico NetworkPolicy·GlobalNetworkPolicy) |
| `supplement:product_policy_sets.collections.ippools.items.spec.cidr` | `operators/network.go:internalRanges` | 제품 프로필 (Calico IPPool) |
| `supplement:product_policy_sets.collections.ippools.items.scenarioCapturedCalicoPolicySet.configuration_fields.cidr` | `operators/network.go:internalRanges` | 제품 프로필 (수집기 정규화 값) |

<!-- contract:end -->

### 2.5 supplement 항목

`items[]` 한 항목의 값이다. 엔진은 항목을 inventory 객체에 uid·좌표·resourceVersion으로 묶는다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `item:{api_key,observed_at,resource_version,fields}` | `observation/observation.go:ParseSupplement` | 봉투 |
| `item:resource_ref.{apiVersion,cluster_id,kind,name,namespace,uid}` | `observation/observation.go:ParseSupplement` | 봉투 (API 원본 식별자) |

<!-- contract:end -->

### 2.6 supplement 필드

항목의 `fields.<이름>`이다. 각 필드는 `{state, value}`이고 `state`가 `PRESENT`일 때만 값을 쓴다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `field:*.binding` | `observation/observation.go:fieldBindings` | 수집기 가공 (필드를 읽은 객체의 식별자) |
| `field:*.value.{binding,resource_ref}` | `observation/observation.go:fieldBindings` | 수집기 가공 (값 수준 식별자) |
| `field:["metadata.deletionTimestamp"].state` | `facts/method_statusip.go:PodTerminating` | API 원본 |
| `field:["spec.taints"].{state,value}.**` | `operators/execution.go:placementOnNode` | API 원본 (Node) |
| `field:["spec.unschedulable"].{state,value}` | `operators/execution.go:placementOnNode` | API 원본 (Node) |
| `field:["spec.template.spec.nodeSelector"].{state,value}` | `facts/method_relocate.go:templatePlacement` (KubeSeek-039 재생성 Pod 배치) | API 원본 (ReplicaSet·StatefulSet·Job·RC Pod 템플릿) |
| `field:["spec.template.spec.tolerations"].{state,value}` | `facts/method_relocate.go:templatePlacement` (KubeSeek-039 재생성 Pod 배치) | API 원본 (ReplicaSet·StatefulSet·Job·RC Pod 템플릿) |
| `field:["spec.template.spec.affinity"].{state,value}` | `facts/method_relocate.go:templatePlacement` (KubeSeek-039 재생성 Pod 배치) | API 원본 (ReplicaSet·StatefulSet·Job·RC Pod 템플릿) |
| `field:["status.allocatable"].{state,value}` | `operators/resources.go:nodeResourcesFit` | API 원본 (Node status) |
| `field:["status.hard"].{state,value}` | `operators/resources.go:quotaStatus` | API 원본 (ResourceQuota status) |
| `field:scenarioCapturedAwsAuth.{state,reason}` | `operators/eks_authz.go:awsAuthObserved`, `operators/eks_authz.go:readAwsAuthMappings` | 수집기 가공 (EKS `kube-system/aws-auth` 매핑 상태) |
| `field:scenarioCapturedAwsAuth.value.map_roles.{rolearn,username,groups}` | `operators/eks_authz.go:readAwsAuthMappings` | 수집기 가공 (EKS `aws-auth` 역할 매핑) |
| `field:scenarioCapturedAwsAuth.value.map_users.{userarn,username,groups}` | `operators/eks_authz.go:readAwsAuthMappings` | 수집기 가공 (EKS `aws-auth` 사용자 매핑) |
| `field:["status.used"].{state,value}` | `operators/resources.go:quotaStatus` | API 원본 (ResourceQuota status) |
| `field:scenarioCELInput.state` | `facts/runstate.go:PodStatus`, `operators/statusip.go:fullPodObject` | 수집기 가공 (원본 객체를 CEL 입력 형태로) |
| `field:scenarioCELInput.value.object.status.{phase,podIP}` | `facts/method_statusip.go:PodIPOf` | 수집기 가공 (Pod status 원본) |
| `field:scenarioCELInput.value.object.status.loadBalancer.ingress` | `facts/exposure.go:serviceStatus` | 수집기 가공 (Service status 원본) |
| `field:scenarioCELInput.value.object.status.{conditions,containerStatuses,initContainerStatuses}.**` | `facts/runstate.go:ContainerRunState`, `facts/runstate.go:PodStatus`, `operators/statusip.go:podPublishable` | 수집기 가공 (Pod status 원본) |
| `field:scenarioCELInput.value.object.spec.{paused,replicas,suspend,template}` | `facts/availability.go:availabilityTargets`, `facts/workloads.go:WorkloadRow` | 수집기 가공 (워크로드 spec 원본) |
| `field:scenarioCELInput.value.object.spec.{strategy,updateStrategy}.**` | `facts/workloads.go:WorkloadRow` | 수집기 가공 (워크로드 spec 원본) |
| `field:scenarioCELInput.value.object.spec.jobTemplate.spec.template` | `facts/workloads.go:WorkloadRow` | 수집기 가공 (CronJob spec 원본) |
| `field:scenarioCELInput.value.object.spec.template.{serviceAccount,serviceAccountName}` | `facts/webhooks.go:controllerPodRequests` (via WorkloadSpec; 정적 분석이 `template.spec.serviceAccount` 별칭 미관측 판정을 이 이름으로 셈) | 수집기 가공 (컨트롤러 Pod 템플릿 원본) |
| `field:scenarioCELInput.value.object.spec.template.spec.{serviceAccountName,automountServiceAccountToken}` | `facts/webhooks.go:controllerPodRequests`, `operators/relocate.go:relocatedPodExposure` (via WorkloadSpec) | 수집기 가공 (컨트롤러 Pod 템플릿 원본) |
| `field:scenarioCELInput.value.object.spec.template.spec.{containers,initContainers}.volumeMounts.name` | `operators/relocate.go:relocatedPodExposure` (via WorkloadSpec) | 수집기 가공 (컨트롤러 Pod 템플릿 원본) |
| `field:scenarioCELInput.value.object.spec.template.spec.tolerations.{key,operator,value,effect}` | `operators/relocate.go:controlledNodePlacement` (via WorkloadSpec; 템플릿이 cordon taint를 허용하는지) | 수집기 가공 (컨트롤러 Pod 템플릿 원본) |
| `field:scenarioCELInput.value.object.spec.template.spec.volumes.projected.sources.serviceAccountToken` | `operators/relocate.go:relocatedPodExposure` (via WorkloadSpec) | 수집기 가공 (컨트롤러 Pod 템플릿 원본) |
| `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.{matchConstraints,matchResources,paramKind,paramRef,policyName,validationActions}` | `operators/admission.go:bindingWithoutDeny`, `operators/admission.go:vapDecisiveAllow`, `operators/admission.go:vapDecisiveDeny`, `operators/mutationpolicy.go:mapCheck` 외 1곳 | 수집기 가공 (VAP·VAPB spec 원본) |
| `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.{variables,validations,matchConditions}.**` | `operators/admission.go:vapDecisiveAllow`, `operators/admission.go:vapDecisiveDeny`, `operators/statusip.go:statusAdmission` | 수집기 가공 (VAP 식; 기존 수집기는 일부 식을 비공개로 둠) |
| `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.{matchConstraints,matchResources}.{matchPolicy,namespaceSelector,objectSelector}` | `operators/mutationpolicy.go:mapCheck` | 수집기 가공 (MAP·MAPB spec 원본; `operators.mapCheck`가 요청 일치를 판정) |
| `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.{matchConstraints,matchResources}.{resourceRules,excludeResourceRules}.resourceNames` | `operators/mutationpolicy.go:mapCheck` | 수집기 가공 (MAP·MAPB spec 원본) |
| `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.mutations` | `operators/mutationpolicy.go:mapCheck` | 수집기 가공 (MAP spec 원본; 존재 여부만 봄, 변이 평가는 안 함 → 맞으면 U) |
| `field:scenarioAdmissionCEL.value.{variables,validations,matchConditions}.{expression,state}` | `operators/admission.go:publishedPolicySpec` | 프로필 `vap-public-cel-v1` (식별 공개 여부) |
| `field:scenarioCapturedComponentOptions.state` | `facts/components.go:OptionsOf` | 프로필 `component-public-options-v1` (컨트롤플레인 mirror Pod의 command) |
| `field:scenarioCapturedComponentOptions.value.{component,option_states,authentication_config_reference_state,authorization_config_reference_state,configuration_file_reference_present}` | `facts/components.go:OptionsOf`, `facts/components.go:sameOptions`, `facts/entry.go:anonymousFromOptions` | 프로필 `component-public-options-v1` |
| `field:scenarioCapturedComponentOptions.value.options.{admission-control,enable-admission-plugins,disable-admission-plugins,feature-gates,use-service-account-credentials}` | `facts/gates.go:AdmissionPluginEnabled`, `facts/gates.go:explicitGate`, `facts/method_mutatingpolicy.go:ControllerIdentity` | 프로필 `component-public-options-v1` |
| `field:scenarioCapturedComponentOptions.value.options["anonymous-auth"]` | `facts/entry.go:anonymousFromOptions` | 프로필 `component-public-options-v1` (kube-apiserver `--anonymous-auth`; `cluster.anonymous_authentication`이 unresolved일 때 익명 인증 상태를 정함. 플래그와 인증 설정 참조가 모두 `ABSENT_IN_API`면 기본값 true) |
| `field:scenarioCapturedKubeletConfiguration.state` | `facts/executions.go:KubeletEndpoint`, `facts/gates.go:kubeletGate`, `operators/host.go:kubeletConfigSetting` | 프로필 `kubelet-config-public-v1`. Node 항목(노드 실효값) 또는 kube-system `kubelet-config` ConfigMap 항목(참고용) |
| `field:scenarioCapturedKubeletConfiguration.value.{field_states,settings}.{*,featureGates,staticPodPath,port}` | `facts/executions.go:KubeletEndpoint`, `facts/gates.go:kubeletGate`, `operators/host.go:staticManifestWriteCapability`, `operators/static.go:staticManifestConsumed` | 같음 |
| `field:scenarioCapturedKubeletConfiguration.value.{field_states,settings}["authentication.anonymous.enabled"]` | `operators/host.go:authnAnonymous` | 같음 |
| `field:scenarioCapturedKubeletConfiguration.value.{field_states,settings}["authorization.mode"]` | `operators/host.go:kubeletAnonymousAuthorized` | 같음 (AlwaysAllow면 익명 요청 허용, Webhook이면 RBAC로 판정) |
| `field:scenarioCapturedComponentMetricObservation.{state,value}.**` | `facts/components.go:ComponentFeatures`, `facts/components.go:controlPlaneVersion` | component-metric supplement v4 (컴포넌트 `/metrics`: 빌드 버전·feature gate) |
| `field:scenarioQuotaComputeCharge.{state,value}.**` | `facts/runstate.go:quotaChargeStatus`, `operators/resources.go:computeExistingPodAccounting` | 수집기 가공 (Pod 자원 회계 입력) |
| `field:**.{$kubeseek_unknown,$kubeseek_partial}` | `facts/runstate.go:ContainerRunState`, `facts/runstate.go:PodStatus` | 수집기 표시 (부분 관측) |

<!-- contract:end -->

### 2.7 객체 properties

inventory 행 `properties`(API 객체 필드)다. 엔진은 kind를 가리지 않고 경로로 읽으므로 경로별로 적는다. 출처는 모두 API 원본이다. status를 지우거나 `envFrom`·env 값·Secret·ConfigMap data를 가리기 전의 원본이어야 한다(가린 값은 확인된 부재로 읽힌다, `required-data.md` 0장).

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `properties:metadata.{deletionTimestamp,finalizers}` | `facts/method_pvhostpath.go:pvHostPathRequests`, `facts/method_statusip.go:PodTerminating`, `operators/admission.go:namespaceTerminating`, `operators/deletion.go:resourceDeletionPossible` 외 3곳 | API 원본 (metadata) |
| `properties:metadata.ownerReferences.{controller,kind}` | `operators/availability.go:recoveryControls`, `operators/schedule.go:scheduleSurvives` | API 원본 (metadata) |
| `properties:metadata.ownerReferences.{apiVersion,name,uid}` | `operators/schedule.go:scheduleSurvives` (CronJob의 소유자가 모두 없으면 가비지 컬렉터가 지운다) | API 원본 (metadata) |
| `properties:metadata.annotations["kubernetes.io/config.mirror"]` | `facts/entry.go:IsMirrorPod`, `operators/podimage.go:sameUIDImageExecution` | API 원본 (mirror Pod 표시) |
| `properties:metadata.annotations["kubernetes.io/service-account.name"]` | `facts/credentials.go:secretTokenHolders` | API 원본 (Secret annotation) |
| `properties:metadata.annotations["kubernetes.io/service-account.uid"]` | `facts/credentials.go:secretTokenHolders` | API 원본 (Secret annotation; 레거시 SA 토큰 Secret과 SA를 uid로 대조, 다르면 무효 토큰) |
| `properties:metadata.annotations["service.beta.kubernetes.io/aws-load-balancer-scheme"]` | `facts/exposure.go:awsLoadBalancerInternal` | API 원본 (Service annotation; AWS LB 공개 범위) |
| `properties:metadata.annotations["service.beta.kubernetes.io/aws-load-balancer-internal"]` | `facts/exposure.go:awsLoadBalancerInternal` | API 원본 (Service annotation; AWS 내부 LB 지정) |
| `properties:metadata.annotations["service.beta.kubernetes.io/aws-load-balancer-type"]` | `facts/exposure.go:awsLoadBalancerInternal` | API 원본 (Service annotation; AWS LB 컨트롤러 구분) |
| `properties:metadata.annotations["eks.amazonaws.com/role-arn"]` | `facts/cloudidentity.go:CloudIdentityBindingOf` | API 원본 (ServiceAccount annotation; EKS IRSA 연결 IAM 역할 ARN) |
| `properties:type` | `facts/credentials.go:secretTokenHolders` | API 원본 (Secret `type`) |
| `properties:rules.{apiGroups,resources,verbs,resourceNames,nonResourceURLs}` | `facts/goals.go:namedInRules`, `operators/rbac.go:AllowsAnywhere`, `operators/rbac.go:Authorize`, `operators/rbac.go:NamespacesAllowing` 외 3곳 | API 원본 (Role·ClusterRole) |
| `properties:aggregationRule.clusterRoleSelectors.**` | `operators/rbac.go:aggregate.matches` | API 원본 (ClusterRole) |
| `properties:roleRef.{kind,name}` | `facts/context.go:rbacMemberships`, `facts/permissions.go:boundRoleRefs`, `facts/proposals.go:changeRoleBinding`, `operators/rbac.go:roleOf` | API 원본 (RoleBinding·ClusterRoleBinding) |
| `properties:subjects.{kind,name,namespace}` | `facts/context.go:rbacMemberships`, `facts/csr.go:csrProposals`, `facts/entry.go:CarrierlessServiceAccounts`, `facts/impersonation.go:impersonationTargets` 외 2곳 | API 원본 (RoleBinding·ClusterRoleBinding) |
| `properties:automountServiceAccountToken` | `facts/credentials.go:credentials`, `facts/entry.go:TokenExposure`, `operators/relocate.go:relocatedPodExposure` | API 원본 (ServiceAccount) |
| `properties:spec.{nodeName,serviceAccountName,automountServiceAccountToken,hostNetwork,hostPID,hostIPC,hostUsers,priorityClassName,activeDeadlineSeconds,overhead,restartPolicy,runtimeClassName}` | `facts/capture.go:flowsTo`, `facts/capture.go:statusUnresolvedBackend`, `facts/entry.go:NodeFootholds`, `facts/entry.go:PodServiceAccount` 외 36곳 | API 원본 (Pod spec) |
| `properties:spec.serviceAccount` | `facts/entry.go:PodServiceAccount` | API 원본 (Pod spec; 폐기 예정 필드. `serviceAccountName`이 없을 때 적용) |
| `properties:spec.securityContext.**` | `facts/entry.go:NodeFootholds`, `facts/proposals.go:AdmittedPodSecurity`, `operators/capture.go:trafficCaptureAllowed`, `operators/host.go:hostWriteDAC` 외 3곳 | API 원본 (Pod securityContext) |
| `properties:spec.resources.{requests,limits}` | `operators/resources.go:computeExistingPodAccounting` | API 원본 (Pod 수준 자원) |
| `properties:spec.imagePullSecrets.name` | `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (Pod spec) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.{name,restartPolicy,volumeDevices}` | `facts/entry.go:NodeFootholds`, `facts/entry.go:footholds`, `facts/entry.go:footholds.emit`, `facts/executions.go:observedExecutions` 외 17곳 | API 원본 (컨테이너) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.securityContext.**` | `facts/entry.go:NodeFootholds`, `facts/runtime.go:HostControlCapable`, `operators/capture.go:trafficCaptureAllowed`, `operators/host.go:hostFilesystemUnreachable` 외 6곳 | API 원본 (컨테이너 securityContext) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.ports.{containerPort,name}` | `operators/aggregation.go:aggregationBackend`, `operators/network.go:backendPort`, `operators/statusip.go:targetPortOf` | API 원본 (컨테이너 포트) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.volumeMounts.{name,mountPath,readOnly,subPath,subPathExpr}` | `facts/credentials.go:secretTokenRows`, `facts/entry.go:NodeFootholds`, `facts/entry.go:secretTokenFootholds`, `facts/hostfiles.go:hostPathFileRows` 외 5곳 | API 원본 (컨테이너 마운트) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.resources.{requests,limits}` | `operators/resources.go:computeExistingPodAccounting` | API 원본 (컨테이너 자원) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.env.valueFrom.{secretKeyRef,configMapKeyRef}.name` | `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (env 참조 이름) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.envFrom.{secretRef,configMapRef}.name` | `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (envFrom 참조 이름) |
| `properties:spec.volumes.name` | `facts/entry.go:secretTokenFootholds`, `operators/node.go:nodePodReferenceScope`, `operators/nodeaudience.go:podDeclaresAudience`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (Pod 볼륨) |
| `properties:spec.volumes.hostPath.{path,type}` | `facts/entry.go:NodeFootholds`, `facts/hostfiles.go:hostPathFileRows`, `operators/credential.go:hostFileProvided`, `operators/host.go:hostWriteRefuted` 외 1곳 | API 원본 (hostPath 볼륨) |
| `properties:spec.volumes.secret.secretName` | `facts/credentials.go:secretTokenRows`, `facts/entry.go:secretTokenFootholds`, `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope` 외 1곳 | API 원본 (Secret 볼륨) |
| `properties:spec.volumes.secret.defaultMode` | `facts/tokenfiles.go:tokenFileMembers` (via PodSpec) | API 원본 (Secret 볼륨 파일 권한. 노드의 kubelet 토큰 파일 권한을 정한다) |
| `properties:spec.volumes.secret.items.{key,mode,path}` | `facts/tokenfiles.go:tokenFileMembers` (via PodSpec) | API 원본 (Secret 볼륨 항목. `token` 키가 놓이는 파일 이름과 권한) |
| `properties:spec.volumes.configMap.name` | `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (ConfigMap 볼륨) |
| `properties:spec.volumes.persistentVolumeClaim.claimName` | `facts/method.go:nodeCredentialRequests`, `operators/credential.go:hostFileProvided`, `operators/node.go:nodePodReferenceScope`, `operators/nodeaudience.go:podDeclaresAudience` 외 1곳 | API 원본 (PVC 볼륨) |
| `properties:spec.volumes.projected.sources.{secret,configMap}.name` | `facts/credentials.go:secretTokenRows`, `facts/entry.go:secretTokenFootholds`, `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope` 외 1곳 | API 원본 (projected 볼륨) |
| `properties:spec.volumes.projected.sources.serviceAccountToken.{audience,path}` | `facts/cloudidentity.go:cloudWebIdentityTokens`, `operators/credential.go:credentialValidFor`, `operators/nodeaudience.go:podDeclaresAudience` | API 원본 (projected SA 토큰) |
| `properties:spec.volumes.projected.defaultMode` | `operators/cloudidentity.go:cloudTokenReadBlocked` (via PodSpec) | API 원본 (projected 볼륨 파일 권한. 다른 사용자 읽기가 빠지면 IRSA·Pod Identity 토큰 읽기를 따진다) |
| `properties:spec.os.name` | `operators/cloudidentity.go:cloudTokenReadBlocked` (via PodSpec) | API 원본 (Pod OS. `windows`면 투영 토큰 파일 권한을 보지 않는다) |
| `properties:spec.volumes.csi.{driver}` | `operators/nodeaudience.go:podDeclaresAudience` | API 원본 (CSI 인라인 볼륨) |
| `properties:spec.volumes.csi.nodePublishSecretRef.name` | `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (CSI 인라인 볼륨) |
| `properties:spec.volumes.azureFile.secretName` | `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (in-tree 볼륨 Secret 참조) |
| `properties:spec.volumes.{cephfs,cinder,flexVolume,iscsi,rbd,scaleIO,storageos}.secretRef.name` | `facts/method.go:nodeCredentialRequests`, `operators/node.go:nodePodReferenceScope`, `operators/rbac.go:nodeGraphReachesObjects` | API 원본 (in-tree 볼륨 Secret 참조) |
| `properties:spec.volumes.{awsElasticBlockStore,azureDisk,gcePersistentDisk,portworxVolume,vsphereVolume}` | `operators/nodeaudience.go:podDeclaresAudience` | API 원본 (in-tree 볼륨 존재) |
| `properties:spec.volumes.ephemeral.volumeClaimTemplate` | `operators/nodeaudience.go:podDeclaresAudience` | API 원본 (ephemeral 볼륨) |
| `properties:status.{phase,podIP}` | `facts/method_statusip.go:PodIPOf`, `operators/network.go:endOf` | API 원본 (Pod status) |
| `properties:status.conditions.{type,status}` | `facts/executions.go:NodeReady`, `facts/runstate.go:ContainerRunState`, `operators/aggregation.go:aggregationBackend`, `operators/cleanup.go:cleanupTargetSelected` 외 5곳 | API 원본 (Pod·Node 등 conditions) |
| `properties:status.{containerStatuses,initContainerStatuses}.**` | `facts/runstate.go:ContainerRunState`, `facts/runstate.go:PodStatus` | API 원본 (Pod status) |
| `properties:spec.{replicas,paused,suspend}` | `facts/availability.go:availabilityTargets`, `facts/webhooks.go:controllerPodRequests`, `facts/workloads.go:WorkloadRow` | API 원본 (워크로드 spec) |
| `properties:spec.strategy.type` | `facts/workloads.go:WorkloadRow` | API 원본 (Deployment) |
| `properties:spec.updateStrategy.**` | `facts/workloads.go:WorkloadRow` | API 원본 (StatefulSet·DaemonSet) |
| `properties:spec.template.**` | `facts/webhooks.go:controllerPodRequests`, `operators/relocate.go:controlledNodePlacement`, `operators/relocate.go:relocatedPodExposure` | API 원본 (Pod 템플릿) |
| `properties:spec.jobTemplate.spec.template` | `facts/workloads.go:WorkloadRow` | API 원본 (CronJob) |
| `properties:{template,jobTemplate,strategy,updateStrategy,paused,schedule,suspend,replicas}` | `facts/workloads.go:WorkloadSpec` | 수집기 투영 (워크로드를 `{metadata, template}`처럼 평탄하게 둠) |
| `properties:status.completionTime` | `facts/webhooks.go:controllerPodRequests` | API 원본 (Job status) |
| `properties:spec.{providerID,unschedulable}` | `facts/controlplane.go:ControlPlaneProfileOf`, `operators/execution.go:placementOnNode` | API 원본 (Node spec) |
| `properties:spec.taints.{key,value,effect}` | `operators/execution.go:placementOnNode` | API 원본 (Node spec) |
| `properties:status.addresses.{type,address}` | `operators/network.go:nodeEnd` | API 원본 (Node 주소) |
| `properties:status.allocatable` | `operators/resources.go:nodeResourcesFit` | API 원본 (Node status) |
| `properties:status.nodeInfo.{kubeletVersion,containerRuntimeVersion,operatingSystem}` | `facts/components.go:kubeletVersion`, `facts/hostroot.go:NodeOS`, `facts/runtime.go:RuntimeControl`, `facts/runtime.go:runtimeEndpoints` 외 1곳 | API 원본 (Node status) |
| `properties:status.daemonEndpoints.kubeletEndpoint.Port` | `facts/executions.go:KubeletEndpoint` | API 원본 (Node status; kubelet 포트. 우선순위 status → kubelet 설정 `port` → 기본 10250) |
| `properties:handler` | `facts/hostroot.go:PodRuntime` | API 원본 (RuntimeClass `handler`) |
| `properties:spec.handler` | `facts/hostroot.go:PodRuntime` | 없음 (RuntimeClass는 최상위 `handler`를 쓴다) |
| `properties:spec.{clusterIP,type,ipFamilies,publishNotReadyAddresses}` | `facts/method_statusip.go:statusIPRequests`, `facts/services.go:serviceEndpoints`, `operators/discovery.go:serviceEndpointKnown`, `operators/network.go:serviceFlow` 외 1곳 | API 원본 (Service spec) |
| `properties:spec.{externalIPs,externalTrafficPolicy,loadBalancerSourceRanges}` | `facts/exposure.go:externalServiceExposures` | API 원본 (Service spec; 클러스터 밖 노출) |
| `properties:spec.ports.nodePort` | `facts/exposure.go:externalServiceExposures` | API 원본 (Service spec) |
| `properties:status.loadBalancer.ingress` | `facts/exposure.go:externalServiceExposures` | API 원본 (Service status; 프로비저닝된 LB 주소) |
| `properties:spec.internalTrafficPolicy` | `operators/network.go:serviceFlow` | API 원본 (Service spec; `Local`이면 클라이언트와 같은 노드의 엔드포인트로만 전달) |
| `properties:spec.ports.{name,port,protocol,targetPort,appProtocol}` | `facts/capture.go:flowsTo`, `facts/method_apiservice.go:aggregatedAPIRequests`, `facts/method_statusip.go:statusIPRequests`, `facts/services.go:changeServiceRouting` 외 1곳 | API 원본 (Service spec) |
| `properties:spec.selector.**` | `operators/relocate.go:pdbAllowsEviction`, `operators/webhook.go:backendControlled` | API 원본 (Service·PDB 셀렉터) |
| `properties:subsets.addresses.ip` | `facts/services.go:endpointAddresses`, `operators/identity.go:apiEndpoint` | API 원본 (Endpoints) |
| `properties:subsets.addresses.targetRef.{kind,name,namespace}` | `facts/services.go:endpointAddresses` | API 원본 (Endpoints) |
| `properties:subsets.ports.{name,port}` | `facts/services.go:endpointAddresses`, `operators/identity.go:apiEndpoint` | API 원본 (Endpoints) |
| `properties:spec.cidrs` | `operators/network.go:internalRanges` | API 원본 (ServiceCIDR) |
| `properties:spec.policyTypes` | `facts/netpeers.go:ingressSelectorsFor`, `facts/netpeers.go:peerRows`, `operators/network.go:policiesIn` | API 원본 (NetworkPolicy) |
| `properties:spec.podSelector.**` | `facts/netpeers.go:ingressSelectorsFor`, `operators/network.go:attackerLabelCandidates`, `operators/network.go:direction`, `operators/network.go:placeReceiver` | API 원본 (NetworkPolicy) |
| `properties:spec.{ingress,egress}.{from,to}.{podSelector,namespaceSelector}.**` | `operators/network.go:attackerLabelCandidates`, `operators/network.go:direction` | API 원본 (NetworkPolicy 피어) |
| `properties:spec.{ingress,egress}.{from,to}.ipBlock.{cidr,except}` | `operators/network.go:direction`, `operators/network.go:placeReceiver` | API 원본 (NetworkPolicy 피어) |
| `properties:spec.{ingress,egress}.ports.{port,endPort,protocol}` | `operators/network.go:direction` | API 원본 (NetworkPolicy 포트) |
| `properties:spec.volumeName` | `facts/method.go:podPVSecretRefs`, `operators/execution.go:volumeTopologyFit`, `operators/node.go:pvSecretReferenceOf`, `operators/nodeaudience.go:claimDriver` 외 1곳 | API 원본 (PVC) |
| `properties:spec.csi.driver` | `operators/nodeaudience.go:claimDriver` | API 원본 (PV) |
| `properties:spec.{hostPath,local}.path` | `operators/host.go:claimHostPath` | API 원본 (PV 호스트 디렉터리; 관측된 PVC→PV 쓰기 경로 덮음) |
| `properties:spec.nodeAffinity.required.nodeSelectorTerms.{matchExpressions,matchFields}.{key,operator,values}` | `operators/execution.go:volumeTopologyFit` | API 원본 (PV nodeAffinity; VolumeBinding 규칙으로 PVC를 쓰는 Pod의 배치 노드 제한) |
| `properties:spec.csi.{nodePublishSecretRef,nodeStageSecretRef,nodeExpandSecretRef,controllerPublishSecretRef,controllerExpandSecretRef}.{name,namespace}` | `facts/method.go:podPVSecretRefs`, `operators/node.go:pvSecretReferenceOf` | API 원본 (PV CSI Secret 참조) |
| `properties:spec.{cephfs,cinder,flexVolume,iscsi,rbd,scaleIO,storageos}.secretRef.{name,namespace}` | `facts/method.go:podPVSecretRefs`, `operators/node.go:pvSecretReferenceOf` | API 원본 (PV in-tree Secret 참조) |
| `properties:spec.azureFile.{secretName,secretNamespace}` | `facts/method.go:podPVSecretRefs`, `operators/node.go:pvSecretReferenceOf` | API 원본 (PV in-tree Secret 참조) |
| `properties:spec.{awsElasticBlockStore,azureDisk,gcePersistentDisk,portworxVolume,vsphereVolume}` | `operators/nodeaudience.go:claimDriver` | API 원본 (PV in-tree 드라이버) |
| `properties:spec.tokenRequests.audience` | `operators/nodeaudience.go:podDeclaresAudience` | API 원본 (CSIDriver) |
| `properties:spec.{hard,scopes}` | `operators/resources.go:quotaAdmission`, `operators/resources.go:quotaPodScopeMatch`, `operators/resources.go:quotaStatus` | API 원본 (ResourceQuota) |
| `properties:spec.scopeSelector.matchExpressions.{scopeName,operator,values}` | `operators/resources.go:quotaPodScopeMatch` | API 원본 (ResourceQuota) |
| `properties:status.{hard,used}` | `operators/resources.go:quotaStatus` | API 원본 (ResourceQuota status) |
| `properties:spec.limits.{type,default,defaultRequest,max,min,maxLimitRequestRatio}` | `operators/resources.go:limitRangeItems` | API 원본 (LimitRange) |
| `properties:spec.unhealthyPodEvictionPolicy` | `operators/relocate.go:pdbAllowsEviction` | API 원본 (PDB) |
| `properties:status.disruptionsAllowed` | `operators/relocate.go:pdbAllowsEviction` | API 원본 (PDB status) |
| `properties:{globalDefault,value}` | `operators/resources.go:globalDefaultPriorityClass` | API 원본 (PriorityClass; priorityClassName 없는 Pod에 Priority admission이 붙이는 기본 클래스 판정) |
| `properties:spec.minReplicas` | `operators/availability.go:recoveryControls` | API 원본 (HPA) |
| `properties:spec.scaleTargetRef.{kind,name}` | `operators/availability.go:recoveryControls` | API 원본 (HPA) |
| `properties:spec.finalizers` | `operators/deletion.go:resourceDeletionPossible` | API 원본 (Namespace spec) |
| `properties:spec.{group,version}` | `operators/aggregation.go:aggregationGroupBinding`, `operators/netplane.go:computePlane` | API 원본 (APIService·CRD) |
| `properties:spec.names.kind` | `operators/netplane.go:computePlane` | API 원본 (CRD) |
| `properties:spec.versions.served` | `operators/netplane.go:computePlane` | API 원본 (CRD) |
| `properties:spec.names.{plural,singular}` | `facts/crdrefs.go:createCustomResource`, `facts/crdrefs.go:kindNames` | API 원본 (CRD; ext KubeSeek-070·071 CR 생성 요청과 kind 이름) |
| `properties:spec.scope` | `facts/crdrefs.go:createCustomResource` | API 원본 (CRD; Namespaced·Cluster) |
| `properties:spec.versions.{name,storage}` | `facts/crdrefs.go:createCustomResource`, `facts/crdrefs.go:servedVersions` | API 원본 (CRD 버전) |
| `properties:spec.versions.schema.openAPIV3Schema.**` | `facts/crdrefs.go:createCustomResource` (via `ScanCRDSchema`) | API 원본 (CRD 구조 스키마; ext KubeSeek-070·071 참조·주소 필드, `x-kubernetes-preserve-unknown-fields`, `x-kubernetes-validations` 존재) |
| `properties:spec.containers.image` | `facts/crdrefs.go:podRunsCatalogImage` | API 원본 (Pod; 컨트롤러 동작 카탈로그의 이미지 일치) |
| `properties:spec.{matchConstraints,matchResources}.resourceRules.{apiGroups,apiVersions,operations,resources,resourceNames,scope}` | `operators/admission.go:bindingMayMatch`, `operators/mutationpolicy.go:mapCheck` | API 원본 (VAP·VAPB·MAP) |
| `properties:spec.{matchConstraints,matchResources}.excludeResourceRules.resourceNames` | `operators/mutationpolicy.go:mapCheck` | API 원본 (MAP·MAPB 제외 규칙) |
| `properties:spec.mutations` | `operators/mutationpolicy.go:mapCheck` | API 원본 (MAP; 존재 여부만 봄, 변이 평가는 안 함 → 맞으면 U) |
| `properties:spec.{matchConstraints,matchResources}.matchPolicy` | `operators/admission.go:bindingMayMatch`, `operators/mutationpolicy.go:mapCheck` | API 원본 (VAP·VAPB `matchPolicy` Exact/Equivalent) |
| `properties:spec.{matchConstraints,matchResources}.{namespaceSelector,objectSelector}.**` | `facts/admissionscopes.go:admissionNamespaceScopes`, `operators/admission.go:bindingMayMatch` | API 원본 (VAP·VAPB 셀렉터. namespaceSelector는 요청 namespace의 Namespace 라벨, objectSelector는 생성 요청 객체 라벨과 대조) |
| `properties:spec.{paramKind,paramRef,policyName,validationActions}` | `facts/admissionscopes.go:admissionNamespaceScopes`, `facts/method_mutatingpolicy.go:mutatingPolicyRequests`, `operators/admission.go:bindingMayMatch`, `operators/admission.go:bindingWithoutDeny` 외 4곳 | API 원본 (VAP·VAPB·MAPB) |
| `properties:spec.{variables,validations,matchConditions}.**` | `operators/admission.go:vapDecisiveAllow`, `operators/admission.go:vapDecisiveDeny`, `operators/statusip.go:statusAdmission` | API 원본 (VAP 식) |
| `properties:webhooks.{name,failurePolicy,matchPolicy}` | `facts/admissionscopes.go:admissionNamespaceScopes`, `facts/netpeers.go:admissionWebhooks`, `facts/webhooks.go:controlWebhook`, `operators/admission.go:webhookCheck` 외 4곳 | API 원본 (Webhook 설정) |
| `properties:webhooks.clientConfig.service` | `facts/webhooks.go:controlWebhook` | API 원본 (Webhook 설정) |
| `properties:webhooks.{namespaceSelector,objectSelector}.**` | `facts/admissionscopes.go:admissionNamespaceScopes`, `operators/admission.go:webhookCheck`, `operators/webhook.go:otherMutators`, `operators/webhook.go:webhookMutationApplied` | API 원본 (Webhook 설정) |
| `properties:webhooks.rules.{apiGroups,apiVersions,operations,resources,resourceNames,scope}` | `operators/admission.go:webhookCheck`, `operators/statusip.go:statusAdmission`, `operators/webhook.go:otherMutators`, `operators/webhook.go:webhookMutationApplied` | API 원본 (Webhook 설정) |
| `properties:{involvedObject,regarding}` | `facts/netpeers.go:events` | API 원본 (Event) |
| `properties:scenarioQuotaComputeCharge.**` | `operators/resources.go:computeExistingPodAccounting` | 없음 (어느 수집기도 만들지 않는 키) |
| `properties:**.{$kubeseek_unknown,$kubeseek_partial}` | `facts/credentials.go:secretTokenRows`, `facts/entry.go:NodeFootholds`, `facts/entry.go:TokenExposure`, `facts/entry.go:footholds` 외 20곳 | 수집기 표시 (부분 관측) |

<!-- contract:end -->

### 2.8 inventory kind

엔진이 `Index.Kind/InNamespace/Find/CollectionComplete`로 읽는 kind와, 시나리오 정의가 `resources.<Kind>`로 읽는 kind다. kind가 COMPLETE로 수집되지 않으면 그 kind를 쓰는 판정은 U다. 수집기는 이 목록의 kind를 모두 수집 대상에 넣어야 한다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `kind:*` | `facts/context.go:rbacMemberships`, `facts/facts.go:Produce`, `facts/method.go:methodTargets`, `facts/netpeers.go:admissionScopeTargets` 외 15곳 | API 원본 (요청·참조가 가리키는 kind; 실행 시 결정) |
| `kind:{Pod,Deployment,ReplicaSet,StatefulSet,DaemonSet,Job,CronJob,ReplicationController}` | `facts/availability.go:availabilityTargets`, `facts/capture.go:flowsTo`, `facts/capture.go:networkFlows`, `facts/capture.go:statusUnresolvedBackend` 외 52곳 | API 원본 (워크로드) |
| `kind:{Role,ClusterRole,RoleBinding,ClusterRoleBinding,ServiceAccount,Secret}` | `facts/context.go:rbacMemberships`, `facts/context.go:rbacRoles`, `facts/credentials.go:credentialRow`, `facts/credentials.go:credentials` 외 30곳 | API 원본 (RBAC·자격증명) |
| `kind:{Namespace,Node,ConfigMap,Event,RuntimeClass}` | `facts/capture.go:captureScopes`, `facts/capture.go:networkFlows`, `facts/components.go:kubeletVersion`, `facts/context.go:targetNodeSets` 외 48곳 | API 원본 |
| `kind:{Service,Endpoints,EndpointSlice,ServiceCIDR,NetworkPolicy}` | `facts/capture.go:flowsTo`, `facts/capture.go:networkFlows`, `facts/capture.go:statusUnresolvedBackend`, `facts/netpeers.go:ingressSelectorsFor` 외 17곳 | API 원본 (네트워크) |
| `kind:{PersistentVolume,PersistentVolumeClaim,CSIDriver}` | `facts/method.go:podPVSecretRefs`, `operators/node.go:pvSecretReferenceOf`, `operators/nodeaudience.go:claimDriver`, `operators/nodeaudience.go:podDeclaresAudience` 외 1곳 | API 원본 (스토리지) |
| `kind:{ResourceQuota,LimitRange,PodDisruptionBudget,HorizontalPodAutoscaler,PriorityClass}` | `operators/availability.go:recoveryControls`, `operators/relocate.go:pdbAllowsEviction`, `operators/resources.go:applyLimitRanges`, `operators/resources.go:globalDefaultPriorityClass` 외 2곳 | API 원본 (자원·가용성·우선순위) |
| `kind:{ValidatingAdmissionPolicy,ValidatingAdmissionPolicyBinding,MutatingAdmissionPolicy,MutatingAdmissionPolicyBinding,ValidatingWebhookConfiguration,MutatingWebhookConfiguration}` | `facts/admissionscopes.go:admissionNamespaceScopes`, `facts/method_mutatingpolicy.go:mutatingPolicyRequests`, `facts/netpeers.go:admissionWebhooks`, `operators/admission.go:bindingMayMatch` 외 8곳 | API 원본 (admission) |
| `kind:{APIService,CustomResourceDefinition}` | `facts/method.go:methodTargets`, `facts/method_apiservice.go:aggregatedAPIRequests`, `operators/aggregation.go:aggregationGroupBinding`, `operators/netplane.go:computePlane` | API 원본 (API 확장) |

<!-- contract:end -->

### 2.9 admission probe 문서

`scenario-engine probe-admission`이 만든 dry-run 결과(`kubeseek.admission-probes.v1`)다. 수집기 산출물이 아니다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `probes:{format,cluster_id}` | `observation/probes.go:ParseAdmissionProbes` | 엔진 도구 (dry-run probe) |
| `probes:probes.{namespace,runtime_class,user,enforce_label,profile,result,denied_by,message}` | `observation/probes.go:ParseAdmissionProbes` | 엔진 도구 (dry-run probe) |

<!-- contract:end -->

### 2.10 AWS EKS 보충 문서

에이전트리스 `kubeseek-collector collect-aws`가 AWS CLI 또는 저장해 둔 CLI 출력 JSON에서 만든 읽기 전용 보충 문서(`kubeseek.aws-supplement.v1`, 실제 EKS 미검증)다. 인클러스터 실행에서는 생성하지 않는다.

<!-- contract:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `aws:{format,cluster_id,collected_at,source,unverified_on_live_eks,cluster_name,region,account_id,fields}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (봉투) |
| `aws:collections.*.{status,reason}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (섹션별 수집 완전성) |
| `aws:cluster.{name,arn,endpoint,authentication_mode,oidc_issuer}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`eks describe-cluster`) |
| `aws:access_entries.{principal_arn,username,kubernetes_groups,type}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`eks describe-access-entry`) |
| `aws:access_entries.associated_policies.policy_arn` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`eks list-associated-access-policies`) |
| `aws:access_entries.associated_policies.access_scope.{type,namespaces}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`eks list-associated-access-policies`) |
| `aws:iam_roles.{role_name,arn,assume_role_policy_document}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`iam get-role`, IRSA·Pod Identity 역할 신뢰 정책만) |
| `aws:pod_identity_associations.{association_id,namespace,service_account,role_arn,target_role_arn,disable_session_tags}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`eks list-pod-identity-associations`·`describe-pod-identity-association`) |
| `aws:oidc_providers.{arn,exists,url,client_id_list}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`iam get-open-id-connect-provider`) |
| `aws:ec2_instances.{instance_id,iam_instance_profile_arn}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`ec2 describe-instances`) |
| `aws:ec2_instances.metadata_options.{http_endpoint,http_tokens,http_put_response_hop_limit}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`ec2 describe-instances`, IMDSv1/v2·hop limit) |
| `aws:iam_instance_profiles.{instance_profile_name,arn,role_arns}` | `observation/aws.go:ParseAWSSupplement` | AWS 보충 (`iam get-instance-profile`, 노드 인스턴스 프로파일 역할 매핑) |

<!-- contract:end -->

### 2.10 설정 점검 입력

설정 점검(`docs/posture-checks-design.md`)만 읽는 `properties` 경로다. 경로 판정은 읽지 않는다. 2.7과 겹치는 경로(securityContext, hostNetwork 등)는 다시 적지 않는다.

- 이 칸은 `<!-- checks -->` 표시로 2.7과 나눈다. 수집기 시험 `TestContractPropertiesCovered`는 두 칸을 모두 대조한다. 그래서 수집기에서 빠지면 실패한다.
- 엔진 시험 `TestInputContract`는 경로 판정 패키지만 보므로 이 칸을 읽지 않는다. 그래서 경로 판정 코드가 이 경로를 읽기 시작하면 2.7에 없는 읽기로 실패한다. 경로 결과가 이 필드로 바뀌지 않는다는 보장이다.
- 엔진 시험 `TestPostureInputContract`는 점검 패키지(`engine/internal/checks`)의 읽기를 2.7과 이 칸에 대조한다. 두 칸 밖의 읽기가 있거나, 이 칸의 항목을 점검이 읽지 않으면 실패한다.
- 점검은 2.7의 경로(securityContext, hostNetwork, volumes.hostPath 등)도 읽는다. 그 행의 사용처 열은 경로 판정 코드만 적는다.

<!-- checks:begin -->

| 계약 항목 | 사용처 (파일:함수) | 현재 출처 |
|---|---|---|
| `properties:spec.{containers,initContainers,ephemeralContainers}.ports.hostPort` | `checks/pod.go:judgeHostPorts` | API 원본 (컨테이너 포트. `hostNetwork` Pod는 API 서버가 `containerPort`와 같은 값으로 채운다) |
| `properties:spec.volumes.{emptyDir,downwardAPI,gitRepo,nfs,fc,glusterfs,quobyte,photonPersistentDisk,flocker,image}` | `checks/pod.go:judgeVolumeTypes` | API 원본 (볼륨 종류 존재만 `{}`. 내용은 남기지 않는다) |
| `properties:spec.volumes.{azureFile,cephfs,cinder,configMap,csi,ephemeral,flexVolume,iscsi,persistentVolumeClaim,projected,rbd,scaleIO,secret,storageos}` | `checks/pod.go:judgeVolumeTypes` | API 원본 (종류 키가 있는지만 본다. 2.7의 경로로 이미 남는 키다) |
| `properties:spec.os.name` | `checks/pod.go:windows` (`pod.privilege-escalation`·`pod.seccomp-required`·`pod.capabilities-not-dropped`) | API 원본 (Pod OS. `windows`면 세 항목이 적용되지 않는다) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.{livenessProbe,readinessProbe,startupProbe}.{httpGet,tcpSocket}.host` | `checks/pod.go:judgeHostProbes` | API 원본 (프로브 대상 호스트만. exec 명령·경로·헤더는 남기지 않는다) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.lifecycle.{postStart,preStop}.{httpGet,tcpSocket}.host` | `checks/pod.go:judgeHostProbes` | API 원본 (훅 대상 호스트만) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.resources.limits.{cpu,memory}` | `checks/nsa.go:judgeResourceLimits` | API 원본 (컨테이너 limit. ephemeral 컨테이너는 API가 resources를 받지 않아 점검이 건너뛴다) |
| `properties:spec.resources.limits.{cpu,memory}` | `checks/nsa.go:judgeResourceLimits` | API 원본 (Pod 수준 limit) |
| `properties:spec.{containers,initContainers,ephemeralContainers}.env.name` | `checks/nsa.go:judgeSecretEnv` | API 원본 (환경 변수 이름. 값은 남기지 않는다) |
| `properties:spec.{initContainers,ephemeralContainers}.image` | `checks/nsa.go:judgeUnpinnedImage` | API 원본 (이미지 이름. 일반 컨테이너는 2.7) |
| `properties:spec.ingress.from` | `checks/nsa.go:judgeDefaultDeny` | API 원본 (NetworkPolicy 규칙에 피어가 있는지만 본다) |
| `properties:spec.egress.to` | `checks/nsa.go:judgeDefaultDeny` | API 원본 (NetworkPolicy 규칙에 피어가 있는지만 본다) |
| `properties:**.{$kubeseek_unknown,$kubeseek_partial}` | `checks/pod.go:withheld` | 수집기 표시 (가린 값. 점검은 판단 불가 `WITHHELD`로 본다) |
| `snapshot:collector.posture_fields` | `checks/evaluate.go:Evaluate` | 수집기 표시 (`kubeseek-posture-fields/v1`. 아래 설명) |

<!-- checks:end -->

- 점검은 `properties` 밖에서도 읽는다. 인벤토리 행의 라벨(Namespace의 `pod-security.kubernetes.io/enforce`, RBAC 객체의 `kubernetes.io/bootstrapping`, 컨트롤 플레인 Pod의 `tier`·`component`)과 소유자 참조(`owner_references`, `contracts/workload`가 읽음)다. 둘 다 모든 kind의 행에 남는 값이라 이 표의 대조 대상이 아니다.
- 이 칸의 필드를 남기는 수집기는 스냅샷 `collector.posture_fields`에 `kubeseek-posture-fields/v1`을 적는다. 이 표시가 없는 스냅샷에서는 이 필드가 없어도 "없음"이 아니라 "수집하지 않음"이다.
- 나머지 볼륨 종류(secret, configMap, persistentVolumeClaim, projected, csi, hostPath, ephemeral, azureFile, cephfs·cinder·flexVolume·iscsi·rbd·scaleIO·storageos, 클라우드 디스크)는 2.7의 경로로 이미 키가 남는다. 그래서 수집한 볼륨은 모두 종류 키를 하나 갖는다. 종류 키가 없는 볼륨은 이 수집기 이전의 스냅샷이거나 수집기가 모르는 새 종류다. 점검은 이를 판단 불가로 본다.
- Pod·템플릿 경로(`spec.template.spec.…`, `spec.jobTemplate.spec.template.spec.…`)도 같은 투영을 쓴다. 표에는 Pod 경로만 적는다.

## 3. 점검 결과

### 3.1 수집기 고유 값에 기대는 곳

| 대상 | 내용 | 처리 방향 |
|---|---|---|
| `$kubeseek_unknown`·`$kubeseek_partial` (`properties`·`field` 아래 여러 곳) | 기존 수집기가 부분 관측을 표시하는 고유 키다. 엔진은 이 키가 있으면 해당 구조를 미관측(U)으로 본다 | 수집 상태 값으로 옮긴다. 그 전까지 새 수집기는 이 표시를 쓰지 않으면 된다(완전 수집이면 표시가 없다) |
| `properties:{template,jobTemplate,…}` (`facts.WorkloadSpec`) | 기존 수집기는 워크로드를 `{metadata, template}`처럼 평탄화해 넣는다. 엔진은 `spec`이 없을 때 최상위 키를 읽는다 | 새 수집기는 원본 `spec`을 넣는다. 폴백은 레거시 입력용으로 둔다 |
| `properties:scenarioQuotaComputeCharge.**` (`operators.observedField`) | supplement 필드가 없으면 같은 이름을 `properties`에서 찾는다. 어느 수집기도 만들지 않는 키다 | **[계약 밖 의존 표시]** 판정 영향은 없다(값이 없으면 미관측). 엔진 쪽에서 폴백 대상을 점 경로 필드로 한정하면 사라진다 |
| `row:properties` 투영 | 기존 수집기는 Secret을 `{metadata, projection}`, ConfigMap을 `{metadata, config_keys, projection}`으로 넣는다 | 엔진은 `projection`·`config_keys`를 읽지 않는다. 4절 시험이 이를 고정한다 |
| `row:type_aliases` | 같은 uid를 여러 API 그룹(core `Event`·`events.k8s.io`)이 제공할 때 수집기가 붙인다 | 수집기가 discovery로 만든다 |
| `row:attacker_defined` (`facts.hostAccessEvidence`) | 엔진이 가상 공격자 Pod에 붙이는 내부 표시를 inventory 행 자리에서 읽는다 | **[계약 밖 의존 표시]** 입력 스키마가 이 키를 막지 않으면 수집 입력으로 판정을 바꿀 수 있다. 수집기는 이 키를 만들지 않는다. 엔진 쪽에서 내부 표시를 입력 행과 분리하면 사라진다 |
| `properties:spec.handler` (`facts.PodRuntime`) | RuntimeClass는 최상위 `handler`를 쓴다. `spec.handler`는 원본에 없는 경로다 | 판정 영향 없음(값이 없음) |

### 3.2 지금 입력에 없거나 비어 있는 계약 항목

| 항목 | 상태 | 판정 영향 |
|---|---|---|
| `properties:type` (Secret) | 이 저장소의 수집기는 보안상 넣지 않는다(Secret은 메타데이터만) | 해당 경로 U |
| `field:scenarioCapturedKubeletConfiguration.**` | API 수집으로는 Node 항목에 채울 수 없다. kube-system `kubelet-config` ConfigMap(참고용)이 있는 클러스터도 있다 | 노드별 실효값을 알 수 없어 해당 경로 U |
| `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.{variables,validations,matchConditions}.**` | VAP 식 일부를 비공개로 두는 입력이 있다 | 그 VAP가 걸리는 경로 U |
| `supplement:product_policy_sets.**` | `product_policy_sets`가 없는 입력이 있다 | Calico 정책을 볼 수 없다 |
| `snapshot:datasets["host.files"].items.**` | 노드 접근 없이는 경로가 `<not-collected>`다 | 호스트 파일 판정 U |
| `properties:spec.volumes.projected.defaultMode` | 2026-12-15 전 수집기 입력에는 없다 | 없으면 기본 권한(0644)으로 보아 토큰 읽기는 전처럼 T |
| `properties:status.addresses.{type,address}` (Node) | Node 행의 `status`에 `conditions`·`nodeInfo`만 있는 입력이 있다 | 노드 주소를 쓰는 판정 U. EXTERNAL_REACH에 필요 (`required-data.md` 3.8) |
| Service `status.loadBalancer` | Service 행에 `status`가 없는 입력이 있다. 엔진도 아직 읽지 않는다 | EXTERNAL_REACH에 필요 (`required-data.md` 3.8) |
| `properties:status.*` (Pod) | Pod 행에 `status`가 없는 입력이 있다 | `facts.PodStatus` 등은 `field:scenarioCELInput.value.object.status`로 보충한다. 네트워크 흐름 끝점(`network.go`)·축출(`relocate.go`)·집계 API 백엔드(`aggregation.go`)·웹훅 백엔드(`webhook.go`)도 `facts.PodStatus`로 읽는다. 수집기는 Pod status를 `properties`에 그대로 넣는 것이 맞다 |

### 3.3 "가려도 되는" 데이터를 읽는 곳

없다. 엔진은 env 값, Secret·ConfigMap `data`, kubeconfig 내용, 인증서·키 내용을 읽지 않는다. `TestMaskableDataUnread`가 이를 고정한다. 단 kubelet ConfigMap의 `data`는 수집기가 `scenarioCapturedKubeletConfiguration`으로 가공할 때 쓴다. 그래서 가공 전에 가리면 안 된다(`required-data.md` 4절).

## 4. 판정에 쓰면 안 되는 수집기 투영 표시

수집기 고유 표시에 판정을 기대지 않는다. 아래 경로를 읽는 코드가 들어오면 `TestCollectorMarkersUnread`가 실패한다.

<!-- forbidden:begin -->

| 경로 | 이유 |
|---|---|
| `properties:{projection,config_keys}.**` | 기존 수집기가 Secret·ConfigMap 투영 방식을 표시한 값이다. API 원본에는 없다 |
| `row:{observation_status,execution_verified,source_refs}.**` | 기존 수집기의 행 진단 값이다. 완전성은 `inventory.collections`의 수집 상태 값으로만 전달한다 |

<!-- forbidden:end -->

## 5. 범위 밖 읽기

아래는 4개 패키지 밖에서 입력을 읽는 곳이다. 이 계약과 시험의 대상이 아니다.

| 위치 | 읽는 것 | 비고 |
|---|---|---|
| `internal/wire` (`VerifySeal`) | 두 문서의 `integrity` | 봉인 검사. 수집기가 같은 규칙으로 봉인한다 |
| `internal/contract` (`Validate`) | 두 문서 전체 | 스키마 검사(`schemas/*.json`) |
| `internal/report/build.go` | `supplement:api_metadata` | 보고서 메타데이터. 판정에 쓰지 않는다 |
| `internal/report/controlplane.go` | `field:scenarioCapturedAwsAuth`, `properties:metadata.annotations["eks.amazonaws.com/role-arn"]` | EKS aws-auth 매핑(보고서 사실; 판정은 `operators/eks_authz.go`)과 SA별 IRSA 연결 역할(보고서 사실; 판정은 `facts/cloudidentity.go`) |
