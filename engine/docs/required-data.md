# 판정 필수 데이터와 마스킹 계약

이 문서는 엔진 판정에 꼭 필요한 데이터와 가려도 되는 데이터를 나눈다. 엔진에 아직 들어오지 않은 필수 데이터는 데이터셋 이름과 필드 형식을 정한다. 이후 엔진의 노드별 kubelet 판정과 EXTERNAL_REACH 시나리오는 3.7·3.8의 형식을 그대로 읽는다.

- 엔진이 지금 읽는 입력 전체 목록은 [`input-contract.md`](input-contract.md)에 있다. 아래의 `계약 항목`은 그 문서의 표기를 따른다.
- 판정 의미는 바꾸지 않는다. 3절의 새 데이터셋은 엔진이 아직 읽지 않는다. 엔진이 읽기 시작할 때 `input-contract.md` 표에 행을 추가한다.

## 0. 원칙

1. 미수집은 U, 확인된 부재는 F다. 이 경계는 `inventory.collections`의 수집 상태 값으로만 전달한다.
2. **필수 데이터를 가리면 판정이 깨진다.** 가린 값이 "없음"처럼 보이면 엔진은 확인된 부재로 읽는다. 그러면 U여야 할 경로가 F가 된다. 예: 보고용으로 `envFrom`을 nil로 만든 입력을 엔진은 "Secret 참조 없음"으로 읽는다.
3. 필수 데이터를 얻지 못했으면 지우지 말고 상태로 알린다. 객체 단위는 `inventory.collections`의 상태, 값 단위는 3.6의 `state`다.
4. 가려도 되는 데이터는 값을 바꾸거나 지워도 된다. 엔진은 읽지 않는다. 이는 시험(`TestMaskableDataUnread`)으로 고정했다.
5. 수집기 고유 표시(`projection: metadata-only` 등)에 판정을 기대지 않는다(`input-contract.md` 4절).

## 1. 필수 데이터 (가리면 판정이 깨짐)

| 데이터 | 계약 항목 | 판정에 쓰는 곳 | 가리거나 빼면 | 현재 입력 |
|---|---|---|---|---|
| 부모 있는 Pod·ReplicaSet·Job을 포함한 전체 워크로드 | `kind:{Pod,ReplicaSet,Job,…}`, `row:owner_references.**` | 실행 위치·재생성 소유자·자격증명 보유 | 컨트롤러가 만든 Pod 경로가 사라짐 → 잘못된 F | 있음 |
| Pod status (phase, conditions, podIP, containerStatuses, deletionTimestamp) | `properties:status.**`, `field:scenarioCELInput.value.object.status.**`, `properties:metadata.deletionTimestamp` | 실행 중 여부·준비 상태·종료 중 여부·트래픽 대상 | 실행 상태 미관측 | supplement `scenarioCELInput`에만 있음 |
| volume·envFrom·env의 Secret/ConfigMap 참조 이름 | `properties:spec.{containers,…}.env.valueFrom.**.name`, `…envFrom.**.name`, `properties:spec.volumes.**` | 노드·Pod가 닿는 Secret 범위, 토큰 마운트 | 참조 없음으로 읽혀 잘못된 F | 있음 |
| securityContext, serviceAccountName(없으면 폐기 예정 필드 `serviceAccount`), nodeName, hostPath 경로·readOnly, hostPID·hostNetwork·hostIPC | `properties:spec.securityContext.**`, `properties:spec.{…}.securityContext.**`, `properties:spec.{serviceAccountName,serviceAccount,nodeName,host*}`, `properties:spec.volumes.hostPath.**`, `…volumeMounts.readOnly` | 호스트 제어·호스트 쓰기·자격증명 | 판정 불가 | 있음 |
| Secret `type`과 SA annotation | `properties:type`, `properties:metadata.annotations["kubernetes.io/service-account.{name,uid}"]` | SA 토큰 Secret 판별, SA uid 대조(다르면 무효 토큰) | U | **없음** |
| 클러스터 네트워크 정책 (ANP·BANP·CNP, Calico NP·GNP·HostEndpoint) | `supplement:product_policy_sets.**` (Calico), 새 kind (3.2) | 네트워크 도달 판정 | 정책을 못 보면 허용으로 오판할 수 있음 → 지금은 U | Calico는 입력에 따라 있음, ANP 계열 없음 |
| `--admission-control-config-file`·`--authentication-config` 내용 | `snapshot:datasets["cluster.admission_configuration"].**` (PodSecurity 부분을 읽음), `snapshot:datasets["cluster.authentication_configuration"].**` (`anonymous` 부분을 읽음) (3.3) | PSA 면제·익명 인증 조건 | U (probe·모델로 대체 중) | **없음** (`cluster.admission_configuration`은 모두 unresolved) |
| 컴포넌트 실행 인자 | `snapshot:datasets["components.process_arguments"].**`, `field:scenarioCapturedComponentOptions.**` | 인가 모드, admission 플러그인, feature gate | U | mirror Pod command로 일부 |
| 컨테이너 실효 uid (이미지 USER) | 새 데이터셋 (3.4) | privileged = 호스트 root | U | **없음** |
| ValidatingAdmissionPolicy 식 전체 (variables, validations, matchConditions) | `properties:spec.{variables,validations,matchConditions}.**`, `field:{scenarioCELInput,scenarioPolicyWriteSource}.value.object.spec.**` | VAP 허용·거부 판정 | U | 일부 비공개 |
| 노드별 kubelet 실효 설정 (`authentication.anonymous.enabled`, `authorization.mode`, `staticPodPath`, `enableDebuggingHandlers`) | `field:scenarioCapturedKubeletConfiguration.**` (Node 항목, 3.7) | 익명 kubelet·static Pod·디버깅 핸들러 경로 | U. 공유 ConfigMap 값을 노드 값으로 쓰면 오판 | Node 항목에는 없음. 공유 ConfigMap에만 있는 클러스터가 있음 |
| kubelet 포트 | `properties:status.daemonEndpoints.kubeletEndpoint.Port`, `field:scenarioCapturedKubeletConfiguration.value.{settings,field_states}.port` (Node 항목) | kubelet 엔드포인트 도달 판정의 대상 포트(네트워크 정책 포트 대조). 우선순위 Node status → kubelet 설정 `port` → 기본 10250 | 기본값으로 판정하게 되어 포트가 바뀐 클러스터에서 오판 가능 | **없음** (Node `status`에 `nodeInfo`·`conditions`만 있음. supplement 점 경로 필드로만 있음) |
| 노드 주소 (ExternalIP·InternalIP)와 Service LoadBalancer status | `properties:status.addresses.**`, 새 데이터셋 (3.8) | 노드 도달, EXTERNAL_REACH | U | **없음** (Node·Service status 미수집) |
| 집계·확장 API, admission 설정 객체, RBAC 전체 | `input-contract.md` 2.7·2.8 | 해당 연산자 | U | 있음 |

## 2. 가려도 되는 데이터

엔진은 아래 경로를 읽지 않는다. 수집기는 이 값을 가리거나 지워도 된다. 엔진 코드가 이 경로를 읽기 시작하면 `TestMaskableDataUnread`가 실패한다.

<!-- maskable:begin -->

| 경로 | 데이터 | 비고 |
|---|---|---|
| `properties:{data,stringData,binaryData}.**` | Secret·ConfigMap 내용 | 4절 예외: kubelet ConfigMap은 가공 뒤에 가린다 |
| `field:scenarioCELInput.value.object.{data,stringData,binaryData}.**` | CEL 입력 객체 안의 Secret·ConfigMap 내용 | 같음 |
| `properties:**.env.value` | 컨테이너 env 값 | 참조 이름(`valueFrom`)은 필수 |
| `field:**.env.value` | CEL 입력 객체 안의 env 값 | 같음 |
| `properties:**.{client-certificate-data,client-key-data,certificate-authority-data,token,password}` | kubeconfig·자격증명 내용 | |
| `snapshot:**.{client-certificate-data,client-key-data,certificate-authority-data,token,password}` | 노드 수집 kubeconfig 내용 | 노드 수집기가 kubeconfig를 읽더라도 엔진에는 넘기지 않는다 |
| `properties:status.certificate` | CSR로 발급된 인증서 | |
| `properties:spec.request` | CSR PEM 본문 | |
| `snapshot:**.certificateAuthority` | 설정 파일 안의 CA 인증서 (AuthenticationConfiguration `jwt[].issuer.certificateAuthority`) | 3.3 |

<!-- maskable:end -->

아래는 부분적으로만 가릴 수 있다.

- 컨테이너 `command`·`args`: 비밀값 형태의 인자 값(`--token=…`, `--password=…`)은 가려도 된다. 컨트롤플레인 컴포넌트의 판정용 인자(`--authorization-mode`, `--enable-admission-plugins`, `--disable-admission-plugins`, `--admission-control`, `--feature-gates`, `--use-service-account-credentials`, `--anonymous-auth`, `--authentication-config`, `--admission-control-config-file`, `--authorization-config`)는 가리면 안 된다.
- Secret·ConfigMap 이름과 key 이름은 가리면 안 된다. 참조 대조에 쓴다.

## 3. 필수 항목 상세와 형식 제안

### 3.1 Secret `type`과 SA annotation

- 요구: Secret 행의 `properties`에 `type`과 `metadata.annotations`를 넣는다. annotation 중 판정에 쓰는 것은 `kubernetes.io/service-account.name`과 `kubernetes.io/service-account.uid`다. 엔진(`facts.secretTokenHolders`)은 uid가 현재 SA의 uid와 다르면 그 레거시 토큰을 무효로 본다. 따라서 uid annotation도 가리면 안 된다. `data`·`stringData`는 지운다.
- 형식: 새 데이터셋 없이 inventory 행을 그대로 쓴다.

```json
{"kind": "Secret", "properties": {
  "metadata": {"name": "app-token", "namespace": "shop", "annotations": {
    "kubernetes.io/service-account.name": "app", "kubernetes.io/service-account.uid": "…"}},
  "type": "kubernetes.io/service-account-token"}}
```

- 현 입력: 이 저장소의 수집기는 Secret `type`과 SA annotation을 보안상 넣지 않는다.
- Secret을 PartialObjectMetadata로 받으면 annotation은 남고 `type`은 빠진다. 전체 객체를 받은 뒤 `data`만 지운다.

### 3.2 클러스터 네트워크 정책

- 요구:
  - `policy.networking.k8s.io`의 AdminNetworkPolicy·BaselineAdminNetworkPolicy(v1alpha1)와 ClusterNetworkPolicy(v1alpha2)를 inventory kind로 수집한다. 컬렉션 키는 `K8S::policy.networking.k8s.io::<Kind>`, `properties`는 객체 원본(`spec` 전체)이다.
  - Calico NetworkPolicy·GlobalNetworkPolicy·HostEndpoint는 기존 `product_policy_sets` 형식(`profile: calico-policy-set-v1`)을 쓴다. `collections.{networkpolicies,globalnetworkpolicies,hostendpoints}`의 각 값은 `{apiVersion, kind, state, items[]}`이고 `items`는 객체 원본이다.
- API가 제공되지 않으면(CRD 미설치) 컬렉션 상태를 `API_NOT_SERVED`로 둔다. 이때 정책 없음은 확정 부재다. 수집하지 않았으면 `NOT_COLLECTED_BY_SCOPE`다.
- 엔진은 아직 ANP·BANP·CNP·HostEndpoint를 읽지 않는다(`input-contract.md` 2.8 `kind` 표 참고).
- 수집기는 해당 리소스를 수집 대상에 넣는다.

### 3.3 apiserver 설정 파일 내용

`--admission-control-config-file`(AdmissionConfiguration)과 `--authentication-config`(AuthenticationConfiguration)의 내용이다. 같은 형식으로 `--authorization-config`도 받을 수 있다.

엔진이 지금 읽는 범위는 다음과 같다.

- `cluster.admission_configuration`: `facts.PodSecurityConfiguration`이 PodSecurity 플러그인 설정을 읽는다. 읽는 값은 다음과 같다.
  - `resolution.status`, `content.state`
  - `plugins[].{name,path}`
  - 인라인 `configuration`, 또는 `referenced_files[]`(`plugin`·`path`·`content.state`)가 가리키는 파일의 `defaults.{enforce,enforce-version}`, `exemptions.{usernames,namespaces,runtimeClasses}`
- 판정 사용법은 다음과 같다.
  - 면제 namespace·RuntimeClass·요청 사용자는 허용으로 본다.
  - 라벨 없는 namespace에는 `defaults.enforce`(와 버전)를 적용한다.
  - apiserver 인스턴스 하나라도 unresolved이거나 인스턴스끼리 값이 다르면 U다.
- `cluster.authentication_configuration`: `facts.authConfigAnonymous`(`AnonymousState`가 씀)가 `resolution.status`, `content.state`, `content.value.anonymous.enabled`, `content.value.anonymous.conditions[].path`를 읽는다. 내용이 수집되면 플래그 데이터셋 `cluster.anonymous_authentication` 대신 이 값으로 익명 인증 상태를 정한다.
  - `enabled: false` → DISABLED
  - `enabled`이고 conditions 없음 → ENABLED
  - conditions가 health 경로(`/livez` 등)뿐 → API 리소스 요청에는 DISABLED
  - conditions에 `/api`·`/apis` 경로가 있음 → UNRESOLVED
  - 인스턴스끼리 다름 → UNRESOLVED
- authorization 설정은 아직 읽지 않는다. 지금은 참조 여부만 읽는다(`field:scenarioCapturedComponentOptions.value.{authentication,authorization}_config_reference_state`).

- 데이터셋: `cluster.admission_configuration`(기존 이름. API 수집만으로는 내용을 얻지 못해 unresolved 행이다), `cluster.authentication_configuration`(새 이름). apiserver 인스턴스마다 한 행이다.

```json
{
  "metadata": {"name": "<node-uid>:kube-apiserver:0", "uid": "<node-uid>:kube-apiserver:0"},
  "labels": {"component": "kube-apiserver"},
  "node_uid": "<node-uid>",
  "flag": "--admission-control-config-file",
  "path": {"state": "PRESENT", "value": "/etc/kubernetes/admission.yaml", "source": "PROCESS_CMDLINE"},
  "content": {"state": "PRESENT", "source": "CONFIG_FILE", "sha256": "…",
              "value": {"apiVersion": "apiserver.config.k8s.io/v1", "kind": "AdmissionConfiguration", "plugins": [ … ]}},
  "referenced_files": [
    {"plugin": "PodSecurity", "path": "/etc/kubernetes/psa.yaml",
     "content": {"state": "PRESENT", "source": "CONFIG_FILE", "sha256": "…", "value": { … }}}
  ],
  "resolution": {"status": "resolved"},
  "source_refs": ["node:<node-uid>", "file:<node-uid>:admission_configuration"]
}
```

- `content.value`는 파일을 파싱한 객체 그대로다. 플러그인 설정이 `path`로 다른 파일을 가리키면 `referenced_files`에 같은 형식으로 넣는다.
- 플래그가 없으면 `path.state: "ABSENT"`, `content.state: "ABSENT"`다. 이는 확인된 부재다(기본값 적용).
- 관리형 컨트롤플레인처럼 읽을 수 없으면 `NOT_OBSERVED`다. 엔진은 U로 두고 admission probe(`kubeseek.admission-probes.v1`)나 모델 결정을 쓴다.
- 가림: AuthenticationConfiguration의 `jwt[].issuer.certificateAuthority`(PEM)는 가려도 된다. `anonymous`(enabled, conditions)와 `jwt[].claimMappings`·`claimValidationRules`·`userValidationRules`는 가리면 안 된다.
- 이 파일들은 API로 얻을 수 없다. 노드 수집기가 필요하다.

### 3.4 컨테이너 실효 uid

Kubernetes에서 컨테이너의 실효 uid는 컨테이너 `securityContext.runAsUser` → Pod `securityContext.runAsUser` → 이미지 설정 `USER` 순으로 정해진다. 이미지에 `USER`가 없으면 root(uid 0)다. 앞의 두 값은 이미 계약에 있다. 이미지 `USER`만 없다.

- 1순위 출처: Pod status `containerStatuses[].user.linux.{uid,gid,supplementalGroups}`. 런타임이 실제로 쓴 값이다. KEP-3619(SupplementalGroupsPolicy) 기능이 켜진 노드에서만 채워진다. Pod status 원본으로 받는다. 현 supplement에는 Node의 `status.features.supplementalGroupsPolicy` 필드가 이미 있다(엔진은 아직 읽지 않음).
- 2순위 출처: 이미지 설정. 데이터셋 `images.config_users`, 이미지 digest마다 한 행이다.

```json
{
  "metadata": {"name": "sha256:…", "uid": "sha256:…"},
  "image": "docker.io/library/nginx:1.27",
  "image_id": "docker.io/library/nginx@sha256:…",
  "platform": "linux/amd64",
  "user": {"state": "PRESENT", "value": "101:101", "source": "IMAGE_CONFIG"},
  "uid": {"state": "PRESENT", "value": 101},
  "gid": {"state": "PRESENT", "value": 101},
  "resolution": {"status": "resolved"}
}
```

- `user.value`는 이미지 설정의 `USER` 문자열 그대로다. 이름(`nginx`)이면 이미지의 `/etc/passwd`로 uid를 풀어야 한다. 풀지 못하면 `uid.state: "NOT_OBSERVED"`다.
- `USER`가 비어 있으면 `user.state: "ABSENT"`이고 `uid`는 `{"state": "PRESENT", "value": 0}`이다(확인된 root).
- Pod와의 연결은 `containerStatuses[].imageID`(digest)로 한다. 템플릿(Deployment 등)은 이미지 참조만 있으므로 같은 참조의 digest가 하나로 정해질 때만 쓴다.
- 런타임 관측으로 실행 중인 프로세스 uid를 보강할 수는 있다. 그 값은 관측 근거로만 받는다.

### 3.5 ValidatingAdmissionPolicy 식 전체

- 요구: VAP·MutatingAdmissionPolicy와 바인딩의 `spec`을 가리지 않고 그대로 넣는다. `variables[].expression`, `validations[].{expression,message,messageExpression,reason}`, `matchConditions[].expression`, `auditAnnotations`, `failurePolicy`, `paramKind`, `matchConstraints`(`matchPolicy`, `namespaceSelector`, `objectSelector`, `resourceRules[].{apiGroups,apiVersions,operations,resources,resourceNames,scope}` 포함), 바인딩의 `paramRef`·`matchResources`(같은 하위 필드)·`validationActions`가 대상이다. Webhook 설정의 `rules[].resourceNames`도 같다. CEL 식은 Secret이 아니다.
- 형식: 새 데이터셋 없이 inventory 행과 `scenarioCELInput`·`scenarioPolicyWriteSource`를 그대로 쓴다. 식 전체를 받으면 `scenarioAdmissionCEL`의 모든 식이 `PRESENT`다.
- 이유: "호출자 × 대상 SA × 리소스 × 작업" 허용목록처럼 쓰는 VAP는 식이 비공개면 판정할 수 없고, 허용으로 가정하면 오탐이 난다.
- API 원본에 식 전체가 있다.

### 3.6 데이터셋 공통 형식

3.3·3.4·3.8의 데이터셋은 기존 snapshot 데이터셋의 모양을 따른다. 3.7은 기존 supplement 필드를 쓰므로 그 필드의 어휘(`field_states`)를 따른다.

```json
{"collection": {"status": "complete", "coverage": "complete", "scope": "cluster",
                "cluster_id": "k8s:…", "fields_complete": true, "source_refs": ["…"]},
 "items": [ {"metadata": {"name": "…", "uid": "…"}, "labels": {}, "source_refs": ["…"],
             "resolution": {"status": "resolved", "reason": null}, "…": "…"} ]}
```

값 하나는 `{"state", "value", "source"}`로 쓴다.

| `state` | 뜻 | 엔진 해석 |
|---|---|---|
| `PRESENT` | 출처에 값이 명시돼 있다 | 그 값 |
| `ABSENT` | 출처를 완전히 읽었고 값이 없다 | 확인된 부재. 기본값은 엔진이 버전·출처로 정한다 |
| `NOT_OBSERVED` | 읽지 못했다 | U |
| `CONFLICT` | 출처마다 값이 다르다 | U (`block_on_observed_conflict`). `observations[]`에 출처별 값을 둔다 |

`source` 값은 다음 중 하나다: `PROCESS_CMDLINE`, `CONFIG_FILE`, `STATIC_POD_MANIFEST`, `MIRROR_POD_SPEC`, `KUBELET_CONFIGZ`, `API_OBJECT`, `IMAGE_CONFIG`. 출처 필드가 없으면 `LEGACY_COLLECTOR`로 해석한다(하위 호환).

수집기는 기본값을 채우지 않는다. 기본값은 설정 출처(명령행 플래그 또는 config 파일)와 컴포넌트 버전에 따라 다르기 때문이다. 기본값 해석은 엔진이 한다.

### 3.7 노드별 kubelet 실효 설정: Node 항목의 `scenarioCapturedKubeletConfiguration`

엔진은 이미 노드별 값을 이 자리에서 읽는다. `operators.nodeKubeletSetting`이 **Node** supplement 항목의 `scenarioCapturedKubeletConfiguration` 필드를 읽는다. `kube-system/kubelet-config` ConfigMap에 붙은 같은 필드는 `clusterKubeletSetting`이 참고용으로만 읽고, 노드 실효값으로 쓰지 않는다. 그래서 새 데이터셋을 만들지 않고 이 필드를 노드마다 채우는 것을 형식으로 정한다. 형식이 둘이 되면 엔진이 어느 쪽을 믿을지 다시 정해야 하기 때문이다.

- 데이터셋(필드) 이름: supplement `items[]`의 Node 항목, `fields.scenarioCapturedKubeletConfiguration`
- 프로필 이름: `kubelet-config-node-v1` (현 공유 ConfigMap용은 `kubelet-config-public-v1`)

```json
{
  "api_key": "v1/nodes",
  "resource_ref": {"cluster_id": "k8s:…", "apiVersion": "v1", "kind": "Node", "namespace": "", "name": "worker-1", "uid": "<node-uid>"},
  "resource_version": "<Node resourceVersion>",
  "fields": {
    "scenarioCapturedKubeletConfiguration": {
      "state": "PRESENT",
      "binding": {"kind": "Node", "name": "worker-1", "uid": "<node-uid>", "resourceVersion": "<Node resourceVersion>"},
      "value": {
        "profile": "kubelet-config-node-v1",
        "settings": {
          "authentication.anonymous.enabled": false,
          "authorization.mode": "Webhook",
          "staticPodPath": ""
        },
        "field_states": {
          "authentication.anonymous.enabled": "PRESENT",
          "authorization.mode": "PRESENT",
          "staticPodPath": "PRESENT",
          "enableDebuggingHandlers": "ABSENT_IN_API"
        },
        "field_sources": {
          "authentication.anonymous.enabled": "CONFIG_FILE",
          "authorization.mode": "CONFIG_FILE",
          "staticPodPath": "CONFIG_FILE",
          "enableDebuggingHandlers": "CONFIG_FILE"
        },
        "config_file": "/var/lib/kubelet/config.yaml",
        "kubelet_version": "v1.36.6",
        "defaults_inferred": false,
        "runtime_effective_configuration_inferred": false
      }
    }
  }
}
```

- `settings`·`field_states`의 키는 KubeletConfiguration 필드 경로다. 현 필드와 같은 키를 쓴다. 필수 키는 `authentication.anonymous.enabled`, `authorization.mode`, `staticPodPath`, `enableDebuggingHandlers`다. `featureGates`·`port`(엔진이 읽음), `readOnlyPort`, `authentication.webhook.enabled`는 있으면 넣는다. `port`는 Node `status.daemonEndpoints.kubeletEndpoint.Port`가 없을 때 kubelet 엔드포인트 포트로 쓰인다(`facts.KubeletEndpoint`).
- `field_states` 값: `PRESENT`(값 있음), `ABSENT_IN_API`(출처를 다 읽었고 값 없음 = 3.6의 `ABSENT`), `NOT_OBSERVED`, `CONFLICT`. 앞의 둘은 현 필드가 이미 쓰는 값이다. 엔진은 `PRESENT`가 아니면 그 키를 쓰지 않는다(`kubeletConfigSetting`).
- `field_sources`·`config_file`·`kubelet_version`은 새 선택 필드다. 없으면 `LEGACY_COLLECTOR`로 해석한다.
- `binding`은 이 값을 읽은 Node다. 엔진 바인더(`observation.fieldBindings`)가 uid·name·resourceVersion을 inventory Node와 대조한다. 노드가 교체되면 값이 붙지 않는다.
- 실효값 규칙: 명령행 플래그(`--anonymous-auth`, `--authorization-mode`, `--pod-manifest-path` 등)가 config 파일보다 우선한다. 플래그로 정해졌으면 `field_sources`가 `PROCESS_CMDLINE`이다. 플래그와 파일 값이 다르면 플래그 값을 쓴다. 출처 안에서 값을 정할 수 없으면 `CONFLICT`다.
- kubeadm 클러스터에서는 보통 staticPodPath가 컨트롤플레인만 `/etc/kubernetes/manifests`이고 워커는 `""`다. 공유 ConfigMap으로는 이런 노드 사이 차이를 알 수 없다.
- 이 필드가 없는 노드에서는 `kubeletConfigSetting`이 값을 주지 않아 해당 경로가 U다.
- 엔진이 지금 노드별로 읽는 키는 `authentication.anonymous.enabled`(`authnAnonymous`), `staticPodPath`(`staticManifestConsumed`), `featureGates`(`facts.kubeletGate`), `port`(`facts.KubeletEndpoint`), `authorization.mode`(`kubeletAnonymousAuthorized`)다. `authorization.mode`는 다음처럼 쓴다. `AlwaysAllow`면 kubelet이 받은 익명 요청을 허용한다. `Webhook`이면 RBAC로 `system:anonymous`의 `nodes/proxy`(또는 경로별 `stats`·`metrics`·`log`·`spec` 하위 리소스) 권한을 판정한다. 관측하지 못하면 U다. `enableDebuggingHandlers`는 아직 읽지 않는다. 읽기 시작할 때 `input-contract.md`에 추가한다.
- 노드 수집기가 kubelet config 파일 내용과 kubelet cmdline을 읽어 이 필드로 옮긴다. 다른 출처로 API의 `/api/v1/nodes/<node>/proxy/configz`(실효 설정, `KUBELET_CONFIGZ`)가 있다. 이 경로는 `nodes/proxy` 권한이 필요하다. 이 권한은 강한 권한이라 이 저장소의 수집기는 쓰지 않는다.

### 3.8 노드 주소와 Service LoadBalancer: `network.external_endpoints`

EXTERNAL_REACH 시나리오가 이 형식을 읽는다. 원본은 API 객체다.

- Node `status.addresses[]` (`type`: ExternalIP, InternalIP, Hostname, ExternalDNS, InternalDNS)
- Service `spec.type`, `spec.externalIPs`, `spec.ports[].{port,nodePort,protocol}`, `spec.loadBalancerSourceRanges`, `spec.externalTrafficPolicy`, `status.loadBalancer.ingress[].{ip,hostname,ipMode,ports}`

먼저 원본을 inventory `properties`에 그대로 넣는다. 현 입력은 Node `status`에 `conditions`·`nodeInfo`만 있고 Service에는 `status`가 없다. 그다음 수집기 공용 가공(`collector/pkg/ingest`)이 아래 데이터셋을 만든다. 엔진은 데이터셋을 읽고, 원본은 대조용으로 둔다.

```json
{
  "metadata": {"name": "lb:<service-uid>:0", "uid": "lb:<service-uid>:0"},
  "endpoint_kind": "LOAD_BALANCER_INGRESS",
  "address": {"state": "PRESENT", "value": "203.0.113.10", "source": "API_OBJECT"},
  "hostname": {"state": "ABSENT", "source": "API_OBJECT"},
  "address_type": "LoadBalancerIP",
  "ip_mode": "VIP",
  "service_ref": {"apiVersion": "v1", "kind": "Service", "namespace": "shop", "name": "web", "uid": "<service-uid>"},
  "node_uid": null,
  "ports": [{"port": 443, "protocol": "TCP", "node_port": 31443}],
  "source_ranges": ["0.0.0.0/0"],
  "external_traffic_policy": "Cluster",
  "resolution": {"status": "resolved"},
  "source_refs": ["api:v1/services"]
}
```

| `endpoint_kind` | 한 행의 단위 | 주요 값 |
|---|---|---|
| `NODE_ADDRESS` | Node 주소 하나 | `node_uid`, `address_type`(ExternalIP·InternalIP·Hostname·ExternalDNS·InternalDNS), `address` 또는 `hostname` |
| `NODE_PORT` | NodePort·LoadBalancer Service의 포트 하나 | `service_ref`, `ports[].node_port`, `external_traffic_policy`. 열리는 노드 주소는 `NODE_ADDRESS` 행과 kube-proxy `nodePortAddresses`로 정한다 |
| `LOAD_BALANCER_INGRESS` | `status.loadBalancer.ingress[]` 하나 | `address`(ip) 또는 `hostname`, `ip_mode`, `ports`, `source_ranges` |
| `SERVICE_EXTERNAL_IP` | `spec.externalIPs[]` 하나 | `address`, `service_ref`, `ports` |

- LoadBalancer Service인데 `status.loadBalancer.ingress`가 비어 있으면 프로비저닝 전이다. 행을 만들지 않고 Service 컬렉션이 COMPLETE면 확인된 부재다.
- hostname만 있으면(클라우드 LB) `address.state: "NOT_OBSERVED"`로 둔다. DNS 해석은 클러스터 사실이 아니다.
- 이 데이터셋은 주소만 적는다. 인터넷에서 그 주소에 닿는지는 클러스터 밖의 사실이다. 엔진은 지금처럼 EXTERNAL_NETWORK_FILTER 가정이나 모델로 다룬다.
- Node·Service status를 지우지 않은 원본으로 받는다.

## 4. 가공 전에 가리면 안 되는 원본

아래 원본은 엔진이 직접 읽지 않는다. 하지만 수집기가 엔진 입력을 만들 때 쓴다. 가공(수집기 공용 패키지)을 마친 뒤에만 가린다.

| 원본 | 가공 결과 (엔진이 읽는 것) |
|---|---|
| kube-system `kubelet-config` ConfigMap의 `data.kubelet` | `field:scenarioCapturedKubeletConfiguration.**` |
| kube-system `coredns` ConfigMap의 `data.Corefile` | `scenarioCapturedCoreDNS` (엔진은 아직 읽지 않음) |
| 컨트롤플레인 mirror Pod의 `spec.containers[].command`·`args` | `field:scenarioCapturedComponentOptions.**`, `snapshot:datasets["components.process_arguments"].**` |
| 노드의 apiserver·kubelet 설정 파일 | 3.3·3.7 데이터셋 |

## 5. 현재 코드와 대조한 결과

`internal/contract/inputs_test.go`로 확인한 결과다.

- 2절 "가려도 되는 데이터"를 읽는 엔진 코드는 없다.
- 1절 필수 데이터 가운데 엔진이 이미 읽는 것은 모두 `input-contract.md`의 계약 항목에 있다. 3.3의 authorization 설정, 3.4·3.8의 새 데이터셋, ANP 계열 kind, Service `status.loadBalancer`, kubelet `enableDebuggingHandlers`는 엔진이 아직 읽지 않는다. 엔진이 읽기 시작할 때 계약에 추가한다.
- 엔진은 kubelet 설정을 Node 항목에서 노드별로 읽고, 공유 ConfigMap은 참고용으로만 읽는다(`operators/host.go`의 `nodeKubeletSetting`·`clusterKubeletSetting`). 기존 수집기가 Node 항목을 채우지 않을 뿐이다. 3.7은 이 동작에 맞춘 형식이다.
