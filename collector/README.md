# collector/ — API 수집기와 노드 입력 변환

엔진(`engine/`)의 입력인 snapshot(`kubeseek.snapshot.v1`)과 supplement(`kubeseek.scenario-supplement.v2`)를 만듭니다. Go 모듈 `github.com/kubeseek-project/kubeseek/collector`이고, 내부 모듈 중에는 `contracts`만 import합니다.

| 하위 | 내용 |
| --- | --- |
| `cmd/kubeseek-collector` | 수집 CLI (`collect`) |
| `internal/kubeapi` | 표준 라이브러리만 쓰는 kubeconfig/HTTPS GET 클라이언트 |
| `internal/collect` | 대상 kind 목록, 페이지 수집, snapshot/supplement 구성 (`fakeapi`: 시험용 API) |
| `pkg/ingest` | API 원본을 엔진 입력으로 바꾸는 공용 변환: 제어부 mirror Pod의 허용 플래그(`scenarioCapturedComponentOptions`)와 `network.external_endpoints` |

## 사용법

~~~sh
go -C collector build ./cmd/kubeseek-collector
./kubeseek-collector collect --out snapshot.json --supplement-out supplement.json [--kubeconfig FILE] [--context NAME]
~~~

- **API 접근:** GET만 보내며, 노드 접속이나 에이전트 설치는 하지 않습니다.
- **점검:** `target`은 요청 없이 대상과 자격 증명 요약(종류, 계정, 만료일; 값은 제외)을, `check`는 거기에 API 서버 응답과 종류별 읽기 권한(종류마다 1개 GET)을 JSON으로 씁니다. `kubeseek doctor`가 씁니다.
- **보안상 수집하지 않는 값:** Secret 값·type, ConfigMap 데이터, Pod 로그, env 값처럼 민감한 값은 엔진이 읽더라도 수집하지 않습니다.
- **자기 객체:** KubeSeek Pod 안에서는 `KUBESEEK_SELF_NAMESPACE`, `KUBESEEK_SELF_SERVICE_ACCOUNT`로 자기 신원을 알고, `--exclude-self`면 그 SA와 그 SA로 도는 워크로드를 수집에서 뺍니다.

## 엔진과의 경계

- **스스로 검사:** 출력은 `github.com/kubeseek-project/kubeseek/contracts/observation`(엔진과 같은 리더)으로 읽어 다시 검사합니다.
- **공유 예제:** `pkg/ingest`가 만든 결과는 [`contracts/examples/ingest/engine-inputs.json`](../contracts/examples/ingest/engine-inputs.json)에 고정합니다. 엔진 시험(`engine/internal/operators`)이 같은 파일을 읽습니다.
- **입력 계약:** 엔진이 읽는 필드 목록은 [`engine/docs/input-contract.md`](../engine/docs/input-contract.md)입니다. `internal/collect`의 `TestContractPropertiesCovered`가 수집 투영을 이 문서와 대조하므로, CI `go:collector`는 이 문서가 바뀌어도 다시 돕니다.
- **예제 갱신:** 변환을 의도적으로 바꿨다면 `KUBESEEK_UPDATE_EXAMPLES=1 go -C collector test ./pkg/ingest`로 예제를 다시 씁니다.
