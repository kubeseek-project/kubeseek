# contracts/ — 모듈 간 공용 계약

Go 모듈. JSON Schema + Go 타입 + 검증 함수. 다른 내부 모듈을 import 하지 않는다.

| 하위 | 계약 |
| --- | --- |
| `collector/` | snapshot·supplement·수집 범위·완전성 상태(COMPLETE/PARTIAL/거부/미지원/실패)·자산 결속(cluster·kind·namespace·name·UID·resourceVersion) |
| `report/` | 시나리오 결과·연결·위험도·추천 산출물 (`action-recommendations-v1.json`: 조치 추천 출력, `recommend-criteria-v1.json`: 추천 기준 파일. 둘 다 recommend 모듈이 검사) |
| `api/` | server ↔ dashboard OpenAPI |
| `native/` | helper 등록부 스키마 + wire 프로토콜 |
| `examples/` | 계약 시험 입력 (`ingest/engine-inputs.json`: 수집기 변환 결과를 엔진 시험이 읽는 공유 예제. `checks/`: 설정 점검 결과 형식 견본 `checks.json`과 그것이 묶인 `report.json`. 사람이 만든 견본이라 판정 결과가 아니며 화면·리더 시험에만 쓴다) |
| `checks/` | (Go) 설정 점검 결과 `checks.json`(`kubeseek.checks.v1`, 스키마 `report/checks-results-v1.json`) 읽기와 계약 검사(개수·결과·요약·통제 결과가 서로 맞는지), 두 결과의 비교(`Compare`: 새로 실패·해결됨·판정됨·판단 불가가 됨·사라짐). 판정하지 않는다. CLI와 서버가 같은 코드를 쓴다 |
| `wire/` | (Go) canonical JSON·digest·seal·입력 크기 제한 |
| `observation/` | (Go) snapshot/supplement 리더 — 스키마 검증·자산 결속. 엔진 입력과 수집기 자체 검사가 같은 코드를 쓴다 |
| `exceptions/` | (Go) 위험 수용 파일 `kubeseek.exceptions.v1`(스키마 `report/exceptions-v1.json`) 읽기와 판정 뒤 적용. 판정은 바꾸지 않고 성립 경로를 수용·일부 수용·열림으로, 설정 점검의 실패 객체를 수용으로 표시한다(`Apply`, `ApplyChecks`, 통과율 셈 `Tallies`). CLI와 서버가 같은 코드를 쓴다(형식: `cli/README.md`) |
| `schema/` | (Go) `collector/`·`native/` 스키마 컴파일·검증. 엔진은 시나리오 스키마도 같은 함수로 검사한다 |

이벤트·관측을 구성상 TRUE 나 실행 성공으로 자동 변환하는 필드를 두지 않는다. 같은 UID/RV의 상충 사실은 덮어쓰지 않고 노출한다. Go 패키지는 입력 형식만 다루며 판정하지 않는다.
