# engine/ — 평가 엔진

기본 카탈로그는 DEFAULT_382이고, 내장 시나리오 ID는 KubeSeek-0NN입니다.

- **정의·정책·시나리오 스키마:** `scenarios` 모듈에서 읽습니다.
- **입력·등록부 스키마, wire, snapshot/supplement 리더:** `contracts` 모듈에서 읽습니다. 경로는 `github.com/kubeseek-project/kubeseek/contracts/{schema,wire,observation}`입니다.
- **판정 로직:** 이 모듈에만 있습니다.
- **수집기:** 이 모듈에 없습니다. `collector`에 있습니다.
- **사용자 CLI `kubeseek`:** 이 모듈에 없습니다. `cli`에 있고, 이 엔진을 프로세스로 실행합니다.

## 빌드·실행

Go 1.27.4와 루트 `go.work`를 사용합니다.

~~~sh
go -C engine build ./cmd/scenario-engine
go -C engine vet ./... && go -C engine test ./...
./scenario-engine run --snapshot snapshot.json --supplement supplement.json --models AUTO --out report.json
~~~

- **명령:** catalog, template, run, results, show, html(`internal/htmlreport`) 등.
- **입력:** snapshot과 supplement는 `collector`의 `kubeseek-collector`로 만듭니다.
- **helper:** 필요하면 등록부와 함께 별도로 제공해야 합니다.

## 문서

- 입력 계약: `docs/input-contract.md`, `docs/required-data.md`. `internal/contract/inputs_test.go`가 엔진과 `contracts/observation`의 입력 읽기를 이 문서와 대조합니다.

빌드나 단위 테스트가 통과했다고 해서 클러스터 판정 정확도나 전체 카탈로그 재평가가 끝났다는 뜻은 아닙니다.
