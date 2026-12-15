# 개발 안내

사용자용 설치와 사용법은 [README](../README.md)에 있다. 이 문서는 저장소를 고치는 사람을 위한 것이다.

## 모듈

루트 `go.work`가 Go 모듈 8개를 묶는다: `engine`, `scenarios`, `contracts`, `collector`, `cli`, `recommend`, `server`, `mcp`. `tools/importcheck.sh`의 `ALLOW`도 같은 8개다. 새 모듈은 두 곳에 함께 추가한다.

## 구조

| 디렉터리 | 종류 | 책임 | 상태 |
| --- | --- | --- | --- |
| `scenarios/` | Go | 시나리오 YAML 단일 원본 (`embed.go`로 제공) | 구현 |
| `contracts/` | Go | 모듈 간 공용 계약: JSON Schema + Go 타입 + 예제, 입력 리더(`wire`·`observation`·`schema`) | 구현 |
| `engine/` | Go | 평가 엔진(`scenario-engine`) | 구현 |
| `collector/` | Go | API 수집기(`kubeseek-collector`)와 공용 변환(`pkg/ingest`) | 구현 |
| `recommend/` | Go | 조치 추천(`action-recommendation`) | 구현 |
| `cli/` | Go | 사용자 CLI `kubeseek`: 실행 파일 호출, 결과 폴더 관리 | 구현 |
| `server/` | Go | API 서버·평가 실행기(`kubeseek-server`, `kubeseek-runner`) | 구현 |
| `dashboard/` | TS | 웹 화면(서버가 정적 파일 제공) | 구현 |
| `deploy/` | manifests | 인클러스터 배포: RBAC(base), Job·CronJob·결과 PVC. 이미지는 루트 `Dockerfile` | 구현 |
| `mcp/` | Go | SIEM 탐지 룰 생성기·MCP 서버(`kubeseek-mcp`, `make build-mcp`, 설명: `mcp/README.md`) | 구현 |
| `validation/` | data | 엔진 시험이 쓰는 표본(`validation/sample`) | 사용 중 |
| `docs/` | — | 개발 안내 | — |
| `tools/` | scripts | import 금지 검사, 시나리오 잠금 | 사용 중 |

## 의존 규칙

실행 컴포넌트끼리는 Go import 하지 않는다. 공용 import 대상은 `contracts`, `scenarios` 뿐이며 `tools/importcheck.sh`가 CI에서 강제한다. 모듈별 허용 목록은 그 스크립트의 `ALLOW`에 있다.

`scenarios/`는 제품에 임베드되는 내장 카탈로그만 관리한다. 조직별 사용자 시나리오는 [KubeSeek Scenario Template](https://github.com/kubeseek-project/kubeseek-scenario-template)에서 별도 저장소로 관리하고 `--scenarios-dir`로 불러온다.

`kubeseek`도 엔진·수집기·추천을 import 하지 않고 프로세스로 실행한다. 실행 파일을 찾는 순서는 `KUBESEEK_ENGINE`·`KUBESEEK_COLLECTOR`·`KUBESEEK_RECOMMEND` → `kubeseek`와 같은 폴더 → PATH다([`cli/README.md`](../cli/README.md)).

## 빌드

루트에서 `make build`(Windows는 `.\build.ps1`)가 CLI 쪽 실행 파일 4개를 `bin/`에 만든다. `make build-server`(`.\build.ps1 -Server`)는 서버 쪽 2개를 더한다. 둘 다 루트 `go.work`를 쓰는 `go build -o bin/ ...` 한 줄이다.

- `-o`가 디렉터리이므로 끝의 `/`가 필요하다.
- `GOWORK=off`이거나 `GOFLAGS`에 `-mod=mod`가 있으면 워크스페이스 모드가 꺼져 실패할 수 있다.
- `go -C <모듈> build -o bin/...`로 빌드하면 결과가 모듈마다 흩어져서 `kubeseek`가 엔진을 찾지 못한다.
- `make install`은 빌드하지 않고 `bin/`의 CLI 4개를 `$(DESTDIR)$(PREFIX)/bin`(기본 `/usr/local/bin`)에 복사한다. 서버·MCP 실행 파일은 `bin/`에 있을 때만 함께 복사한다. `make uninstall`은 그 이름들을 지운다. 기본 대상(`make`)은 `build`다.
- CI의 `repo:build` 잡이 `make build` 뒤에 `bin/kubeseek version`과 `bin/kubeseek scenarios`를 실행한다.

도구를 직접 쓰면 실행 순서는 다음과 같다.

~~~sh
kubeseek-collector collect --out snapshot.json --supplement-out supplement.json
scenario-engine run --snapshot snapshot.json --supplement supplement.json --models AUTO --out report.json
~~~

- 엔진의 주요 명령은 catalog, template, run, results, show, html이다. 외부 helper는 별도로 준비한다.
- `contracts/collector`는 입력 파일의 스키마다.
- `contracts/observation`은 이미 생성된 JSON을 검증하는 리더다. 엔진이 입력을 읽을 때와 수집기가 출력을 스스로 검사할 때 같은 코드를 쓴다.

## 시험과 검사

~~~sh
bash tools/importcheck.sh            # 모듈 간 import 금지
go -C engine test ./...              # 모듈마다 같은 방식(전체 카탈로그 시험이 있어 엔진은 수 분 걸린다)
go -C engine test ./internal/catalog -run '^TestBuiltinCounts$' -count=1
~~~

- 시나리오를 고친 뒤에는 `python3 -I tools/source-lock.py`로 잠금을 다시 계산한다.
- 내장 정의를 고치면 그 시나리오의 위험도 등급을 다시 검토하고 [`recommend/policy/impact.yaml`](../recommend/policy/impact.yaml)의 해시 두 개(`scenario_sha256`, `scenario_file_sha256`)를 새 값으로 바꾼다. 바꾸지 않으면 추천 결과에서 그 시나리오의 위험도가 매겨지지 않는다. `go -C engine test ./internal/catalog -run '^TestImpactTablePinsBuiltinDefinitions$'`가 어긋난 정의와 새 해시를 알려 준다.
- 대시보드 시험과 빌드는 [`dashboard/README.md`](../dashboard/README.md)에 있다.
- CI는 [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)이다. push와 pull request마다 Go 포맷과 workspace 동기화, import 검사, 모듈별 build·vet·test, README 빠른 시작 빌드, 대시보드 시험·빌드, GoReleaser 설정, 컨테이너 빌드와 스모크 테스트를 돌린다. 같은 workflow는 Actions 화면에서 수동으로도 실행할 수 있다.
- [CodeQL workflow](../.github/workflows/codeql.yml)는 Go와 JavaScript/TypeScript를 pull request, `main` push, 주간 일정에서 분석한다.
- [릴리스 workflow](../.github/workflows/release.yml)는 `v*` 태그에서 GoReleaser로 배포 파일과 `checksums.txt`를 게시한다. 수동 실행은 게시하지 않는 snapshot artifact를 만든다.

단위 검사와 빌드가 실제 클러스터 판정 정확도를 뜻하지는 않는다.
