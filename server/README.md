# server/ — API 서버·평가 실행기 (Go)

Go 모듈 `github.com/kubeseek-project/kubeseek/server`. `contracts`만 import하고 `kubeseek` CLI·엔진·수집기·추천 도구는 프로세스나 HTTP로만 다룬다. 수집·평가·내보내기는 `kubeseek`을 불러 결과 가공을 CLI 한 곳에 둔다. API 계약은 [contracts/api/openapi.yaml](../contracts/api/openapi.yaml)에 있다.

- `kubeseek-server`: 대시보드용 REST API, 평가 시점 판단(변경 알림 → 잠잠한 시간·최소 간격), 평가 실행 관리, SQLite + 평가별 결과 파일 저장.
- `kubeseek-runner`: 서버에서 봉인된 스냅샷을 받아 `kubeseek scan DIR --html`(보고서·HTML·조치 추천) → `scenario-engine digest`·`connections`를 실행하고 결과를 서버에 올린다. 쿠버네티스 권한이 필요 없다.
- 클러스터는 지금 평가마다 `kubeseek collect`로 읽는다(`--collect`). 그래서 서버가 스캔과 같은 읽기 권한을 갖는다. 상주 수집기 `kubeseek-collector watch`(처음 LIST, 그 뒤 WATCH)는 뒤에 온다.
- 설치는 `kubeseek install`이 만든 매니페스트를 `kubectl apply`로 적용한다. 서버용 매니페스트는 아직 없다.

## 지금 단계

runner는 서버의 자식 프로세스로 돈다. 쿠버네티스 Job runner, 상주 수집기, 서버 매니페스트는 아직 없다.

```
kubeseek-server --data DIR --snapshot snapshot.json [--supplement supplement.json] [--listen 127.0.0.1:8080]
kubeseek-server --data DIR --collect [--collect-arg=--kubeconfig=PATH]   # 평가마다 kubeseek collect
```

이미 있는 엔진 보고서를 다시 평가하지 않고 평가 기록으로 넣으려면 `import`를 쓴다(서버를 끈 상태, 또는 진행 중 평가가 없을 때).

```
kubeseek-server import --data DIR --snapshot snapshot.json [--supplement supplement.json] --report report.json
```

- 보통 평가와 같은 길로 들어간다: 입력을 봉인하고, runner가 엔진 실행 대신 주어진 보고서를 써서 `digest`·`connections`·`html`·`action-recommendation`을 돌린 뒤 결과를 올리고, 서버가 같은 검사(보고서·추천이 봉인한 스냅샷·보충 자료의 SHA-256에 묶였는지 등)를 한다. 보고서 옆의 `.summary.txt`·`.progress.jsonl`도 함께 넣는다.
- 평가 방식은 `IMPORT`("가져옴")이고, 경고에 엔진을 돌리지 않았다고 남으며, 감사 기록에 `evaluation.import`가 남는다.
- 보고서는 그 보고서를 만든 엔진의 판정이다. 시나리오 번호나 판정 규칙이 바뀌기 전 엔진의 보고서면 그때 값 그대로 보인다.

`--dashboard DIR`을 주면 대시보드 빌드 결과(`dashboard/frontend/dist`)를 같은 주소의 `/`에서 제공한다([dashboard/README.md](../dashboard/README.md)). 기본값은 환경변수 `KUBESEEK_DASHBOARD`이고, 이미지(루트 `Dockerfile`)는 이것을 이미지 안의 대시보드 파일로 정해 둔다.

도구는 `KUBESEEK_CLI`, `KUBESEEK_ENGINE`, `KUBESEEK_RECOMMEND`, `KUBESEEK_COLLECTOR`, `KUBESEEK_RUNNER` 환경변수, 실행 파일 옆, PATH 순서로 찾는다(`kubeseek`와 같다). `kubeseek`이 엔진·수집기·추천 도구를 찾는 규칙도 같으므로 모두 한 폴더에 두면 된다(`build.ps1 -Server`).
