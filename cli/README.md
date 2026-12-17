# cli/ — 사용자 Go CLI (`kubeseek`)

Go 모듈 `github.com/kubeseek-project/kubeseek/cli`.

- 계산기가 아니다. 엔진(`scenario-engine`), 수집기(`kubeseek-collector`), 조치 추천(`action-recommendation`)을 **프로세스로 실행**하고, 그 출력 파일을 읽는다. 그 패키지들은 import 하지 않는다. 외부 의존성은 cobra, pflag, mousetrap뿐이다.
- 명령: `scan [DIR]`, `collect`, `report`, `checks [DIR] [ID]`, `diff [OLD NEW]`, `scenarios [ID]`, `install`, `access`, `settings`, `dashboard`, `serve`, `mcp serve|install`, `results [pull]`, `uninstall`, `doctor`, `version` (숨김: `analyze`, `probe admission`, `debug`).
- 실행파일 찾는 순서: `KUBESEEK_ENGINE` / `KUBESEEK_COLLECTOR` / `KUBESEEK_RECOMMEND` / `KUBESEEK_KUBECTL` / `KUBESEEK_MCP` / `KUBESEEK_CLAUDE` → `kubeseek` 실행파일과 같은 폴더 → PATH.
- `install`은 `deploy/`의 매니페스트(내장 복사본)를 만들어 kubectl로 적용한다. `--dashboard`(주지 않으면 물음)면 대시보드 서버도 띄우고, `kubeseek dashboard`가 kubectl port-forward로 그것을 127.0.0.1에 연다. `--exclude-self`는 KubeSeek 자신의 객체를 결과에서 빼고, `--storage-class`는 볼륨의 StorageClass를 고른다. 클러스터에 쓰는 것은 kubectl뿐이고, `scan`·`collect`는 GET만 쓴다. 매니페스트와 직접 적용하는 방법은 [`deploy/README.md`](../deploy/README.md)에 있다.
- `scan`은 보고서 뒤에 `action-recommendations.json`도 만든다(`--no-recommend`로 끔). 추천 실행파일이 없거나 실패하면 보고서는 남기고 경고만 낸다. 사용자가 준 `--criteria` 파일이나 `--criterion`이 잘못됐으면 종료 코드 2로 끝난다. 기준 파일은 수집 전에 `action-recommendation --check-criteria`로 검사한다.
- `scan`·`report`의 `--exceptions FILE`은 위험 수용 파일(`kubeseek.exceptions.v1`)을 판정 뒤에 적용한다. 경로는 숨기지 않고 수용으로 표시하며, `--fail-on-paths`는 수용되지 않은 경로만 센다. `scan`은 결과 폴더에 `exceptions.yaml` 사본을 남기고 `report DIR`은 그 사본을 쓴다. 형식은 아래 [위험 수용 파일](#위험-수용-파일-exceptionsyaml)에 있다.
- `report DIR --path 시나리오/경로`는 경로 하나를 대시보드의 경로 요약·분석 근거처럼 보인다: 무엇인지, 시작에서 도달까지, 성립 근거, 끊을 수 있는 지점, 기준별 조치 추천과 위험한 이유. 성립 관계(시작 → 목표)는 처음 3쌍에 엔진이 담은 가는 길 예시(관측 사례 하나를 단계마다 고른 객체로)를 붙인다. 요약의 위험도 기준 1순위에도 위험한 이유 한 줄이 붙는다.
- 요약의 성립 경로 목록과 조치 추천은 노드 인프라 구성 요소(호스트 접근 DaemonSet, 컨트롤 플레인 Pod)에서만 시작하는 경로를 빼고 그 개수·등급을 한 줄로 보인다. `--include-infra`면 따로 묶어 보인다. 점수, 판정 개수, `--fail-on-paths`는 그대로다.
- `scan`은 경로 판정 뒤에 `scenario-engine check`로 설정 점검(`checks.json`)도 만든다(`--no-checks`로 끔). 판정은 엔진이 하고 CLI는 세어 보여 준다. 요약에 "설정 점검" 묶음(취약·판단 불가 개수, 양호율과 판정 범위, 취약 점검 5개)이 붙고, `--fail-on-checks high|medium|low`는 그 등급 이상 점검에 취약한 객체가 있으면 exit 1이다(판단 불가는 세지 않음). `kubeseek checks [DIR] [ID]`는 목록·걸러 보기(`--result`, `--group`, `--level`, `-n`, `--severity`)·항목 상세·`--framework isms-p|nist-800-53`(관련 근거, 준수 판정 아님)·`--format csv|json`과 표준 결과 `--format ocsf|asff`를(csv·ocsf·asff는 점검×객체 한 줄·한 건이고 `--result`로 고름, 기본 실패·수용·판단 불가, 전부는 `--result all`. 노드 인프라 객체는 기본으로 함께 나가고 `--exclude-infra`면 결과와 관계없이 빠짐), `checks DIR --run`은 점검 없는 옛 결과에 점검을 더한다. HTML 보고서에는 엔진이 "설정 점검" 장을 넣는다. 예외 파일의 `check` 항목(아래)은 요약·`checks`·게이트에서 수용으로 빠진다.
- `mcp serve`는 AI 클라이언트(Claude Desktop, Claude Code 등)를 위해 `kubeseek-mcp`를 stdio로 실행한다. `--source auto`(기본)면 클러스터에 대시보드 서버가 있을 때 사용자 kubeconfig·context로 127.0.0.1에 kubectl port-forward를 열어 서버 API를 GET으로 읽고(끊기면 다시 연다), 없으면 이 컴퓨터의 `kubeseek-results/`(`--results`)를 읽는다. 기본 도구는 결과 조회뿐이고 `--siem`이면 탐지 룰 도구도 켠다. stdout은 프로토콜 전용이라 메시지는 stderr로 낸다. `mcp install --client claude-code|claude-desktop|print`는 그 serve 명령을 절대 경로로 클라이언트에 등록한다(claude-code는 `claude mcp add --scope user`, claude-desktop은 `claude_desktop_config.json`을 고치고 이전 파일을 `.bak`으로 남김, 같은 이름의 다른 항목은 `--force`로만 바꿈).
- `results`는 `install`로 깐 정기 스캔이 클러스터 결과 볼륨에 쌓은 결과 목록을, `results pull`은 그것을 `kubeseek-results/`로 가져온다(kubectl로 임시 Pod를 띄웠다 지움).
- `diff [OLD NEW]`는 두 결과 폴더(인자가 없으면 같은 클러스터의 최근 둘)를 대시보드의 재평가 비교와 같은 규칙으로 비교한다. 경로 판정 변화(끊김, 새로 성립 등)와 두 스냅샷 사이에 바뀐 객체를 보이고, 두 쪽 모두 `checks.json`이 있으면 점검 결과가 바뀐 객체(새로 취약, 해결됨, 판정됨, 판단 불가가 됨, 사라짐)도 보인다(json의 `checks`, 한쪽에 없으면 `null`). `--fail-on-new`는 새로 성립한 경로가 있으면 exit 1이다(점검의 새로 실패는 세지 않는다).
- `kubeseek`만 실행하면 터미널에서는 `kubeseek> ` 프롬프트로 명령을 계속 받는다. `exit`나 프롬프트에서 Ctrl+C로 끝나고(첫 화면의 "명령 직접 입력"에서 연 셸은 `tui`로 첫 화면에 돌아간다), 명령이 도는 중의 Ctrl+C는 그 명령만 멈춘다. 파이프·파일로 실행하면 짧은 첫 화면만 쓴다. `report`에 DIR이 없으면 그 세션의 마지막 scan 결과, 없으면 `kubeseek-results/`의 가장 최근 결과를 보인다.

## 위험 수용 파일 (`exceptions.yaml`)

성립한 공격 경로를 조직이 알고 받아들였다고 표시하는 파일이다. 엔진 판정과 `report.json`은 바뀌지 않는다. 경로는 TRUE 그대로 목록에 남고, 예외에 걸리면 수용 상태가 따로 붙는다. 서버(대시보드)도 같은 형식과 같은 규칙(`contracts/exceptions`)을 쓴다.

```yaml
format: kubeseek.exceptions.v1
exceptions:
  - id: ci-bot-db-read            # 파일 안에서 유일
    scenario: KubeSeek-022        # 필수
    path: p001                    # 생략하면 그 시나리오의 모든 경로
    match:                        # 생략하면 경로 전체
      source: {kind: ServiceAccount, namespace: ci, name: ci-bot}
      via: {kind: ServiceAccount, namespace: ci}     # 신원 전이 중 하나라도
      target: {kind: Secret, namespace: prod, name: db-cred}
    cluster: 6f1c…                # 선택. 스냅샷 cluster_id. 다르면 적용하지 않음
    reason: CI가 배포 때 DB 비밀번호를 읽어야 함. 읽기 전용 Vault 전환 전까지
    owner: platform-team          # 선택
    expires: 2027-03-31           # 필수
```

- 스키마는 [`contracts/report/exceptions-v1.json`](../contracts/report/exceptions-v1.json)이다. YAML과 JSON 모두 읽는다.
- **필수:** `scenario`, `reason`(1~2000자), `expires`. 만료가 없는 예외는 받지 않는다. 오래 남은 예외가 위험을 가리지 않게 하기 위해서다.
- **`match`:** `source`, `via`, `target`마다 `kind`, `namespace`, `name` 중 적은 것만 비교한다(AND). `name`을 빼면 그 네임스페이스 전체다. 와일드카드와 정규식은 없다. UID가 아니라 이름으로 비교하므로 객체를 다시 만들어도 유지된다.
- **비교 대상:** 엔진 digest의 연결(시작, 경유 신원, 대상)이다. 이름을 알 수 없는 연결에는 조건이 있는 예외가 걸리지 않는다.
- **검토:** 파일에는 상태 필드가 없다. 이 파일을 저장소에 올릴 때의 코드 리뷰가 그 역할을 한다.

경로마다 붙는 상태는 다음과 같다.

| 상태 | 조건 |
| --- | --- |
| `open` | TRUE이고, 걸리는 유효 예외가 없음 |
| `accepted` | TRUE이고, `match` 없는 유효 예외가 경로에 걸리거나, 보존된 연결이 모두 유효 예외에 걸리고 증인 보존이 완전함 |
| `partially_accepted` | TRUE이고, 일부 연결만 덮이거나 증인 보존이 완전하지 않음. 집계와 종료 코드에서는 `open`과 같다 |

- 예외가 경로 전체를 덮는지 확인할 수 없으면 수용하지 않는다. 판정하지 못했거나 보존하지 않은 증인이 있으면(digest의 `witness_retention`) 연결 조건 예외는 `partially_accepted`로 남는다. 큰 클러스터에서 수용하려면 `match` 없는 경로 전체 예외를 쓴다.
- 파일이 잘못되면(형식 오류, 중복 id, 만료 없음, 모르는 시나리오) exit 2다. 만료된 예외는 오류가 아니고 stderr에 경고만 낸다. 아무 연결에도 걸리지 않은 예외도 알려 준다.
- 요약은 "성립 N (수용 M, 일부 수용 K)"으로 보인다. `--fail-on-paths`는 `open`·`partially_accepted`가 있을 때만 exit 1이다.
- 내보내기: csv에 `exception` 칸, ocsf·asff는 `accepted`를 Suppressed로 내고 적용한 예외 파일의 sha256을 적는다(ocsf는 머리 정보, asff는 stderr 요약).
- ASFF 파일은 `{"Findings": […]}`만 담아 Security Hub에 그대로 올린다: `aws securityhub batch-import-findings --cli-input-json file://asff.json --region ap-northeast-2`. 내보낸 건수·억제·제외 같은 요약은 stderr로 나간다. BatchImportFindings는 한 번에 100건까지 받으므로 `-o asff.json`으로 쓸 때 100건이 넘으면 `asff.json`, `asff-2.json`, `asff-3.json`…으로 100건씩 나눠 쓰고 파일마다 올리는 명령을 출력한다. stdout으로 쓰면 한 문서로 쓰고 100건이 넘을 때 경고만 한다(대시보드 서버가 stdout을 그대로 돌려준다).
- `scan`은 결과 폴더에 `exceptions.yaml` 사본을 남기고, `report DIR`은 `--exceptions`가 없으면 그 사본을 쓴다.
- 엔진 정보가 부족해서 생긴 오탐은 예외로 덮지 말고 수집이나 엔진 쪽에서 고친다. 예외 사유는 "알고 있고 받아들인다"는 뜻으로만 쓴다.

### 설정 점검 예외 (`check`)

같은 파일에 `scenario` 대신 `check`를 쓴 항목은 설정 점검(`checks.json`)의 취약 객체를 수용으로 표시한다.

```yaml
  - id: agent-privileged
    check: pod.privileged          # 점검 ID. 별칭도 받고 stderr에 새 ID를 알림
    match: {kind: DaemonSet, namespace: monitoring, name: agent}   # 생략하면 점검 전체
    reason: 노드 지표 수집에 특권이 필요함
    expires: 2027-03-31
```

- 항목마다 `scenario`와 `check` 중 하나만 쓴다. `check` 항목에는 `path`가 없고, `match`는 점검 결과의 객체 행(최상위 소유자, 예: Pod가 아니라 Deployment) 하나를 `kind`·`namespace`·`name` 중 적은 것으로 비교한다.
- 모르는 점검 ID는 exit 2다. `scan`은 수집 전에 엔진의 점검 목록(`scenario-engine check --list`)으로, `report DIR`·`checks DIR`은 그 폴더 `checks.json`으로 검사한다.
- 취약 객체에만 걸린다. 취약 객체가 모두 수용이면 점검은 `수용됨`, 일부면 `취약`에 `(수용 n)`이 붙는다. `checks.json`은 바뀌지 않는다.
- 요약 `· 수용 N개`, 양호율·판정 범위(수용은 판정된 것으로 셈), `--fail-on-checks`는 수용을 뺀다. `checks --result accepted`로 수용만 보고, 상세는 객체마다 `수용: id (만료일까지)`, CSV는 `exception` 칸이 붙는다. `--framework`의 통제 결과와 HTML에는 반영하지 않는다.
- `checks`는 `--exceptions FILE`, 없으면 결과 폴더의 `exceptions.yaml` 사본을 쓴다. `--format json`(파일 그대로)과 `--exceptions`는 함께 쓸 수 없다.
- 점검 전체 예외, 만료된 예외, 다른 클러스터용, 결과에 없는 점검, 아무 취약 객체도 덮지 않은 예외는 참고에 적는다.

## 빌드·시험

저장소 루트에서 `make build`(Windows는 `.\build.ps1`)로 `kubeseek`와 그것이 실행하는 엔진·수집기·추천을 한꺼번에 루트 `bin/`에 만든다. `kubeseek`가 같은 폴더에서 나머지를 찾으므로 따로 빌드해 흩어 놓지 않는다. `sudo make install`(또는 `make install PREFIX=$HOME/.local`)은 넷을 함께 PATH의 폴더로 복사해 `kubeseek`를 이름만으로 부르게 한다. 사용법은 [루트 README](../README.md)의 빠른 시작에 있다.

~~~sh
make build
go -C cli test ./...
~~~

`cmd/kubeseek` 시험은 루트 `go.work`에서 `go build github.com/kubeseek-project/kubeseek/engine/cmd/scenario-engine`으로 엔진을 빌드해 쓴다(import가 아니라 빌드 인자). 미리 빌드한 엔진을 쓰려면 `KUBESEEK_ENGINE`에 경로를 준다. 수집기와 추천은 시험 안의 가짜 실행파일로 대신하고, `TestRecommendTool`만 `github.com/kubeseek-project/kubeseek/recommend/cmd/action-recommendation`을 빌드해(또는 `KUBESEEK_RECOMMEND`) 실제로 돌린다. 빌드할 수 없으면 그 시험은 건너뛴다. 그래서 CI의 `go:cli` 잡은 `engine/`·`recommend/` 변경에도 다시 돈다.

## 후속

HTML 보고서에는 조치 추천이 없다(엔진의 `html` 명령이 만든다). helper zip(Windows·Linux)에 `action-recommendation`을 함께 넣는 일이 남았다.
