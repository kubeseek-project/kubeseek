<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/kubeseek-logo-dark.png">
    <img alt="KubeSeek" src=".github/assets/kubeseek-logo-light.png" width="560">
  </picture>
  <p><b>Kubernetes 공격 경로 분석과 우선순위 조치</b></p>
</div>

<p align="center">
  <a href="LICENSE"><img alt="Apache-2.0 라이선스" src="https://img.shields.io/badge/license-Apache--2.0-3B82F6?style=flat-square"></a>
  <a href="https://github.com/kubeseek-project/kubeseek/releases"><img alt="최신 릴리스" src="https://img.shields.io/github/v/release/kubeseek-project/kubeseek?style=flat-square"></a>
  <a href="https://github.com/kubeseek-project/kubeseek/actions/workflows/ci.yml"><img alt="CI 상태" src="https://github.com/kubeseek-project/kubeseek/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/kubeseek-project/kubeseek/actions/workflows/codeql.yml"><img alt="CodeQL 상태" src="https://github.com/kubeseek-project/kubeseek/actions/workflows/codeql.yml/badge.svg?branch=main"></a>
  <img alt="Go 1.27.4" src="https://img.shields.io/badge/Go-1.27.4-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="Kubernetes 1.33부터 1.37" src="https://img.shields.io/badge/Kubernetes-1.33--1.37-326CE5?style=flat-square&logo=kubernetes&logoColor=white">
  <a href="https://www.bestpractices.dev/projects/18193"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18193/badge"></a>
</p>

<p align="center">
  <a href="#처음-실행하기">시작하기</a> &nbsp;|&nbsp;
  <a href="#주요-기능">주요 기능</a> &nbsp;|&nbsp;
  <a href="#동작-구조">동작 구조</a> &nbsp;|&nbsp;
  <a href="#활용">활용</a> &nbsp;|&nbsp;
  <a href="#사용자-시나리오">사용자 시나리오</a> &nbsp;|&nbsp;
  <a href="CONTRIBUTING.md">기여하기</a> &nbsp;|&nbsp;
  <a href="SECURITY.md">보안 제보</a> &nbsp;|&nbsp;
  <a href="README.en.md">English</a>
</p>

KubeSeek은 Kubernetes 클러스터의 설정을 읽어, 실제로 성립하는 공격 경로와 먼저 고칠 지점을 찾아 주는 도구입니다.

취약한 설정을 하나씩 나열하지 않습니다. 설정들이 이어져 공격자가 어디까지 갈 수 있는지를 경로 단위로 판정합니다.

예: 특권 워크로드를 만들 수 있는 주체 → 특권 Pod 생성 → 노드 root 확보

## 주요 기능

| 기능 | 설명 |
|---|---|
| 🧭 공격 경로 평가 | 내장 시나리오 60개(경로 382개)를 클러스터 설정에 대입하고 성립·미확정·불성립과 근거를 기록 |
| 🛠️ 조치 추천 | 위험도, 서비스 영향, 차단 효과, 조치 용이성에 따라 공격 경로를 끊을 지점을 정렬 |
| 🛡️ 설정 점검 | Pod 보안, RBAC, 네트워크 설정 37개를 PSS와 NSA/CISA 가이드 기준으로 점검하고 ISMS-P·NIST SP 800-53에 연결 |
| 📄 보고서와 표준 형식 | HTML, JSON, CSV, OCSF, AWS Security Hub(ASFF) 결과 생성 |
| 🔄 결과 비교 | 두 검사 사이에서 끊긴 경로, 새 경로, 새로 실패하거나 해결된 점검 표시 |
| ☸️ 정기 검사와 대시보드 | `kubeseek install`로 매일 검사하는 CronJob과 웹 대시보드 설치 |
| 📡 탐지 룰과 MCP | Sigma, Splunk, Elastic, Sentinel, Falco 룰 생성과 MCP 도구 제공 |
| 🚦 CI 정책 게이트 | 성립한 경로나 실패한 점검에서 CI를 실패시키고, 만료일 있는 예외로 수용 위험 관리 |

## 동작 구조

```mermaid
flowchart LR
    K["Kubernetes API"] -->|GET only| C["Collector"]
    C --> S["snapshot.json<br/>supplement.json"]
    S --> E["Scenario Engine"]
    E --> R["report.json<br/>checks.json"]
    R --> A["Action Recommendation"]
    R --> X["HTML · CSV · OCSF · ASFF"]
    R --> D["Server · Dashboard"]
```

`kubeseek` CLI가 수집기, 엔진, 조치 추천을 순서대로 실행합니다. 수집과 평가는 분리할 수 있고, 서버와 대시보드는 같은 결과 계약을 사용합니다. 세부 모듈 경계는 [`docs/development.md`](docs/development.md)에 있습니다.

## 클러스터를 읽기만 합니다

- 클러스터 API에 GET 요청만 보냅니다. 클러스터에서 아무것도 실행하거나 바꾸지 않습니다.
- Secret 값, ConfigMap 데이터, Pod 로그는 수집하지 않습니다.
- 평가는 수집한 자료로 오프라인에서 합니다. 수집과 평가를 서로 다른 컴퓨터에서 할 수도 있습니다.

## 설치

### 최소 요구 사양

| 항목 | 내 컴퓨터에서 검사 | 클러스터 안 정기 검사 | 클러스터 안 대시보드 |
| --- | --- | --- | --- |
| 운영체제·CPU | Linux, macOS, Windows / amd64, arm64 | Linux 노드 | Linux 노드 |
| CPU | 1코어 이상 | 요청 1코어 | 요청 0.25코어 |
| 메모리 | 여유 2 GB 이상 | 요청 1.5 GiB, 제한 2 GiB | 요청 1.5 GiB, 제한 2.5 GiB |
| 디스크 | 결과 폴더 하나에 수십 MB | 결과 볼륨 5 GiB | 데이터 볼륨 5 GiB |

- 평가 엔진은 프로세스 하나가 2 GB를 넘지 않도록 스스로 제한합니다. 클러스터 안에서 메모리 제한을 2 GiB보다 낮추면, 큰 클러스터에서는 보고서를 남기지 못하고 OOMKilled로 끝납니다.
- 정기 검사와 대시보드는 각각 2 GB쯤 쓰므로, 가능하면 서로 다른 노드에서 돌게 되어 있습니다.
- 디스크: 실제 클러스터에서 `report.json` 하나가 20~70 MB였습니다. 결과 볼륨 5 GiB에는 결과를 수십 번 쌓을 수 있습니다.

### 지원하는 Kubernetes 버전

| 버전 | 확인한 패치 |
| --- | --- |
| 1.33 | 1.33.0 ~ 1.33.13 |
| 1.34 | 1.34.0 ~ 1.34.13 |
| 1.35 | 1.35.0 ~ 1.35.10 |
| 1.36 | 1.36.0 ~ 1.36.6 |
| 1.37 | 1.37.0 ~ 1.37.2 |

- 이 범위 밖의 클러스터도 검사할 수 있습니다. 다만 버전에 따라 결과가 달라지는 판정(기능 게이트 기본값 등)은 미확정이 됩니다.
- 시험판(예: `1.38.0-alpha.1`)은 범위 밖으로 봅니다.

### 릴리스 파일 (권장)

[Releases](https://github.com/kubeseek-project/kubeseek/releases)에서 운영체제와 CPU에 맞는 파일을 받습니다.

| 운영체제 | 파일 |
| --- | --- |
| Linux | `kubeseek_<버전>_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` |
| macOS | `kubeseek_<버전>_darwin_amd64.tar.gz`, `..._darwin_arm64.tar.gz` |
| Windows | `kubeseek_<버전>_windows_amd64.zip`, `..._windows_arm64.zip` |

받은 파일은 같은 릴리스의 `checksums.txt`로 확인할 수 있습니다.

압축을 풀면 실행 파일 4개가 한 폴더에 있습니다.

- `kubeseek`
- `scenario-engine`
- `kubeseek-collector`
- `action-recommendation`

`kubeseek`가 나머지 셋을 같은 폴더에서 찾아 실행하므로, 네 파일을 함께 두세요.

Linux·macOS:

~~~sh
tar -xzf kubeseek_1.1.0_linux_amd64.tar.gz
mkdir -p ~/.local/bin
cp kubeseek_1.1.0_linux_amd64/{kubeseek,scenario-engine,kubeseek-collector,action-recommendation} ~/.local/bin/
kubeseek version
~~~

`~/.local/bin`이 PATH에 없으면 추가합니다. 설치하지 않고 압축을 푼 폴더에서 `./kubeseek`로 실행해도 됩니다.

Windows: zip을 풀고 그 폴더에서 `.\kubeseek.exe version`을 실행합니다.

실행 파일에 코드 서명이 없어서, 처음 실행할 때 운영체제가 막을 수 있습니다.

- macOS: 압축을 푼 폴더에서 아래를 실행합니다.
  ~~~sh
  xattr -d com.apple.quarantine kubeseek scenario-engine kubeseek-collector action-recommendation
  ~~~
- Windows: 압축을 풀기 전에 zip 파일 속성에서 "차단 해제"를 선택합니다.

### 소스에서 빌드

Go 1.27.4가 필요합니다.

Linux·macOS:

~~~sh
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
make
sudo make install
~~~

- `sudo make install`은 실행 파일 4개를 `/usr/local/bin`에 복사합니다.
- sudo 없이 홈에 두려면 `make install PREFIX=$HOME/.local`을 씁니다.
- 지울 때는 같은 PREFIX로 `make uninstall`을 실행합니다.
- `make`는 sudo 없이 실행하세요. root로 빌드하면 `bin/`과 Go 캐시가 root 소유가 됩니다.

Windows PowerShell:

~~~powershell
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
.\build.ps1
~~~

실행 파일은 `bin\`에 생깁니다. 실행 정책 때문에 막히면 `powershell -ExecutionPolicy Bypass -File .\build.ps1`로 실행합니다.

`make`나 `build.ps1`을 쓸 수 없으면 저장소 루트에서 아래를 실행합니다.

~~~sh
go build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek
~~~

## 처음 실행하기

필요한 것:

- 검사할 클러스터의 kubeconfig
- 읽기 권한. 필요한 권한은 [`deploy/rbac/base`](deploy/rbac/base)에 있습니다.

~~~sh
kubeseek scan --html
~~~

- 현재 kubeconfig context의 클러스터를 검사합니다. 다른 클러스터는 `--kubeconfig`, `--context`로 고릅니다.
- 결과는 새 폴더 `kubeseek-results/<클러스터>-<시각>/`에 생깁니다. `-o DIR`로 위치를 바꿀 수 있습니다.

| 파일 | 내용 |
| --- | --- |
| `report.html` | 브라우저로 여는 보고서 (`--html`을 줄 때) |
| `report.json` | 시나리오·경로별 판정 |
| `action-recommendations.json` | 성립한 경로마다 먼저 고칠 지점 (`--no-recommend`로 끔) |
| `checks.json` | 설정 점검 결과: Pod 보안·RBAC·네트워크 등 점검마다 통과·실패·판단 불가 (`--no-checks`로 끔) |
| `snapshot.json`, `supplement.json` | 수집한 내용 |

저장한 결과는 다시 계산하지 않고 볼 수 있습니다.

~~~sh
kubeseek report kubeseek-results/<폴더>                 # 요약
kubeseek report kubeseek-results/<폴더> --format html   # HTML 보고서
~~~

내장 시나리오 목록은 `kubeseek scenarios`, 시나리오 하나의 내용은 `kubeseek scenarios <ID>`로 봅니다. 명령 전체는 `kubeseek --help`에 있습니다.

## 결과 읽는 법

공격 경로(`report.json`):

| 판정 | 뜻 |
| --- | --- |
| 성립 | 지금 설정으로 이 경로가 이어집니다. 조치 추천이 고칠 지점을 알려 줍니다. |
| 불성립 | 지금 설정으로는 경로가 끊겨 있습니다. |
| 미확정 | 수집한 자료나 모델로 판정하지 못했습니다. 요약에 모자랐던 입력이 나옵니다. |

설정 점검(`checks.json`):

| 결과 | 뜻 |
| --- | --- |
| 실패 | 점검 기준에 어긋나는 객체가 있습니다. 걸린 객체와 조치가 함께 나옵니다. |
| 통과 | 대상 객체가 모두 기준을 지킵니다. |
| 판단 불가 | 대상 목록을 다 수집하지 못하는 등의 이유로 판정하지 못했습니다. |
| 해당 없음 | 점검할 대상 객체가 없습니다. |
| 수용됨 | 실패한 객체를 모두 예외 파일로 받아들였습니다. 일부만 받아들이면 실패에 수용 개수가 붙습니다. |

- 결과는 설정을 평가한 것입니다. 클러스터에서 실제로 공격을 실행하지 않습니다.
- Secret 목록 권한(`deploy/rbac/base/secrets.yaml`)이 없으면 미확정이 크게 늘어납니다. 토큰을 가진 곳을 확정할 수 없기 때문입니다.
- 결과에는 클러스터 오브젝트 이름과 설정이 들어 있습니다. 클러스터를 볼 수 있는 사람끼리만 공유하세요.

## 활용

### 설정 점검 보기

`kubeseek scan`은 공격 경로와 함께 설정 점검도 합니다. 결과는 `checks`로 봅니다.

~~~sh
kubeseek checks <결과 폴더>                            # 실패·판단 불가 점검 목록
kubeseek checks <결과 폴더> pod.privileged             # 점검 하나의 걸린 객체와 조치
kubeseek checks <결과 폴더> --group rbac -n shop       # 묶음·네임스페이스로 좁히기
kubeseek checks <결과 폴더> --framework isms-p         # ISMS-P 통제 항목별 결과
kubeseek checks <결과 폴더> --framework nist-800-53    # NIST SP 800-53 통제 항목별 결과
~~~

- 통제 항목 연결은 참고 자료입니다. 인증이나 준수 여부를 판정하지 않습니다.
- 노드 인프라 구성 요소(calico-node, kube-proxy 같은 DaemonSet)의 실패는 목록에서 따로 보입니다. `--include-infra`를 주면 함께 섞어 봅니다. 수치는 모든 객체를 셉니다.
- 점검 기능이 생기기 전에 만든 결과에는 `kubeseek checks <결과 폴더> --run`으로 점검만 더할 수 있습니다.
- 점검을 빼려면 `kubeseek scan --no-checks`를 씁니다.

### 결과 비교

~~~sh
kubeseek diff <이전 결과 폴더> <새 결과 폴더>
~~~

- 조치 전후를 비교해 끊긴 경로와 새로 성립한 경로를 봅니다.
- 두 결과 모두 설정 점검이 있으면 새로 실패하거나 해결된 객체도 보입니다.
- 인자 없이 `kubeseek diff`만 쓰면 한 클러스터의 가장 최근 결과 두 개를 비교합니다.

### 수집과 평가를 다른 곳에서

클러스터에 접근할 수 있는 곳에서 수집만 하고, 평가는 다른 컴퓨터에서 합니다.

~~~sh
kubeseek collect -o snap/
# snap/ 폴더를 옮긴 뒤
kubeseek scan snap/ --html
~~~

## 사용자 시나리오

기본 시나리오는 실행 파일에 포함되어 있습니다. 팀에서 만든 시나리오는 별도 디렉터리에 두고 `--scenarios-dir`로 추가합니다.

[KubeSeek Scenario Template](https://github.com/kubeseek-project/kubeseek-scenario-template)은 예제 시나리오, 편집기용 JSON Schema, 자동 검증 workflow가 들어 있는 GitHub Template repository입니다. **Use this template**로 저장소를 만든 뒤 `scenarios/`의 YAML을 고치면 됩니다.

~~~sh
kubeseek scenarios --scenarios-dir ./scenarios
kubeseek scan --scenarios-dir ./scenarios --html
~~~

### CI에서 차단과 위험 수용

~~~sh
kubeseek scan --fail-on-paths                 # 성립한 경로가 있으면 exit 1
kubeseek scan --fail-on-checks high           # HIGH 점검이 실패하면 exit 1 (medium이면 MEDIUM 이상)
kubeseek scan --exceptions exceptions.yaml    # 받아들인 경로·점검 실패 표시
~~~

- 알고 받아들인 위험은 예외 파일에 적습니다. 경로는 연결 단위로, 점검은 `check:` 항목으로 실패 객체 단위로 좁힐 수 있습니다. 만료일은 필수입니다.
- 예외로 덮인 경로와 점검 실패는 목록에서 사라지지 않고 수용됨으로 보입니다.
- 수용된 항목은 `--fail-on-paths`, `--fail-on-checks`에서 세지 않습니다. OCSF·ASFF에는 Suppressed 상태로 나갑니다.
- 파일 형식: [`cli/README.md`](cli/README.md#위험-수용-파일-exceptionsyaml)

### 표준 형식으로 내보내기

~~~sh
kubeseek report <결과 폴더> --format ocsf -o findings.json                  # 공격 경로, OCSF 1.3.0
kubeseek report <결과 폴더> --format asff -o asff.json                      # 공격 경로, AWS Security Hub
kubeseek report <결과 폴더> --format csv -o paths.csv                       # 모든 경로
kubeseek checks <결과 폴더> --result all --format asff -o checks-asff.json  # 설정 점검, AWS Security Hub
kubeseek checks <결과 폴더> --result all --format csv -o checks.csv         # 모든 점검과 객체
~~~

- 공격 경로는 성립한 경로를, 설정 점검은 점검과 객체 한 쌍을 결과(finding) 하나로 내보냅니다.
- 설정 점검을 `--result all`로 내보내면 그사이 고친 객체가 통과(PASSED)로 나가, Security Hub에서 해결로 바뀝니다.
- ASFF의 AWS 계정과 리전은 처음 내보낼 때 터미널에서 묻고 저장해 둡니다. 다음부터는 저장한 값이 맞는지만 묻습니다.
- CI처럼 물을 수 없는 곳에서는 `--aws-account-id`, `--aws-region` 플래그나 환경 변수 `KUBESEEK_AWS_ACCOUNT_ID`, `KUBESEEK_AWS_REGION`(또는 `AWS_REGION`)으로 줍니다.
- 제품 ARN을 주지 않으면 계정의 기본 제품을 씁니다.

### 클러스터 안에서 정기 검사와 대시보드

KubeSeek은 컨테이너 이미지를 배포하지 않습니다. 저장소의 `Dockerfile`로 빌드해 클러스터가 받을 수 있는 레지스트리에 올립니다.

~~~sh
docker build -t registry.example.com/kubeseek:1 .
docker push registry.example.com/kubeseek:1
kubeseek install --image registry.example.com/kubeseek:1 --dashboard
~~~

- `install`은 kubectl로 네임스페이스, 읽기 권한, 결과 볼륨, 매일 도는 CronJob을 만듭니다. 쓰기 전에 무엇을 만들지 보여 주고 묻습니다.
- `--dashboard`를 주면 대시보드 서버도 클러스터에서 돕니다. 메모리가 2GB쯤 필요합니다.
- 대시보드는 `kubeseek dashboard`로 엽니다(127.0.0.1로 port-forward).
- 쌓인 결과는 `kubeseek results`로 보고, `kubeseek results pull`로 `kubeseek-results/`에 가져옵니다.
- 지울 때는 `kubeseek uninstall`을 실행합니다.
- 매니페스트를 직접 쓰려면 [`deploy/README.md`](deploy/README.md)를 봅니다.

대시보드를 내 컴퓨터에서 띄우는 방법은 [`server/README.md`](server/README.md)와 [`dashboard/README.md`](dashboard/README.md)에 있습니다. Node 22.18 이상과 npm이 필요합니다.

### 탐지 룰과 MCP 서버

`kubeseek-mcp`는 공격 경로를 아래 형식의 탐지 룰로 바꿉니다.

- Kubernetes 감사 로그용 Sigma 룰
- Splunk, Elastic, Microsoft Sentinel 쿼리
- Falco 룰

MCP 클라이언트에 같은 기능을 도구로 제공합니다.

- 릴리스 파일: `kubeseek-mcp_<버전>_<os>_<arch>`
- 소스 빌드: `make build-mcp` 또는 `.\build.ps1 -Mcp`
- 사용법: [`mcp/README.md`](mcp/README.md)

## 참여와 지원

- 버그와 기능 제안은 [GitHub Issues](https://github.com/kubeseek-project/kubeseek/issues)에 남겨 주세요.
- 코드나 문서 변경 절차, 코딩 규칙, 시험 방법은 [`CONTRIBUTING.md`](CONTRIBUTING.md)에 있습니다. 이 프로젝트는 GitHub pull request로 변경을 받습니다.
- 보안 취약점은 공개 이슈로 올리지 말고 [`SECURITY.md`](SECURITY.md)의 비공개 신고 절차를 이용해 주세요.
- 공개된 변경과 답변은 GitHub Issues와 pull request에서 검색할 수 있습니다. 한국어와 영어 모두 사용할 수 있습니다.

## 개발

저장소 구조, 모듈 간 의존 규칙, 시험·검증 명령은 [`docs/development.md`](docs/development.md)에 있습니다.

## CI와 릴리스

- 모든 pull request와 `main` push에서 Go 포맷, workspace 동기화, 모듈 경계, 각 Go 모듈의 build·vet·test, CLI 빠른 시작, 대시보드 시험·빌드, GoReleaser 설정, 컨테이너 빌드와 스모크 테스트를 검사합니다.
- CodeQL은 Go와 JavaScript/TypeScript를 pull request, `main` push, 주간 일정에서 분석합니다.
- `v*` 태그를 push하면 [릴리스 workflow](.github/workflows/release.yml)가 운영체제·아키텍처별 압축 파일과 `checksums.txt`를 GitHub Releases에 게시합니다. Actions 화면에서 수동 실행하면 게시하지 않는 snapshot artifact를 만듭니다.

## 라이선스

[Apache License 2.0](LICENSE)

---

<p align="center">
  <sub>Copyright Ⓒ 2026 Team LGTM</sub><br>
  <sub>본 소스는 한국인터넷진흥원(KISA)이 주관하는 「차세대 보안리더 양성 프로그램(Best of the Best, BoB)」의 지원을 받아 수행된 결과물입니다.</sub><br>
  <sub>Developed with support from the Best of the Best (BoB) Program administered by the Korea Internet &amp; Security Agency (KISA).</sub>
</p>
