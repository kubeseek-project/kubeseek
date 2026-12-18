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
  <a href="#주요-기능">주요 기능</a> &nbsp;|&nbsp;
  <a href="#설치">설치</a> &nbsp;|&nbsp;
  <a href="#활용">활용</a> &nbsp;|&nbsp;
  <a href="#eks">EKS</a> &nbsp;|&nbsp;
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
| 🧭 공격 경로 판정 | 내장 시나리오 64개(경로 402개)를 클러스터 설정에 맞춰 보고, 경로마다 성립·판단 불가·불성립과 근거를 남김. 성립한 경로는 어느 주체에서 시작해 무엇에 닿는지 쌍으로 보여 줌 |
| 🛠️ 조치 추천 | 성립한 경로마다 어디를 고치면 끊기는지 위험도, 서비스 영향, 차단 효과, 조치 용이성 순으로 정렬. 요약은 가장 많은 경로를 끊는 조치부터 |
| 🛡️ 설정 점검 | Pod 보안, RBAC, 네트워크 설정 37개를 PSS와 NSA/CISA Kubernetes Hardening Guide 기준으로 점검하고 ISMS-P·NIST SP 800-53 통제 항목에 연결. 조직 규칙은 CEL로 직접 추가 |
| ☁️ EKS와 클라우드 신원 | IRSA, EKS Pod Identity, 노드 IMDS로 IAM 역할을 얻는 경로를 판정. aws CLI로 읽기 전용 EKS 보충 자료를 수집 |
| 🔎 결과 탐색 | 터미널 결과 화면, 네임스페이스·심각도·문구로 경로 거르기, 수집한 자산 목록과 CSV |
| 🔄 결과 비교 | 두 스캔 사이에서 끊긴 경로, 새로 성립한 경로, 새로 취약해졌거나 해결된 점검, 바뀐 객체 표시 |
| 📄 보고서와 표준 형식 | JSON, CSV, OCSF, AWS Security Hub(ASFF), 브라우저로 여는 HTML 보고서 |
| 🖥️ 대시보드 | 내 컴퓨터(`kubeseek serve`)나 클러스터 안에서 도는 웹 대시보드. 경로, 조치, 설정 점검, 신원 연결, 평가 추이 |
| ☸️ 인클러스터 정기 스캔 | `kubeseek install`로 매일 도는 스캔을 설치하고, `kubeseek settings`로 다시 설치하지 않고 바꿈 |
| 🤖 AI 클라이언트(MCP)와 탐지 룰 | Claude Desktop, Claude Code 같은 MCP 클라이언트에서 결과를 묻고, 공격 경로를 Sigma·Splunk·Elastic·Sentinel·Falco 룰로 변환 |
| 🚦 CI 연동 | 성립한 경로나 취약한 점검이 있으면 CI를 실패시키고, 받아들인 위험은 만료일 있는 예외로 관리 |

## 동작 구조

```mermaid
flowchart LR
    K["Kubernetes API"] -->|GET only| C["Collector"]
    W["AWS API (optional)"] -->|read only| C
    C --> S["snapshot.json<br/>supplement.json<br/>aws-supplement.json"]
    S --> E["Scenario Engine"]
    E --> R["report.json<br/>checks.json"]
    R --> A["Action Recommendation"]
    R --> X["CSV · OCSF · ASFF · HTML"]
    R --> D["Server · Dashboard"]
    R --> M["MCP"]
```

`kubeseek` CLI가 수집기, 판정 엔진, 조치 추천을 순서대로 실행합니다. 수집과 판정은 분리할 수 있고, 서버·대시보드·MCP는 같은 결과 파일을 읽습니다. 세부 모듈 경계는 [`docs/development.md`](docs/development.md)에 있습니다.

## 클러스터를 읽기만 합니다

- 스캔은 클러스터 API에 GET 요청만 보냅니다. 클러스터에서 아무것도 실행하거나 바꾸지 않습니다. (`--probe-admission`을 주면 Pod Security 면제를 재려고 dry-run 요청도 보내고, 감사 로그에 남습니다.)
- Secret 값, ConfigMap 데이터, Pod 로그는 수집하지 않습니다.
- 판정은 수집한 자료만으로 오프라인에서 합니다. 수집과 판정을 서로 다른 컴퓨터에서 할 수도 있습니다.
- AWS 보충 수집(`--aws`)도 읽기 전용 API만 부르고, IAM 역할은 신뢰 정책만 저장합니다.
- 클러스터에 쓰는 것은 `install`, `settings`, `uninstall` 같은 설치·관리 명령과, 결과를 가져올 때 잠깐 띄우는 Pod(`results`)뿐입니다. 설치·관리 명령은 쓰기 전에 무엇을 바꿀지 보여 주고 묻습니다.

## 설치

### 빠른 시작

1. 설치합니다. 최신 릴리스를 받아 확인하고 PATH에 넣는 것까지 한 줄입니다([설치 스크립트가 하는 일](#설치-스크립트가-하는-일)).

   ~~~sh
   curl -fsSL https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/install.sh | sh
   # Linux·macOS
   ~~~

   ~~~powershell
   irm https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/install.ps1 | iex
   # Windows PowerShell, 관리자 권한 필요 없음
   ~~~

2. 새 터미널을 열고, 검사할 클러스터의 kubeconfig가 있는 컴퓨터에서 실행합니다.

   ~~~sh
   kubeseek                # 터미널에서 화살표 키로 고르는 첫 TUI 화면
   kubeseek scan           # 바로 스캔
   ~~~

3. 요약에서 성립한 경로와 먼저 고칠 조치를 봅니다. 터미널에서는 이어서 결과 화면이 열리고, 나중에는 `kubeseek report`로 다시 봅니다. 결과는 `kubeseek-results/<클러스터>-<시각>/`에 남습니다.

접속이 안 되거나 결과가 비면 `kubeseek doctor`를 실행합니다. 연결과 권한은 [클러스터에 연결하기](#클러스터에-연결하기), 실행은 [처음 실행하기](#처음-실행하기)에 자세히 있습니다.

### 최소 요구 사양

| 항목 | 내 컴퓨터에서 스캔 | 인클러스터 정기 스캔 | 인클러스터 대시보드 |
| --- | --- | --- | --- |
| 운영체제·CPU | Linux, macOS, Windows / amd64, arm64 | Linux 노드 | Linux 노드 |
| CPU | 1코어 이상 | 요청 1코어 | 요청 0.25코어 |
| 메모리 | 여유 2 GB 이상 | 요청 1.5 GiB, 제한 2 GiB | 요청 1.5 GiB, 제한 2.5 GiB |
| 디스크 | 결과 폴더 하나에 수십 MB | 결과 볼륨 5 GiB | 데이터 볼륨 5 GiB |

- 판정 엔진은 프로세스 하나가 2 GB를 넘지 않도록 스스로 제한합니다. 클러스터 안에서 메모리 제한을 2 GiB보다 낮추면, 큰 클러스터에서는 보고서를 남기지 못하고 OOMKilled로 끝납니다.
- 정기 스캔과 대시보드는 각각 2 GB쯤 쓰므로, 가능하면 서로 다른 노드에서 돌게 되어 있습니다.
- 디스크: 실제 클러스터에서 `report.json` 하나가 20~70 MB였습니다. 결과 볼륨 5 GiB에는 결과를 수십 번 쌓을 수 있습니다.

### 함께 쓰는 프로그램

스캔과 결과 보기에는 KubeSeek 릴리스 폴더만 있으면 됩니다. 아래는 해당 기능을 쓸 때만 필요합니다.

| 프로그램 | 필요한 때 |
| --- | --- |
| kubectl | `install`, `access`, `settings`, `uninstall`, `dashboard`, `results`. 클러스터와 마이너 버전 차이가 1 이하인 것 |
| kubeconfig의 로그인 플러그인 | kubeconfig가 쓰는 경우. EKS는 `aws` CLI, GKE는 `gke-gcloud-auth-plugin`, AKS는 `kubelogin` |
| aws CLI | EKS 보충 자료를 직접 수집할 때(`--aws`) |
| Docker | 인클러스터 설치용 이미지를 빌드할 때 |
| Go 1.27.4, Node 22.18 이상과 npm | 소스에서 빌드할 때(Node는 대시보드) |

kubectl이 없는데 kubectl이 필요한 명령을 실행하면, 이 컴퓨터의 OS에 맞는 설치 명령을 보여 줍니다(Windows는 `winget`, macOS는 `brew`, Linux는 `dl.k8s.io`에서 받는 `curl`). 보여 주기만 하고 대신 설치하지는 않습니다.

### 지원하는 Kubernetes 버전

| 버전 | 확인한 패치 |
| --- | --- |
| 1.33 | 1.33.0 ~ 1.33.13 |
| 1.34 | 1.34.0 ~ 1.34.13 |
| 1.35 | 1.35.0 ~ 1.35.10 |
| 1.36 | 1.36.0 ~ 1.36.6 |
| 1.37 | 1.37.0 ~ 1.37.2 |

- 이 범위 밖의 클러스터도 스캔할 수 있습니다. 다만 버전에 따라 결과가 달라지는 판정(기능 게이트 기본값 등)은 판단 불가가 됩니다.
- 시험판(예: `1.38.0-alpha.1`)은 범위 밖으로 봅니다.

### 설치 스크립트가 하는 일

[빠른 시작](#빠른-시작)의 설치 명령은 저장소의 설치 스크립트를 받아 실행합니다.

- 최신 릴리스에서 이 컴퓨터의 OS·CPU에 맞는 압축 파일을 받고, 같은 릴리스의 `checksums.txt`로 확인한 뒤 한 폴더에 풉니다.
- 설치 위치: Linux·macOS는 `~/.local/kubeseek`, Windows는 `%LOCALAPPDATA%\kubeseek`
- 그 폴더를 PATH에 넣습니다. Linux·macOS는 쓰는 셸의 시작 파일(`~/.bashrc`, `~/.zshrc` 등)에 한 줄을 더하고, Windows는 사용자 PATH에 더합니다. 새 터미널부터 `kubeseek`으로 실행됩니다.
- 다시 실행하면 새 버전으로 바꿉니다. 지우는 방법은 [KubeSeek 지우기](#kubeseek-지우기)에 있습니다.
- 환경 변수로 바꿀 수 있습니다: `KUBESEEK_VERSION`(설치할 버전, 예: `1.2.2`), `KUBESEEK_INSTALL_DIR`(설치 위치), `KUBESEEK_NO_MODIFY_PATH=1`(PATH를 건드리지 않음).
- 스크립트를 먼저 읽어 보고 싶으면 저장소의 [`install.sh`](install.sh), [`install.ps1`](install.ps1)를 봅니다.

### KubeSeek 지우기

순서대로 합니다.

1. 클러스터에 `kubeseek install`로 설치한 것이 있으면 먼저 지웁니다. 프로그램을 지운 뒤에는 이 명령을 쓸 수 없습니다.

   ~~~sh
   kubeseek uninstall
   ~~~

   첫 화면의 삭제 메뉴와 같습니다. 클러스터의 KubeSeek 리소스, 이 컴퓨터의 스캔용 kubeconfig와 설정을 지웁니다. 프로그램은 지우지 않습니다.

2. 이 컴퓨터에서 KubeSeek을 지웁니다.

   ~~~sh
   curl -fsSL https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/uninstall.sh | sh   # Linux·macOS
   ~~~

   ~~~powershell
   irm https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/uninstall.ps1 | iex       # Windows PowerShell
   ~~~

   지우는 것:

   | 항목 | Linux | macOS | Windows |
   | --- | --- | --- | --- |
   | 설치 폴더 | `~/.local/kubeseek` | `~/.local/kubeseek` | `%LOCALAPPDATA%\kubeseek` (MCP 캐시 포함) |
   | PATH | 셸 시작 파일에 설치 스크립트가 더한 줄 (원래 파일은 `<파일>.kubeseek-bak`으로 남김) | 같음 | 사용자 PATH의 설치 폴더 |
   | 설정 | `~/.config/kubeseek` | `~/Library/Application Support/kubeseek` | `%APPDATA%\kubeseek` |
   | MCP 캐시 | `~/.cache/kubeseek` | `~/Library/Caches/kubeseek` | 설치 폴더 안 |

   - 다른 위치에 설치했으면 설치 때와 같은 `KUBESEEK_INSTALL_DIR`를 줍니다.
   - 스캔 결과(`kubeseek-results` 폴더)와 내 컴퓨터 대시보드 데이터(`kubeseek-server-data` 폴더)는 기록으로 남기는 경우가 많아 지우지 않습니다. `kubeseek`을 실행한 폴더에 있으니 직접 지웁니다.
   - 손으로 복사했거나 `make install`로 넣은 다른 `kubeseek`이 PATH에 남아 있으면 그 위치를 알려 줍니다. 그 파일은 직접 지웁니다(`make install`이면 같은 PREFIX로 `make uninstall`).
   - 지운 뒤에는 새 터미널을 엽니다. 열려 있던 터미널은 이전 PATH를 그대로 가지고 있습니다.
   - 스크립트를 먼저 읽어 보고 싶으면 저장소의 [`uninstall.sh`](uninstall.sh), [`uninstall.ps1`](uninstall.ps1)를 봅니다.

### 릴리스 파일 직접 받기

스크립트를 쓸 수 없으면 [Releases](https://github.com/kubeseek-project/kubeseek/releases)에서 운영체제와 CPU에 맞는 압축 파일 하나를 받습니다.

| 운영체제 | 파일 |
| --- | --- |
| Linux | `kubeseek_<버전>_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` |
| macOS | `kubeseek_<버전>_darwin_amd64.tar.gz`, `..._darwin_arm64.tar.gz` |
| Windows | `kubeseek_<버전>_windows_amd64.zip`, `..._windows_arm64.zip` |

받은 파일은 같은 릴리스의 `checksums.txt`로 확인할 수 있습니다.

압축을 풀면 한 폴더에 모두 들어 있습니다.

| 파일 | 하는 일 |
| --- | --- |
| `kubeseek` | CLI. 아래 도구들을 같은 폴더에서 찾아 실행합니다 |
| `scenario-engine`, `kubeseek-collector`, `action-recommendation` | 판정, 수집, 조치 추천 |
| `kubeseek-server`, `kubeseek-runner`, `dashboard/` | 내 컴퓨터에서 띄우는 대시보드(`kubeseek serve`) |
| `kubeseek-mcp`, `MCP.md` | MCP 서버와 탐지 룰 생성기, 그 설명 |

폴더를 나누거나 파일 일부만 옮기지 말고, 폴더째 두고 그 폴더를 PATH에 넣으세요.

Linux·macOS (`<버전>`은 받은 파일의 버전, 예: `1.2.2`):

~~~sh
mkdir -p ~/.local/kubeseek
tar -xzf kubeseek_<버전>_linux_amd64.tar.gz -C ~/.local/kubeseek --strip-components=1
export PATH="$HOME/.local/kubeseek:$PATH"   # ~/.bashrc, ~/.zshrc 등에도 추가
kubeseek version
~~~

- 새 버전으로 바꿀 때는 `~/.local/kubeseek`를 지우고 다시 풉니다.
- PATH에 넣지 않고 압축을 푼 폴더에서 `./kubeseek`로 실행해도 됩니다.

Windows: zip을 풀고 그 폴더에서 `.\kubeseek.exe version`을 실행합니다. 계속 쓰려면 그 폴더를 사용자 PATH에 넣습니다.

실행 파일에 코드 서명이 없어서, 처음 실행할 때 운영체제가 막을 수 있습니다.

- macOS: 압축을 푼 폴더에서 아래를 실행합니다.
  ~~~sh
  xattr -dr com.apple.quarantine .
  ~~~
- Windows: 압축을 풀기 전에 zip 파일 속성에서 "차단 해제"를 선택합니다.

### 소스에서 빌드

Go 1.27.4가 필요합니다.

Linux·macOS:

~~~sh
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
make                       # 실행 파일 4개를 bin/에
make build-server          # 선택: 대시보드 서버
make build-mcp             # 선택: MCP 탐지 룰 생성기
sudo make install
~~~

- `sudo make install`은 `bin/`의 실행 파일을 `/usr/local/bin`에 복사합니다. 서버와 MCP 실행 파일은 빌드해 둔 경우에만 복사합니다.
- sudo 없이 홈에 두려면 `make install PREFIX=$HOME/.local`을 씁니다. 지울 때는 같은 PREFIX로 `make uninstall`을 실행합니다.
- `make`는 sudo 없이 실행하세요. root로 빌드하면 `bin/`과 Go 캐시가 root 소유가 됩니다.

Windows PowerShell:

~~~powershell
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
.\build.ps1                # -Server, -Mcp로 서버와 MCP도
~~~

실행 파일은 `bin\`에 생깁니다. 실행 정책 때문에 막히면 `powershell -ExecutionPolicy Bypass -File .\build.ps1`로 실행합니다.

`make`나 `build.ps1`을 쓸 수 없으면 저장소 루트에서 아래를 실행합니다.

~~~sh
go build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek
~~~

소스에서 빌드한 대시보드는 Node 22.18 이상과 npm으로 화면 파일을 따로 만듭니다([`dashboard/README.md`](dashboard/README.md)). `kubeseek serve --dashboard DIR`로 그 폴더를 알려 줍니다.

## 클러스터에 연결하기

내 컴퓨터에서 스캔할 때는 클러스터 안에 아무것도 설치하지 않아도 됩니다. 필요한 것은 세 가지입니다.

1. **kubeconfig:** 수집기가 kubeconfig를 직접 읽어 API 서버에 HTTPS로 붙습니다. kubectl은 필요 없습니다.
2. **네트워크:** 이 컴퓨터에서 API 서버 주소(보통 6443 포트)에 닿아야 합니다. 닿지 않으면 VPN이나 SSH 터널을 쓰거나, 닿는 곳에서 수집만 합니다([수집과 판정을 다른 곳에서](#수집과-판정을-다른-곳에서)).
3. **읽기 권한:** kubeconfig의 계정이 클러스터 오브젝트를 읽을 수 있어야 합니다. [권한 준비](#권한-준비)를 봅니다.

### kubeconfig를 고르는 순서와 인증

- 순서: `--kubeconfig`로 준 파일 → 환경 변수 `KUBECONFIG` → (Pod 안이면) Pod의 서비스 계정 → `~/.kube/config`. context는 `--context`로 고르고, 없으면 현재 context를 씁니다.
- 지원하는 인증: 토큰, 토큰 파일, 클라이언트 인증서, exec 로그인 플러그인. kubeconfig의 `proxy-url`이나 `HTTPS_PROXY` 같은 환경 변수의 프록시를 따릅니다.
- 받지 않는 것:
  - `insecure-skip-tls-verify`가 켜진 kubeconfig. 서버를 확인하지 않고 자격 증명을 보내지 않으려는 것으로, 꼭 필요하면 `--allow-insecure-tls`를 줍니다.
  - `auth-provider`와 아이디·비밀번호 인증.
  - 로그인 창이 필요한 exec 플러그인. 먼저 로그인해 둡니다.
  - 평문 http. 이 컴퓨터(loopback) 주소일 때만 받습니다.
- kubeconfig가 아예 없으면(압축을 푼 직후 등) 첫 화면은 스캔 대신 "kubeconfig 준비하기"를 보여 줍니다. 받은 파일을 고르거나, 받는 방법(관리자의 에이전트리스 설치, EKS·GKE·AKS, 직접 운영하는 클러스터)을 봅니다.

### 권한 준비

| 상황 | 할 일 |
| --- | --- |
| 관리자 kubeconfig가 있다 | 없음. 바로 `kubeseek scan` |
| 관리자 권한을 넘기지 않고 계속 스캔하고 싶다 | 에이전트리스로 읽기 전용 권한을 한 번 만들고, 그 권한만 가진 스캔용 kubeconfig 파일을 받습니다 |
| EKS에서 IAM 역할로 스캔한다 | [EKS](#eks) |
| 정기 스캔이나 클러스터 안 대시보드가 필요하다 | [인클러스터 정기 스캔과 대시보드](#인클러스터-정기-스캔과-대시보드) |

읽기 전용 권한은 클러스터 관리자가 관리자 kubeconfig로 한 번 만듭니다.

~~~sh
kubeseek install --agentless             # 읽기 전용 권한을 만들고 스캔용 kubeconfig 파일을 씀
kubeseek install --agentless --dry-run   # kubeseek을 쓰지 않는 관리자에게는 YAML만 넘겨 kubectl apply
~~~

- 만드는 것: 읽기 전용 ClusterRole, 이를 그룹 `kubeseek-readers`와 서비스 계정 `kubeseek/kubeseek-reader`에 연결하는 ClusterRoleBinding, 그 서비스 계정과 네임스페이스 `kubeseek`. Pod와 이미지는 없습니다.
- Secret 목록(list) 권한을 줄지는 기본값 없이 묻습니다. 빼면 공격 경로 대부분이 판단 불가로 남습니다. 묻지 않는 곳에서는 `--secrets`나 `--no-secrets`를 꼭 줍니다.
- 그다음 스캔용 kubeconfig 파일을 씁니다. 터미널에서는 세 가지를 묻고, 기본값은 Enter로 받습니다.
  - 스캔할 컴퓨터에서 API 서버에 닿는 주소(기본: 지금 context의 주소). 주소가 바뀌면 API 서버 인증서에 든 이름도 묻습니다.
  - 토큰 유효기간(기본 30일). API 서버에 요청해 받는 만료 있는 토큰이라 클러스터에 저장되지 않습니다.
  - 파일 위치(기본 `./kubeseek-reader-<context>.kubeconfig`).
- 파일은 쓴 사람만 읽을 수 있게 권한을 막아 둡니다(Windows는 ACL, Linux·macOS는 0600). 클러스터를 읽는 열쇠이니 스캔할 컴퓨터로만 옮깁니다.
- 묻지 않는 곳(`--yes`)에서는 `--server`, `--tls-server-name`, `--token-duration`, `--output`으로 주고, 주지 않은 값은 기본값을 씁니다. 지금 context의 주소가 `127.0.0.1` 같은 이 컴퓨터 주소이면 `--server`를 꼭 줍니다.
- 토큰이 끝나면 `kubeseek access`로 새로 받습니다. 다시 설치하지 않으며, 지난번 주소와 인증서 이름을 기본값으로 씁니다. 준 토큰을 모두 끊으려면 `kubeseek uninstall --agentless`를 실행합니다.
- 만료 7일 전부터 `scan`과 첫 화면이 알려 줍니다. 이미 만료됐으면 `scan`은 수집 전에 멈추고 새로 받는 명령을 보여 줍니다.
- 그룹과 Secret 목록 권한은 나중에 `kubeseek settings --agentless`로 바꿉니다.
- 권한 내용은 [`deploy/rbac`](deploy/rbac)에 있습니다. 클러스터 오브젝트의 get·list와, 따로 묻는 Secret 목록 권한입니다.
- Kubernetes 기본 역할 `view`로는 부족합니다. RBAC 오브젝트와 노드 같은 클러스터 범위 리소스를 읽지 못해 경로 대부분이 판단 불가가 됩니다. 몇몇 네임스페이스만 보는 계정도 스캔은 되지만, 보이지 않는 부분은 판단 불가입니다.
- 스캔할 컴퓨터가 API 서버에 바로 닿지 않을 때(SSH 터널 등)는 [`deploy/README.md`](deploy/README.md#온프레미스에서-읽기-전용-kubeconfig-만들기)를 봅니다.

## 처음 실행하기

### 첫 화면

터미널에서 `kubeseek`만 실행하면 화살표 키로 고르는 첫 화면이 뜹니다. 지금 클러스터, 마지막 스캔, 설치 상태, 권한을 보여 주고, 지금 스캔, 결과 보기, 지난 결과와 비교, 클러스터 바꾸기, 대시보드 열기, 클러스터에 설치·설정, AI 클라이언트 연결, 환경 점검, 언어 바꾸기를 여기서 고릅니다. 명령어를 몰라도 됩니다.

- 클러스터별로 고른 스캔 옵션을 기억했다가 "지금 스캔"에 그대로 씁니다.
- 받은 kubeconfig 파일은 "클러스터 바꾸기"에서 고르면 다음에 켤 때도 그 파일을 씁니다. "원래 kubeconfig로 돌아가기"를 고르거나 파일이 없어지면 원래대로 돌아갑니다.
- kubectl이 없으면 context 목록과 설치 상태만 비고, 스캔은 그대로 됩니다.
- CI처럼 터미널이 아닌 곳에서는 첫 화면 없이 명령과 플래그로 씁니다.

### 명령으로 스캔

~~~sh
kubeseek scan
~~~

- 현재 kubeconfig context의 클러스터를 스캔합니다. 다른 클러스터는 `--kubeconfig`, `--context`로 고릅니다.
- 끝나면 짧은 요약을 보여 줍니다. 성립한 경로 수, 가장 많은 경로를 끊는 조치, 설정 점검 결과입니다. 터미널에서는 이어서 화살표 키로 경로와 조치를 넘겨 보는 결과 화면이 뜹니다. 전체 요약은 `--full`입니다.
- 접속이 안 되거나 결과가 비면 `kubeseek doctor`로 점검합니다. 프로그램, context, 자격 증명과 만료일, API 서버 응답, 스캔이 읽을 종류마다 읽기 권한(종류마다 1개를 GET으로 읽어 봄)을 한 번에 보고, 문제마다 할 일을 보여 줍니다. 이대로 스캔할 수 없으면 종료 코드 3입니다.
- 결과는 새 폴더 `kubeseek-results/<클러스터>-<시각>/`에 생깁니다. `-o DIR`로 위치를 바꿀 수 있습니다.

| 파일 | 내용 |
| --- | --- |
| `report.html` | 브라우저로 여는 보고서 (`--html`을 줄 때) |
| `report.json` | 시나리오·경로별 판정 |
| `action-recommendations.json` | 성립한 경로마다 먼저 고칠 지점 (`--no-recommend`로 끔) |
| `checks.json` | 설정 점검 결과: 점검마다 양호·취약·판단 불가 (`--no-checks`로 끔) |
| `snapshot.json`, `supplement.json` | 수집한 내용 |
| `aws-supplement.json` | EKS 보충 자료 (`--aws`나 `--aws-input-dir`을 줄 때) |

저장한 결과는 다시 계산하지 않고 볼 수 있습니다. 폴더를 주지 않으면 가장 최근 결과를 읽습니다.

~~~sh
kubeseek report                                         # 요약
kubeseek report kubeseek-results/<폴더> --format html   # HTML 보고서
~~~

내장 시나리오 목록은 `kubeseek scenarios`, 시나리오 하나의 내용은 `kubeseek scenarios <ID>`로 봅니다. 명령 전체는 `kubeseek --help`, 명령마다 `kubeseek <명령> --help`에 있습니다.

### 화면 언어

화면 언어는 한국어와 영어입니다. 첫 화면의 "언어 · Language"나 명령 입력의 `lang en`으로 바꾸면 다음에 켤 때도 그 언어로 뜹니다. 그 밖에는 `--lang`, `KUBESEEK_LANG`, 고른 언어, 시스템 로캘(`LC_ALL`·`LC_MESSAGES`·`LANG`), Windows 표시 언어 순서로 정하고, 아무것도 없으면 영어입니다.

## 결과 읽는 법

공격 경로(`report.json`):

| 판정 | 뜻 |
| --- | --- |
| 성립 | 지금 설정으로 이 경로가 이어집니다. 조치 추천이 고칠 지점을 알려 줍니다. |
| 불성립 | 지금 설정으로는 경로가 끊겨 있습니다. |
| 판단 불가 | 수집한 자료나 모델로 판정하지 못했습니다. 요약에 판정하지 못한 이유가 나옵니다. |

설정 점검(`checks.json`):

| 결과 | 뜻 |
| --- | --- |
| 취약 | 점검 기준에 어긋나는 객체가 있습니다. 걸린 객체와 조치가 함께 나옵니다. |
| 양호 | 대상 객체가 모두 기준을 지킵니다. |
| 판단 불가 | 대상 목록을 다 수집하지 못하는 등의 이유로 판정하지 못했습니다. |
| 해당 없음 | 점검할 대상 객체가 없습니다. |
| 수용됨 | 취약한 객체를 모두 예외 파일로 받아들였습니다. 일부만 받아들이면 취약에 수용 개수가 붙습니다. |

- 결과는 설정만 보고 판정한 것입니다. 클러스터에서 실제로 공격을 실행하지 않습니다.
- 노드 인프라 구성 요소(calico-node, kube-proxy 같은 호스트 접근 DaemonSet, 컨트롤 플레인 Pod)에서 시작하는 경로와 점검 실패는 따로 묶어 보여 줍니다. 섞어 보려면 `--include-infra`를 줍니다.
- Secret 목록 권한(`deploy/rbac/base/secrets.yaml`)이 없으면 판단 불가가 크게 늘어납니다. 토큰을 가진 곳을 확정할 수 없기 때문입니다.
- 결과에는 클러스터 오브젝트 이름과 설정이 들어 있습니다. 클러스터를 볼 수 있는 사람끼리만 공유하세요.

## 활용

### 결과 살펴보기

~~~sh
kubeseek report <결과 폴더> -n shop                    # 이 네임스페이스를 지나는 경로만
kubeseek report <결과 폴더> --severity high            # 심각도로 거르기
kubeseek report <결과 폴더> --search cluster-admin     # 이 문구가 들어간 경로만
kubeseek report <결과 폴더> --path KubeSeek-015/p002   # 경로 하나 자세히
kubeseek report <결과 폴더> --criterion ease           # 조치를 조치 용이성 순으로
~~~

- 경로 하나를 자세히 보면 단계마다 근거, 시작 → 목표 쌍과 그 예시 경로, 먼저 고칠 조치와 그 대상을 보고 고치는 `kubectl get`·`kubectl edit` 명령이 나옵니다.
- 수집한 자산은 `kubeseek assets`로 봅니다. 종류·네임스페이스·문구로 거르고, 대시보드와 같은 열의 CSV로 내보냅니다.

~~~sh
kubeseek assets <결과 폴더> --kind Pod,Deployment -n shop
kubeseek assets <결과 폴더> --format csv -o assets.csv
~~~

### 설정 점검 보기

`kubeseek scan`은 공격 경로와 함께 설정 점검도 합니다. 결과는 `checks`로 봅니다.

~~~sh
kubeseek checks <결과 폴더>                            # 취약·판단 불가 점검 목록
kubeseek checks <결과 폴더> pod.privileged             # 점검 하나의 걸린 객체와 조치
kubeseek checks <결과 폴더> --group rbac -n shop       # 묶음·네임스페이스로 좁히기
kubeseek checks <결과 폴더> --framework isms-p         # ISMS-P 통제 항목별 결과
kubeseek checks <결과 폴더> --framework nist-800-53    # NIST SP 800-53 통제 항목별 결과
~~~

- 통제 항목 연결은 참고 자료입니다. 인증이나 준수 여부를 판정하지 않습니다.
- 점검 기능이 생기기 전에 만든 결과에는 `kubeseek checks <결과 폴더> --run`으로 점검만 더할 수 있습니다.
- 점검을 빼려면 `kubeseek scan --no-checks`를 씁니다.

### 사용자 정의 점검

조직 규칙을 YAML 파일에 CEL 식으로 적으면 내장 점검과 같은 결과 형식으로 함께 판정합니다. Kubernetes ValidatingAdmissionPolicy와 같은 `object` 문법을 씁니다.

~~~yaml
format: kubeseek.custom-checks.v1
checks:
  - id: custom.pod-label-team
    group: custom
    severity: MEDIUM
    target: [Pod]
    title: {ko: 팀 라벨 지정, en: Require team label}
    description: {ko: Pod에 team 라벨이 있어야 한다., en: Pods should define a team label.}
    remediation: {ko: metadata.labels.team을 추가한다., en: Add metadata.labels.team.}
    basis:
      - source: custom
        control: ORG-01
    rule:
      language: cel
      expression: has(object.metadata.labels) && ("team" in object.metadata.labels)
~~~

~~~sh
kubeseek scan --custom-checks org-checks.yaml            # 파일이나 디렉터리, 반복 가능
kubeseek checks <결과 폴더> --run --custom-checks org-checks/
~~~

- 대상은 Pod와 보안 설정을 수집하는 객체 13종(Namespace, Service, ServiceAccount, Role, ClusterRole, RoleBinding, ClusterRoleBinding, Deployment, StatefulSet, DaemonSet, Job, CronJob, NetworkPolicy)입니다.
- KubeSeek이 수집하지 않는 필드(환경 변수 값, 명령 등)를 읽는 규칙은 불러올 때 거부합니다. 형식: [`scenarios/schemas/custom-checks-v1.json`](scenarios/schemas/custom-checks-v1.json)

### 결과 비교

~~~sh
kubeseek diff <이전 결과 폴더> <새 결과 폴더>
kubeseek diff OLD NEW --fail-on-new      # CI: 전에 없던 성립 경로가 생기면 exit 1
~~~

- 조치 전후를 비교해 끊긴 경로와 새로 성립한 경로를 봅니다. 조치 완료 표시보다 이 비교가 증거입니다.
- 두 스냅샷 사이에 바뀐 객체와, 두 결과 모두 설정 점검이 있으면 새로 취약해지거나 해결된 객체도 보입니다.
- 인자 없이 `kubeseek diff`만 쓰면 한 클러스터의 가장 최근 결과 두 개를 비교합니다.

### 수집과 판정을 다른 곳에서

클러스터에 접근할 수 있는 곳에서 수집만 하고, 판정(`kubeseek scan DIR`)은 다른 컴퓨터에서 합니다.

~~~sh
kubeseek collect -o snap/
# snap/ 폴더를 옮긴 뒤
kubeseek scan snap/
~~~

### 사용자 시나리오

기본 시나리오는 실행 파일에 포함되어 있습니다. 팀에서 만든 시나리오는 별도 디렉터리에 두고 `--scenarios-dir`로 추가합니다.

[KubeSeek Scenario Template](https://github.com/kubeseek-project/kubeseek-scenario-template)은 예제 시나리오, 편집기용 JSON Schema, 자동 검증 workflow가 들어 있는 GitHub Template repository입니다. **Use this template**로 저장소를 만든 뒤 `scenarios/`의 YAML을 고치면 됩니다.

~~~sh
kubeseek scenarios --scenarios-dir ./scenarios
kubeseek scan --scenarios-dir ./scenarios
~~~

### CI에서 차단과 위험 수용

~~~sh
kubeseek scan --fail-on-paths                 # 성립한 경로가 있으면 exit 1
kubeseek scan --fail-on-checks high           # HIGH 점검에 취약이 있으면 exit 1 (medium이면 MEDIUM 이상)
kubeseek scan --exceptions exceptions.yaml    # 받아들인 경로·점검 취약 표시
~~~

- 알고 받아들인 위험은 예외 파일에 적습니다. 경로는 연결 단위로, 점검은 `check:` 항목으로 취약 객체 단위로 좁힐 수 있습니다. 만료일은 필수입니다.
- 예외로 덮인 경로와 점검 취약은 목록에서 사라지지 않고 수용됨으로 보입니다.
- 수용된 항목은 `--fail-on-paths`, `--fail-on-checks`에서 세지 않습니다. OCSF·ASFF에는 Suppressed 상태로 나갑니다.
- 파일 형식: [`cli/README.md`](cli/README.md#위험-수용-파일-exceptionsyaml)

### 표준 형식으로 내보내기

~~~sh
kubeseek report <결과 폴더> --format ocsf -o findings.json                  # 공격 경로, OCSF 1.3.0
kubeseek report <결과 폴더> --format asff -o asff.json                      # 공격 경로, AWS Security Hub
kubeseek report <결과 폴더> --format csv -o paths.csv                       # 모든 경로
kubeseek checks <결과 폴더> --result all --format asff -o checks-asff.json  # 설정 점검, AWS Security Hub
kubeseek checks <결과 폴더> --result all --format csv -o checks.csv         # 모든 점검과 객체
aws securityhub batch-import-findings --cli-input-json file://asff.json --region ap-northeast-2  # ASFF 파일을 Security Hub에 올리기
~~~

- 공격 경로는 성립한 경로를, 설정 점검은 점검과 객체 한 쌍을 결과(finding) 하나로 내보냅니다.
- 설정 점검을 `--result all`로 내보내면 그사이 고친 객체가 통과(PASSED)로 나가, Security Hub에서 해결로 바뀝니다.
- 노드 인프라 객체를 내보내지 않으려면 `checks`에 `--exclude-infra`를 줍니다.
- ASFF 파일은 Security Hub에 그대로 올릴 수 있습니다. 한 번에 100건까지 올라가므로 100건이 넘으면 `asff.json`, `asff-2.json`, `asff-3.json`…으로 나눠 쓰고, 파일마다 올리는 명령을 알려 줍니다. 내보낸 건수 같은 요약은 터미널에 나옵니다.
- ASFF의 AWS 계정과 리전은 처음 내보낼 때 터미널에서 묻고 저장해 둡니다. 다음부터는 저장한 값이 맞는지만 묻습니다.
- CI처럼 물을 수 없는 곳에서는 `--aws-account-id`, `--aws-region` 플래그나 환경 변수 `KUBESEEK_AWS_ACCOUNT_ID`, `KUBESEEK_AWS_REGION`(또는 `AWS_REGION`)으로 줍니다. 제품 ARN을 주지 않으면 계정의 기본 제품을 씁니다.

### 내 컴퓨터에서 대시보드

~~~sh
kubeseek serve      # http://127.0.0.1:8080
~~~

- 릴리스 폴더의 대시보드 서버를 띄웁니다. 대시보드에서 시작하는 스캔은 지금 kubeconfig context로 합니다.
- 이 클러스터의 `kubeseek-results/` 결과도 대시보드에 넣어 보여 줍니다(`--no-import`로 끔).
- 저장한 수집본으로 오프라인 실행: `kubeseek serve --snapshot kubeseek-results/<폴더>`
- 서버에는 아직 로그인이 없습니다. `--listen`은 127.0.0.1로 두세요.

### 인클러스터 정기 스캔과 대시보드

KubeSeek은 컨테이너 이미지를 배포하지 않습니다. 저장소의 `Dockerfile`로 빌드해 클러스터가 받을 수 있는 레지스트리에 올립니다.

~~~sh
docker build -t registry.example.com/kubeseek:1 .
docker push registry.example.com/kubeseek:1
kubeseek install --image registry.example.com/kubeseek:1 --dashboard
~~~

- `install`은 kubectl로 네임스페이스, 읽기 권한, 결과 볼륨, 매일 도는 CronJob을 만듭니다. 쓰기 전에 무엇을 만들지 보여 주고 묻습니다. 터미널에서 `kubeseek install`만 실행하면 설치 방식(인클러스터 또는 에이전트리스)과 이미지 주소를 묻습니다.
- 인클러스터 스캔은 설치한 서비스 계정으로 API 서버에 접속합니다. kubeconfig나 따로 해 둘 연결 설정은 없습니다.
- Secret 목록 권한을 줄지는 기본값 없이 `--yes`여도 묻습니다. 터미널이 아닌 곳(CI)에서는 `--secrets`나 `--no-secrets`를 꼭 줍니다.
- 설치가 끝나면 첫 스캔을 바로 돌릴지 묻습니다. 묻지 않는 곳에서는 `--scan-now`를 줍니다.
- `--dashboard`를 주면 대시보드 서버도 클러스터에서 돕니다. 메모리가 2GB쯤 필요합니다. `kubeseek dashboard`로 엽니다(127.0.0.1로 port-forward). 대시보드에는 아직 로그인이 없습니다.
- 쌓인 결과는 `kubeseek results`로 보고, `kubeseek results pull`로 `kubeseek-results/`에 가져옵니다.
- 기본 StorageClass가 없으면 `--storage-class`, 특정 노드에 고정하려면 `--node-selector`, 스캔이 API 서버에만 나가게 하려면 `--network-policy`를 줍니다.
- `--dry-run`은 적용하지 않고 YAML만 출력합니다(검토, GitOps).

설치한 뒤 설정은 `kubeseek settings`로 보고, 같은 이름의 플래그로 바꿉니다. 다시 설치하지 않아도 됩니다.

~~~sh
kubeseek settings                                   # 지금 설정
kubeseek settings --schedule "0 2 * * *"            # 스캔 시각(UTC cron)
kubeseek settings --image registry.example.com/kubeseek:2 --no-dashboard
~~~

- 끈 설정의 리소스는 지웁니다. 첫 화면에서는 "클러스터에 설치·설정"에서 골라 바꾸고, 스캔 시각은 이 컴퓨터 시간으로 넣으면 UTC cron으로 바꿔 저장합니다.
- 지울 때는 `kubeseek uninstall`을 실행합니다. 터미널에서는 클러스터에 있는 KubeSeek 리소스를 보여 주고, 모두 지워 설치 전 상태로 돌릴지, 하나씩 고를지 묻습니다. 묻지 않는 곳에서는 `--yes`(클러스터 안 설치만, 볼륨은 남김), `--delete-results`(볼륨까지), `--agentless`(읽기 권한만), `--all`(전부)로 고릅니다.
- 매니페스트를 직접 쓰려면 [`deploy/README.md`](deploy/README.md)를 봅니다.

### AI 클라이언트(MCP)와 탐지 룰

Claude Desktop, Claude Code 같은 MCP 클라이언트에서 KubeSeek 결과를 물어볼 수 있습니다. 어떤 공격 경로가 왜 성립하는지, 무엇을 먼저 어떻게 고칠지, 설정 점검, 지난 스캔과 달라진 점, 위험 수용과 조치 진행을 답합니다. 도구는 읽기만 합니다.

~~~sh
kubeseek mcp install --client claude-code      # 또는 claude-desktop, print(다른 클라이언트용 항목 출력)
~~~

Claude Code에서는 플러그인으로도 설치할 수 있습니다. MCP 연결과 함께 검사 결과 요약(`/kubeseek:attack-paths`), 탐지 룰 만들기(`/kubeseek:siem-rules`) 스킬이 들어 있습니다. 설정값은 [`plugins/kubeseek/README.md`](plugins/kubeseek/README.md)에 있습니다.

~~~sh
claude plugin marketplace add kubeseek-project/kubeseek
claude plugin install kubeseek@kubeseek
~~~

- 플러그인과 `kubeseek mcp install --client claude-code`는 하나만 씁니다. 둘 다 있으면 도구가 두 번 보입니다.
- 등록 후 클라이언트가 `kubeseek mcp serve`를 직접 실행합니다. 따로 띄워 둘 서버는 없습니다.
- 클러스터에 대시보드 서버가 있으면 내 kubeconfig로 127.0.0.1에 port-forward를 열어 그 서버의 최신 스캔 결과를 읽습니다. 없으면 같은 클러스터를 스캔하는 이 컴퓨터의 대시보드(`kubeseek serve`)를 읽고, 그것도 없으면 이 컴퓨터의 `kubeseek-results/`를 읽습니다(`--source`, `--context`, `--results`).
- 대시보드에서 읽으면 위험 수용과 조치 진행 도구까지 서버와 같은 도구가 나옵니다. 에이전트리스라면 `kubeseek serve`를 먼저 띄운 뒤 클라이언트를 켜세요. 클라이언트가 `kubeseek mcp serve`를 실행할 때 대시보드를 찾습니다.
- `--siem`을 주면 공격 경로를 탐지 룰로 바꾸는 도구도 켭니다: Kubernetes 감사 로그용 Sigma 룰, Splunk·Elastic·Microsoft Sentinel 쿼리, Falco 룰.
- 탐지 룰만 파일로 만들려면 릴리스 폴더의 `kubeseek-mcp`를 씁니다: [`mcp/README.md`](mcp/README.md)

## EKS

EKS에서는 클러스터 밖(PC, CI 러너, 보안팀 계정의 EC2 등)에서 스캔하는 에이전트리스 방식을 권장합니다. 컨테이너 이미지를 올리지 않고 읽기 전용 RBAC 그룹 바인딩만 설치합니다.

~~~sh
# 1. 클러스터 관리자: 읽기 전용 ClusterRole과 그룹 바인딩 설치 (기본 그룹: kubeseek-readers)
kubeseek install --agentless

# 2. 클러스터 관리자: 스캔용 IAM 역할을 그룹에 연결 (인증 모드가 API / API_AND_CONFIG_MAP일 때)
aws eks create-access-entry --cluster-name <CLUSTER> --principal-arn <ROLE_ARN> --kubernetes-groups kubeseek-readers

# 3. 스캔 실행자: kubeconfig 갱신 후 스캔 (EKS 보충 자료까지)
aws eks update-kubeconfig --name <CLUSTER> --region <REGION> --role-arn <ROLE_ARN>
kubeseek scan --aws
~~~

- 인증 모드가 `CONFIG_MAP`이면 `create-access-entry` 대신 `kube-system/aws-auth`의 `mapRoles`에 `kubeseek-readers` 그룹을 넣습니다.
- `--aws`는 aws CLI로 Kubernetes API에 없는 자료를 읽기 전용으로 더 수집합니다: 클러스터 인증 모드와 OIDC 발급자, 액세스 항목과 연결 정책, Pod Identity 연결, IAM OIDC 공급자, EC2 노드의 메타데이터 옵션(IMDS)과 인스턴스 프로파일, IRSA·Pod Identity 역할의 신뢰 정책. 이 자료로 IRSA, Pod Identity, 노드 IMDS를 통해 IAM 역할을 얻는 경로를 판정합니다.
- 클러스터 이름·리전·프로필은 kubeconfig의 `aws eks get-token` 설정에서 읽고, `--aws-cluster`, `--aws-region`, `--aws-profile`로 바꿀 수 있습니다. 수집한 클러스터 주소가 스캔한 API 서버와 다르면 수집을 멈춥니다.
- 스캔에 필요한 IAM 권한은 kubeconfig용 `eks:DescribeCluster`뿐이고, `--aws`를 쓰면 EKS·EC2·IAM의 읽기 권한 몇 개가 더 필요합니다. 권한이 일부 없으면 실패하지 않고 그 부분만 비워 둡니다. 정책 예시는 [`deploy/README.md`](deploy/README.md#eks에서-밖에서-스캔하기-에이전트리스)에 있습니다.
- aws CLI를 쓸 수 없는 곳에서는 저장해 둔 aws CLI 출력으로 만듭니다: `kubeseek scan snap/ --aws-input-dir aws-raw/`
- 클라우드 신원 경로는 클러스터에 근거가 있을 때만 켭니다(`--cloud-paths auto`). EKS가 아닌 클러스터에서는 해당 없음으로 보고합니다.
- API 엔드포인트가 public이면 실행 환경의 IP가 `publicAccessCidrs`에 허용되어 있어야 하고, private 전용이면 VPC 안이나 VPN처럼 엔드포인트에 닿는 곳에서 수집합니다.
- EKS 안에 정기 스캔을 설치할 때는 이미지를 ECR에 올리고, EBS CSI 드라이버와 Fargate 노드를 확인합니다(`--node-selector eks.amazonaws.com/compute-type=ec2`). 절차는 [`deploy/README.md`](deploy/README.md#eks-인클러스터-설치-ecrebsfargate)에 있습니다.

## 더 읽을 거리

| 문서 | 내용 |
| --- | --- |
| [`cli/README.md`](cli/README.md) | CLI 명령, 위험 수용 파일, 출력 형식 |
| [`deploy/README.md`](deploy/README.md) | 권한, 매니페스트, EKS, 온프레미스 |
| [`collector/README.md`](collector/README.md) | 수집 입력과 수집하는 자료 |
| [`engine/README.md`](engine/README.md) | 판정 엔진 인터페이스 |
| [`recommend/README.md`](recommend/README.md) | 조치 추천 입력과 정책 |
| [`server/README.md`](server/README.md), [`dashboard/README.md`](dashboard/README.md) | 서버 API와 대시보드 개발 |
| [`mcp/README.md`](mcp/README.md) | MCP 도구와 탐지 룰 출력 |
| [`contracts/README.md`](contracts/README.md) | JSON 스키마와 OpenAPI 계약 |
| [`scenarios/README.md`](scenarios/README.md) | 시나리오 정의 형식 |

## 참여와 지원

- 버그와 기능 제안은 [GitHub Issues](https://github.com/kubeseek-project/kubeseek/issues)에 남겨 주세요.
- 코드나 문서 변경 절차, 코딩 규칙, 시험 방법은 [`CONTRIBUTING.md`](CONTRIBUTING.md)에 있습니다. 이 프로젝트는 GitHub pull request로 변경을 받습니다.
- 보안 취약점은 공개 이슈로 올리지 말고 [`SECURITY.md`](SECURITY.md)의 비공개 신고 절차를 이용해 주세요.
- 공개된 변경과 답변은 GitHub Issues와 pull request에서 검색할 수 있습니다. 한국어와 영어 모두 사용할 수 있습니다.
- 릴리스별 변경 내용은 [`CHANGELOG.md`](CHANGELOG.md)에 있습니다.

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
