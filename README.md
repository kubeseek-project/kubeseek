# KubeSeek

Kubernetes 클러스터에서 성립하는 공격 경로와 먼저 고칠 지점을 찾는 도구.

`kubeseek scan`은 클러스터를 API로 읽기만 하고(GET), 내장 공격 경로 시나리오를 오프라인으로 평가합니다. 결과로 성립한 경로와 판정 근거, 경로별로 먼저 고칠 지점, HTML 보고서를 만듭니다. Secret 값, ConfigMap 데이터, Pod 로그는 수집하지 않습니다.

## 요구 사항

- Go 1.27.4 (소스에서 빌드할 때만 필요)
- 검사할 클러스터의 kubeconfig와 읽기 권한. 필요한 권한은 [`deploy/rbac/base`](deploy/rbac/base)에 있습니다.
- 대시보드를 쓸 때만: Node 22.18 이상과 npm

## 릴리스 파일로 설치

[Releases](https://github.com/kubeseek-project/kubeseek/releases)에서 운영체제와 CPU에 맞는 `kubeseek_<버전>_<os>_<arch>` 파일을 받아 풉니다(Linux·macOS는 `.tar.gz`, Windows는 `.zip`, CPU는 `amd64`·`arm64`). 풀린 폴더에 실행 파일 4개가 함께 있으니 그대로 두고 실행합니다. 받은 파일은 같은 릴리스의 `checksums.txt`로 확인할 수 있습니다.

~~~sh
tar -xzf kubeseek_0.1.0_linux_amd64.tar.gz
cd kubeseek_0.1.0_linux_amd64
./kubeseek scan --html
~~~

- Windows는 zip을 풀고 그 폴더에서 `.\kubeseek.exe scan --html`을 실행합니다.
- 실행 파일에 코드 서명이 없어 처음 실행할 때 운영체제가 막을 수 있습니다.
  - macOS: 압축을 푼 폴더에서 `xattr -d com.apple.quarantine kubeseek scenario-engine kubeseek-collector action-recommendation`을 실행합니다.
  - Windows: 압축을 풀기 전에 zip 파일 속성에서 "차단 해제"를 선택합니다.
- MCP 서버와 SIEM 룰 생성기는 `kubeseek-mcp_<버전>_<os>_<arch>` 파일입니다([`mcp/README.md`](mcp/README.md)).

## 빠른 시작

소스에서 빌드해 실행합니다.

Linux·macOS:

~~~sh
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
make
sudo make install
kubeseek scan --html
~~~

`sudo make install`은 실행 파일 4개를 `/usr/local/bin`에 복사합니다. sudo 없이 내 홈에 두려면 `make install PREFIX=$HOME/.local`을 쓰고, `~/.local/bin`이 PATH에 없으면 추가합니다. 지울 때는 같은 PREFIX로 `make uninstall`을 실행합니다. 설치하지 않고 `bin/kubeseek`로 바로 실행해도 됩니다. `make`는 sudo 없이 실행하세요(root로 빌드하면 `bin/`과 Go 캐시가 root 소유가 됩니다).

Windows PowerShell:

~~~powershell
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
.\build.ps1
bin\kubeseek.exe scan --html
~~~

PowerShell 실행 정책 때문에 `.\build.ps1`이 막히면 `powershell -ExecutionPolicy Bypass -File .\build.ps1`로 실행하거나, 저장소 루트에서 아래 한 줄을 그대로 실행합니다. `make`가 없을 때도 같습니다.

~~~sh
go build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek
~~~

- 실행 파일 4개가 `bin/`에 생깁니다. `kubeseek`는 같은 폴더의 엔진(`scenario-engine`), 수집기(`kubeseek-collector`), 조치 추천(`action-recommendation`)을 실행하므로 네 파일을 함께 두세요(`make install`은 넷을 함께 복사합니다).
- `scan`은 현재 kubeconfig context의 클러스터를 검사합니다. 다른 곳을 보려면 `--kubeconfig`, `--context`를 줍니다.
- 결과는 새 폴더 `kubeseek-results/<클러스터>-<시각>/`에 생깁니다(`-o DIR`로 바꿀 수 있습니다).

| 파일 | 내용 |
| --- | --- |
| `report.html` | 브라우저로 여는 보고서(`--html`을 줄 때) |
| `report.json` | 시나리오·경로별 판정 |
| `action-recommendations.json` | 성립한 경로마다 먼저 고칠 지점(`--no-recommend`로 끔) |
| `snapshot.json`, `supplement.json` | 수집한 내용 |

이미 저장한 결과로 다시 볼 때는 `bin/kubeseek report <결과 폴더>`(요약)나 `--format html`(보고서)을 씁니다. 명령 전체는 `bin/kubeseek --help`와 `bin/kubeseek scan --help`에 있습니다.

## 수집과 평가를 다른 곳에서

클러스터에 접근할 수 있는 곳에서 수집만 하고, 평가는 다른 컴퓨터에서 할 수 있습니다.

~~~sh
bin/kubeseek collect -o snap/
# snap/ 폴더를 옮긴 뒤
bin/kubeseek scan snap/ --html
~~~

## 그 밖의 사용 방법

- **클러스터 안에서 주기적으로 실행:** Job·CronJob과 결과 PVC 매니페스트가 있습니다. [`deploy/README.md`](deploy/README.md)
- **클러스터에 설치:** `kubeseek install --image IMAGE`가 kubectl로 정기 스캔을 깔고, `--dashboard`면 대시보드 서버도 띄웁니다. 이미지는 배포하지 않으므로 루트 `Dockerfile`로 직접 빌드해 클러스터가 받을 수 있는 곳에 둡니다. 대시보드는 `kubeseek dashboard`로 열고(127.0.0.1로 port-forward), 쌓인 결과는 `kubeseek results pull`로 가져옵니다. [`deploy/README.md`](deploy/README.md)
- **대시보드:** API 서버(`make build-server` 또는 `.\build.ps1 -Server`)와 웹 화면 빌드가 필요합니다. [`server/README.md`](server/README.md), [`dashboard/README.md`](dashboard/README.md)
- **SIEM 탐지 룰·MCP 서버:** 공격 경로를 Sigma 룰과 Splunk·Elastic·Sentinel 쿼리, Falco 룰로 바꾸고, MCP 클라이언트(Claude Desktop 등)에 같은 기능을 도구로 제공합니다. `make build-mcp` 또는 `.\build.ps1 -Mcp`로 `bin/kubeseek-mcp`를 만듭니다. [`mcp/README.md`](mcp/README.md)
- **CI에서 차단:** `kubeseek scan --fail-on-paths`는 성립한 공격 경로가 있으면 종료 코드 1로 끝납니다.
- **표준 형식 내보내기:** `kubeseek report <결과 폴더> --format ocsf`(OCSF 1.3.0) 또는 `--format asff`(AWS Security Hub)로 성립한 경로를 결과(finding)로 내보냅니다. ASFF의 AWS 계정과 리전은 처음 내보낼 때 터미널에서 물어보고 저장해 두며, 다음부터는 그 값이 맞는지만 묻습니다. `--aws-account-id`, `--aws-region` 플래그나 환경 변수 `KUBESEEK_AWS_ACCOUNT_ID`, `KUBESEEK_AWS_REGION`(또는 `AWS_REGION`)으로 줄 수도 있습니다(CI처럼 묻지 못하는 곳). 제품 ARN은 주지 않으면 계정의 기본값을 씁니다.
- **위험 수용 예외:** 알고 받아들인 경로는 `--exceptions exceptions.yaml`로 표시합니다. 판정은 바뀌지 않고 경로는 목록에 남으며, `--fail-on-paths`와 OCSF·ASFF 내보내기에서만 빠집니다. 연결 단위로 좁힐 수 있고 만료가 필수입니다. 형식: [`cli/README.md`](cli/README.md#위험-수용-파일-exceptionsyaml)

## 개발

저장소 구조, 모듈 간 의존 규칙, 시험·검증 명령은 [`docs/development.md`](docs/development.md)에 있습니다.
