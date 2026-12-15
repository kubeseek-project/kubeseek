# scenarios/ — 내장 시나리오 단일 원본

이 디렉터리는 KubeSeek 바이너리에 들어가는 **내장 카탈로그**의 단일 원본이다. Go 모듈이며, 코드는 `embed.go` 하나로 아래 파일을 `fs.FS`(`Files()`)로 제공한다. `go:embed`는 모듈 밖 파일을 읽지 못하므로 이 디렉터리 자체가 모듈이어야 한다.

조직별 사용자 시나리오는 이 디렉터리에 넣지 않는다. [kubeseek-scenario-template](https://github.com/kubeseek-project/kubeseek-scenario-template)에서 별도 저장소를 만든 뒤 `kubeseek scan --scenarios-dir ./scenarios`로 불러온다.

| 하위 | 내용 |
| --- | --- |
| `definitions/` | `KubeSeek-001` … `KubeSeek-071.yaml` 60개 평면 배치. 기본 선택 DEFAULT_382 = 372경로 + KubeSeek-064..071의 10경로. 사용자 정의 폴더는 최상위 yaml/yml만 읽음 |
| `schemas/` | 시나리오 YAML JSON Schema |
| `policy/` | 선택 범위(`scope.json`)·모델 계획(`model-plan.json`)·컨트롤러 카탈로그(`controller-catalog.json`) |
| `source-lock.json` | 정책 3개와 정의 파일의 해시. 수정 후 `python3 -I tools/source-lock.py`로 다시 계산 |

KubeSeek-001..063은 이전 엔진의 정의를 옮긴 것이고, KubeSeek-064..071은 지금 엔진에서 새로 작성한 정의다. 사용자 정의는 CUSTOM-900처럼 다른 접두사를 써도 된다.
