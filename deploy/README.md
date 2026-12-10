# deploy/ — 배포

배포 매니페스트. 클러스터 안에서 KubeSeek을 Job 또는 CronJob으로 실행한다.

| 하위 | 내용 |
| --- | --- |
| `rbac/base/` | 기본 읽기 권한. `rbac.yaml`: Namespace `kubeseek`(PSA restricted), SA `kubeseek`, ClusterRole `kubeseek-read`(get/list). `secrets.yaml`: ClusterRole `kubeseek-secrets-list`(Secret list만), 뺄 수 있도록 따로 둔다 |
| `run/` | 실행: 결과 PVC, 1회 Job, 주기 CronJob, NetworkPolicy(선택), 결과 복사용 임시 Pod |
| `dashboard/` | 대시보드 서버(선택): `server.yaml`에 서버 데이터 PVC, Deployment `kubeseek-dashboard`, Service(ClusterIP) |
| `../Dockerfile` | 이미지: `kubeseek`, `scenario-engine`, `kubeseek-collector`, `action-recommendation`, 대시보드 서버 `kubeseek-server`·`kubeseek-runner`와 대시보드 정적 파일 |

새 수집 범위를 자동으로 켜지 않는다. 수집 범위를 넓힐 때는 수집기 코드와 이 매니페스트의 권한을 함께 바꾼다.

## 권한

- **base (`rbac.yaml`):** 수집기(`collector/internal/collect/targets.go`)가 읽는 kind에 get/list만 준다.
  - 리소스를 모두 이름으로 적는다. `*`를 쓰지 않으므로 Secret이 섞여 들어갈 수 없다.
  - Calico·Cilium 등 트래픽 정책 커스텀 kind도 base에 넣었다. 수집기는 이것들을 메타데이터만 요청하지만, RBAC에는 "메타데이터만" 권한이 없어 SA는 규칙 본문도 읽을 수 있다.
  - ConfigMap도 같다. 수집기는 값을 내보내지 않지만, SA는 값을 읽을 수 있다.
  - 수집기 시험 `TestRBACCoversTargets`가 `targets.go`와 이 YAML이 어긋나면 실패한다.
- **base (`secrets.yaml`):** Secret list만 준다. get·watch는 주지 않는다.
  - 이 권한이 없으면 보고서 대부분이 U가 된다. Secret 목록이 없으면 토큰 보유처와 Secret 대상을 확정할 수 없기 때문이다.
  - trivy-operator도 `operator.accessGlobalSecretsAndServiceAccount: true`가 기본이다(이미지 pull용 get/create/update).
  - 수집기는 메타데이터만 요청하지만, 이 권한을 받은 SA는 모든 Secret 본문을 읽을 수 있다. 그래서 KubeSeek 자신의 보고서에도 그런 주체로 나타난다.
  - 빼려면 설치할 때 `rbac.yaml`만 적용하거나, 설치한 뒤 `kubectl delete -f deploy/rbac/base/secrets.yaml`을 실행한다.
- **KubeSeek 자신의 객체 (기본은 표시, 빼기는 선택):**
  - Job·CronJob과 대시보드 서버 Deployment는 downward API로 자기 네임스페이스와 SA를 `KUBESEEK_SELF_NAMESPACE`, `KUBESEEK_SELF_SERVICE_ACCOUNT`에 넣는다. 수집기는 이 값으로만 자기 객체를 알아본다.
  - 기본(표시): 객체와 판정은 그대로 둔다. 터미널 요약과 HTML 보고서가 KubeSeek SA나 그 SA로 도는 Pod에서 출발하는 연결에 `[KubeSeek 자신]`을 붙이고, 몇 개인지 알려 준다. Secret list 권한 때문에 보통 여기서 Secret 읽기 경로가 나온다.
  - 빼기: `args`에 `--exclude-self`를 더한다(서버는 `--collect-arg=--exclude-self`, `kubeseek install --exclude-self`는 둘 다). 이 SA, 그 SA로 도는 Pod·Job·CronJob·Deployment·ReplicaSet, 이 SA에게만 권한을 주는 바인딩을 수집에서 뺀다. 그 컬렉션은 COMPLETE로 남지만 일부가 빠졌고, KubeSeek 권한으로 생기는 실제 위험 경로도 보고서에서 사라진다. 보고서는 무엇을 몇 개 뺐는지 적는다.
- 권한이 없는 kind는 수집 결과에 FAILED(forbidden)로 남고, 엔진은 그 kind가 필요한 판정을 U로 둔다. 실행 자체는 실패하지 않는다.
- admission probe(`--probe-admission`)는 인클러스터에서 지원하지 않는다. `create pods`와 `impersonate`가 필요하기 때문이다.

## 설치와 실행

```sh
# 1. 이미지 (docker가 있는 곳에서)
docker build --build-arg VERSION=$(git describe --always) -t kubeseek:dev .
# 레지스트리에 올리거나, 시험 클러스터에 직접 넣는다(kind load docker-image, k3s ctr images import 등).
# job.yaml·cronjob.yaml의 image: kubeseek:dev를 실제 이미지 이름으로 바꾼다.

# 2. 권한과 결과 볼륨
kubectl apply -f deploy/rbac/base/rbac.yaml
kubectl apply -f deploy/rbac/base/secrets.yaml      # Secret list. 빼면 보고서 대부분이 U가 된다(위 권한 절).
kubectl apply -f deploy/run/results-pvc.yaml
kubectl apply -f deploy/run/networkpolicy.yaml       # 선택. CNI가 NetworkPolicy를 강제할 때만 효과가 있다.

# 3. 1회 실행 또는 주기 실행
kubectl apply -f deploy/run/job.yaml
kubectl -n kubeseek logs -f job/kubeseek-scan
kubectl apply -f deploy/run/cronjob.yaml            # 매일 03:00 UTC

# 4. 결과 가져오기 (스캔이 끝난 뒤; 볼륨이 ReadWriteOnce)
#    kubeseek CLI가 있으면 아래 네 줄 대신 이것으로 된다(임시 Pod를 띄우고 지우는 것까지 한다).
kubeseek results                 # 결과 볼륨의 폴더 목록
kubeseek results pull            # 끝난 것 중 가장 최근 하나를 ./kubeseek-results로 (--all: 전부)
#    CLI 없이 kubectl만으로:
kubectl apply -f deploy/run/results-reader.yaml
kubectl -n kubeseek wait --for=condition=Ready pod/kubeseek-results-reader
kubectl -n kubeseek cp kubeseek-results-reader:/results/kubeseek-results ./kubeseek-results
kubectl -n kubeseek delete pod kubeseek-results-reader

# 5. 대시보드 (선택; 서버가 평가마다 이 Pod 안에서 수집·평가한다)
#    kubeseek CLI가 있으면: kubeseek install --image IMAGE --dashboard, 열기는 kubeseek dashboard
kubectl apply -f deploy/dashboard/server.yaml       # image: 를 바꾼 뒤
kubectl -n kubeseek rollout status deployment/kubeseek-dashboard
kubectl -n kubeseek port-forward --address 127.0.0.1 svc/kubeseek-dashboard 8080:8080   # http://127.0.0.1:8080
```

- 수집기는 Pod 안에서 kubeconfig 없이 자기 SA 토큰과 `ca.crt`로 API 서버에 접속한다. 토큰과 CA는 Pod에 마운트된 ServiceAccount 파일을 쓴다.
- 결과는 PVC의 `kubeseek-results/<클러스터 이름>…` 폴더에 실행마다 새로 쌓인다. 지운 적이 없으면 계속 늘어나므로, 결과 복사용 Pod에서 오래된 폴더를 지운다.
- 메모리: 엔진은 프로세스당 2 GB 상한 안에서 동작하도록 스스로 제한한다. 컨테이너 limit을 2Gi보다 낮추면 큰 클러스터에서 보고서 없이 OOMKilled로 끝난다.
- 시간: 클러스터에 따라 판정만 수십 분 걸릴 수 있다. Job의 `activeDeadlineSeconds`는 3시간이다.
- `--fail-on-paths`는 넣지 않았다. 경로가 있으면 종료 코드 1이 되어 Job이 실패로 처리된다.
- Job·CronJob은 조치 추천도 만든다(`action-recommendations.json`). 이미지에 `action-recommendation`이 들어 있다. 끄려면 `args`에 `--no-recommend`를 더한다. 추천 실행파일이 없거나 실패해도 보고서는 남고 경고만 난다.
- 동적 프로비저너가 없는 클러스터에서는 `results-pvc.yaml`과 서버 데이터 PVC가 Pending으로 남는다. PV를 먼저 만들거나 storageClassName을 지정한다(`kubeseek install --storage-class NAME`). install은 기본 StorageClass가 없으면 적용 전에 경고한다.
- 대시보드 서버: 로그인이 아직 없다. Service는 ClusterIP뿐이고 `kubeseek dashboard`(port-forward, 127.0.0.1)로만 연다. 평가 한 번에 엔진이 이 Pod 안에서 돌므로 limit은 2560Mi이고, 스캔 Pod와는 가능하면 다른 노드에 뜬다(preferred anti-affinity). 데이터(SQLite, 평가 결과)는 `kubeseek-server-data` PVC에 있다.
- 폐쇄망: 이미지를 내부 레지스트리로 옮기고 `image:`를 바꾼다. 결과 복사용 Pod의 `busybox:1.37`도 같다.

## 보안 주의

- 보고서에는 공격 경로와 객체 이름이 들어 있다. `kubeseek` 네임스페이스의 PVC, Pod exec, `kubectl cp`, `pods/portforward`·`services/proxy` 권한을 가진 사람을 제한한다. 대시보드에 닿는 사람은 평가를 보고 새로 시작할 수 있다.
- SA `kubeseek`은 클러스터 전체를 읽을 수 있다. 이 SA를 쓰거나 impersonate할 수 있는 주체를 제한한다.

## 삭제

```sh
kubectl -n kubeseek delete deployment/kubeseek-dashboard service/kubeseek-dashboard --ignore-not-found
kubectl delete -f deploy/run/cronjob.yaml -f deploy/run/job.yaml --ignore-not-found
kubectl delete -f deploy/rbac/base/secrets.yaml --ignore-not-found
kubectl delete -f deploy/rbac/base/rbac.yaml   # Namespace와 PVC(결과, 서버 데이터)까지 지워진다
```

## 이미지

- 이미지를 레지스트리에 올리지 않는다. 올린 이미지가 오래되어 알려진 취약점(Go 표준 라이브러리 등)을 안은 채 쓰이는 것을 피한다. 위 1단계처럼 루트 `Dockerfile`로 빌드해 자기 레지스트리에 둔다.
- 이미지는 distroless static 기반이다. 실행 파일 6개(엔진, 서버, 수집기, runner, CLI, 추천)와 대시보드 정적 파일이 들어 있다.

## 아직 하지 않은 것

- Helm chart: 공개 때 추가한다.
