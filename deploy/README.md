# deploy/ — 배포

배포 매니페스트. 클러스터 안에서 KubeSeek을 Job 또는 CronJob으로 실행한다.

| 하위 | 내용 |
| --- | --- |
| `rbac/base/` | 기본 읽기 권한. `rbac.yaml`: Namespace `kubeseek`(PSA restricted), SA `kubeseek`, ClusterRole `kubeseek-read`(get/list). `secrets.yaml`: ClusterRole `kubeseek-secrets-list`(Secret list만), 뺄 수 있도록 따로 둔다 |
| `rbac/agentless/` | 에이전트리스 외부 스캔용. `reader.yaml`: Namespace `kubeseek`와 읽기 전용 SA `kubeseek-reader`(토큰은 `kubeseek access`가 만료 있게 발급). `rbac-group.yaml`, `secrets-group.yaml`: `rbac/base/`의 ClusterRole을 Kubernetes 그룹(`kubeseek-readers`)과 SA `kubeseek-reader`에 연결한다 |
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

## EKS에서 밖에서 스캔하기 (에이전트리스, 미검증)

> 실제 EKS 클러스터에서 검증하기 전까지는 미검증 상태입니다.

Amazon EKS에서는 클러스터 안에 Pod나 이미지를 두지 않고, 클러스터 밖(사용자 PC, CI 러너, 보안팀 계정 EC2 등)에서 원격으로 수집·평가하는 에이전트리스 방식을 기본으로 권장합니다.

1. **읽기 전용 권한 설치 (클러스터 관리자 1회):**
   ```sh
   kubeseek install --agentless                          # 기본 그룹: kubeseek-readers
   kubeseek install --agentless --group sec-readers      # 그룹 이름 지정 (system:/eks:/aws:/amazon:/iam: 접두어 불가)
   kubeseek install --agentless --no-secrets             # Secret 목록 권한 제외 (공격 경로 대부분이 미확정이 됨)
   kubeseek install --agentless --yes --secrets          # 묻지 않기 (CI): Secret 목록 권한은 --secrets나 --no-secrets로 꼭 정함
   kubeseek install --agentless --dry-run > rbac.yaml    # YAML만 출력
   ```
   - Secret 목록 권한은 기본값이 없습니다. `--secrets`·`--no-secrets`가 없으면 `--yes`여도 경고와 함께 묻고, 터미널이 아니면 exit 2입니다.
   - `ClusterRole`(`kubeseek-read`, `kubeseek-secrets-list`)과 `ClusterRoleBinding`(`kubeseek-read-group`, `kubeseek-secrets-list-group`)을 만듭니다. 바인딩은 그룹과 함께 서비스 계정 `kubeseek/kubeseek-reader`도 연결하므로 그 Namespace와 ServiceAccount도 만듭니다. CronJob, PVC, 이미지는 만들지 않습니다.
   - `aws eks get-token`으로 로그인한 context에서는 서비스 계정 토큰의 kubeconfig를 쓰지 않습니다. 아래 IAM 역할 연결을 씁니다. 토큰 kubeconfig가 따로 필요하면 `--output` 같은 플래그를 주거나 `kubeseek access`를 실행합니다([온프레미스](#온프레미스에서-읽기-전용-kubeconfig-만들기)와 같음).
   - 설치 뒤 그룹과 Secret 목록 권한은 `kubeseek settings --agentless`로 보고 바꿉니다(예: `--group sec-readers`, `--no-secrets`). 권한을 빼면 그 바인딩을 지웁니다.
   - 인클러스터 설치와 공존할 수 있습니다. `kubeseek uninstall --agentless`는 바인딩과 서비스 계정만 지우고, 인클러스터 SA 바인딩이 남아 있으면 ClusterRole은 유지합니다. 네임스페이스 `kubeseek`는 안에 다른 KubeSeek 리소스가 없을 때 함께 지웁니다.

2. **AWS 쪽 IAM 주체 연결 (클러스터 관리자 1회):**
   - 먼저 클러스터 인증 모드를 확인합니다:
     ```sh
     aws eks describe-cluster --name <CLUSTER> --query cluster.accessConfig.authenticationMode
     ```
   - `API` 또는 `API_AND_CONFIG_MAP`이면 액세스 항목(Access Entry)을 만듭니다(`AmazonEKSViewPolicy` 같은 EKS 기본 액세스 정책은 필요한 리소스를 다 주지 않으므로 연결하지 않고 위 ClusterRole을 씁니다):
     ```sh
     aws eks create-access-entry --cluster-name <CLUSTER> \
       --principal-arn <ROLE_ARN> --kubernetes-groups kubeseek-readers
     ```
   - `CONFIG_MAP`이면 `kube-system/aws-auth` ConfigMap의 `mapRoles`에 역할과 `kubeseek-readers` 그룹을 추가합니다.
   - 스캔용 IAM 역할에 필요한 IAM 권한은 kubeconfig 생성용 `eks:DescribeCluster`뿐입니다(`aws eks get-token`에는 별도 IAM 권한이 필요 없습니다).

3. **외부에서 스캔 실행:**
   ```sh
   aws eks update-kubeconfig --name <CLUSTER> --region <REGION> --role-arn <ROLE_ARN>
   kubeseek scan --html
   ```

4. **선택: AWS EKS 보충 자료 수집 (`--aws` / `--aws-input-dir`, 실제 EKS 미검증):**
   - Kubernetes API만으로는 볼 수 없는 EKS 클러스터 메타데이터(`authenticationMode`, `oidc.issuer`, `endpoint`), EKS 액세스 항목·연결 정책, Pod Identity Association(대상 역할 `targetRoleArn`·세션 태그 끔 `disableSessionTags` 포함), 클러스터 OIDC 발급자에 해당하는 IAM OIDC 공급자(있는지, URL, 클라이언트 ID 목록), EC2 노드 메타데이터 옵션(IMDSv1/v2·hop limit)과 인스턴스 프로파일 역할 매핑, 스냅샷 IRSA·Pod Identity가 참조하는 IAM 역할(Pod Identity 대상 역할 포함)의 **신뢰 정책(`AssumeRolePolicyDocument`)**을 에이전트리스 실행에서 추가로 수집해 `aws-supplement.json`으로 저장할 수 있습니다(인클러스터 실행에서는 AWS CLI를 호출하지 않고 건너뜁니다).
   - 클러스터의 Kubernetes 버전·플랫폼 버전·API 엔드포인트 공개/비공개 설정·`publicAccessCidrs`는 판정에 쓰지 않으므로 저장하지 않습니다. OIDC 공급자의 인증서 지문(thumbprint)·태그도 저장하지 않습니다.
   - 클러스터 이름·리전·`AWS_PROFILE`은 kubeconfig `exec` 플러그인(`aws eks get-token`)에서 자동 추출하며, 필요하면 `--aws-cluster`, `--aws-region`, `--aws-profile`로 덮어쓸 수 있습니다.
   - kubeconfig가 `aws eks get-token --role-arn …`(또는 `aws-iam-authenticator -r …`)로 역할을 맡아 Kubernetes에 로그인해도 KubeSeek은 그 역할을 맡지 않습니다. `--aws-profile` 없이 라이브 수집하면 기본 AWS 프로필로 수집했다는 경고를 출력합니다. 그 역할로 수집하려면 `~/.aws/config`에 `role_arn`·`source_profile`을 둔 프로필을 만들어 `--aws-profile`로 지정하세요. 역할 ARN은 `aws-supplement.json`에 저장하지 않습니다.
   - 수집 시 `describe-cluster`의 `cluster.endpoint`를 스캔한 Kubernetes API 서버와 대조해 다른 클러스터 정보가 붙지 않도록 막습니다. 대조 대상은 스냅샷 `collector.api_server`(수집기가 기록한 kubeconfig `server` URL)이고, 이것이 없으면 kubeconfig `server` URL입니다. 둘 다 EKS 엔드포인트(`*.eks.amazonaws.com`·`*.eks.amazonaws.com.cn`)인데 다르면 수집을 중단합니다. API 서버가 EKS 엔드포인트가 아니거나(SSH 터널·프록시 등) 기록이 없으면(이전 버전 스냅샷) 중단하지 않고 클러스터 정보만 남깁니다. 이때 액세스 항목·Pod Identity·IAM 역할·EC2 인스턴스·인스턴스 프로파일·OIDC 공급자 섹션은 호출하지 않고 `NOT_COLLECTED`(사유 `cluster_endpoint_unverified`)로 기록하며, CLI가 경고를 출력합니다.
   - **최소 읽기 전용 IAM 권한 (정책 예시):**
     - `eks:DescribeCluster`
     - `eks:ListAccessEntries`
     - `eks:DescribeAccessEntry`
     - `eks:ListAssociatedAccessPolicies`
     - `eks:ListPodIdentityAssociations`
     - `eks:DescribePodIdentityAssociation`
     - `ec2:DescribeInstances` (스냅샷 EC2 노드의 `MetadataOptions`와 `IamInstanceProfile.Arn`만 저장)
     - `iam:GetRole` (스냅샷 IRSA·Pod Identity 역할의 신뢰 정책만 읽으며 권한 정책·태그·설명은 저장하지 않습니다)
     - `iam:GetInstanceProfile` (노드 인스턴스 프로파일의 연결 역할 ARN만 저장)
     - `iam:GetOpenIDConnectProvider` (클러스터 OIDC 발급자의 IAM OIDC 공급자 하나만 조회하며 URL·클라이언트 ID 목록만 저장합니다. 없으면 "없음"으로 기록)
     ```json
     {
       "Version": "2012-10-17",
       "Statement": [
         {
           "Sid": "KubeSeekEKSReadOnly",
           "Effect": "Allow",
           "Action": [
             "eks:DescribeCluster",
             "eks:ListAccessEntries",
             "eks:DescribeAccessEntry",
             "eks:ListAssociatedAccessPolicies",
             "eks:ListPodIdentityAssociations",
             "eks:DescribePodIdentityAssociation"
           ],
           "Resource": [
             "arn:aws:eks:<REGION>:<ACCOUNT>:cluster/<CLUSTER>",
             "arn:aws:eks:<REGION>:<ACCOUNT>:access-entry/<CLUSTER>/*",
             "arn:aws:eks:<REGION>:<ACCOUNT>:podidentityassociation/<CLUSTER>/*"
           ]
         },
         {
           "Sid": "KubeSeekEC2MetadataReadOnly",
           "Effect": "Allow",
           "Action": [
             "ec2:DescribeInstances"
           ],
           "Resource": "*"
         },
         {
           "Sid": "KubeSeekIAMTrustPolicyReadOnly",
           "Effect": "Allow",
           "Action": [
             "iam:GetRole",
             "iam:GetInstanceProfile",
             "iam:GetOpenIDConnectProvider"
           ],
           "Resource": [
             "arn:aws:iam::<ACCOUNT>:role/*",
             "arn:aws:iam::<ACCOUNT>:instance-profile/*",
             "arn:aws:iam::<ACCOUNT>:oidc-provider/*"
           ]
         }
       ]
     }
     ```
     권한이 일부 없는 계정으로 실행해도 실패하지 않고 해당 섹션만 `FORBIDDEN`·`PARTIAL` 공백으로 기록됩니다. Pod Identity 대상 역할(`targetRoleArn`)이 다른 계정에 있으면 그 역할의 `iam:GetRole`은 보통 거부되어 `iam_roles`가 `PARTIAL`이 됩니다.
   - **실행 예시:**
     ```sh
     # 라이브 AWS CLI 수집 (kubeconfig exec에서 클러스터·리전·프로필 자동 추출)
     kubeseek scan --aws --html

     # 오프라인: 미리 저장해 둔 AWS CLI JSON 출력 디렉터리로 aws-supplement.json 생성 후 평가
     # (지원 파일: describe-cluster.json, list-access-entries.json, access-entries/*.json,
     #  associated-access-policies/*.json, iam-roles/*.json,
     #  list-pod-identity-associations.json, pod-identity-associations/*.json,
     #  ec2-instances.json, iam-instance-profiles/*.json,
     #  oidc-provider.json 또는 oidc-providers/*.json, list-open-id-connect-providers.json)
     kubeseek scan snap/ --aws-input-dir aws-raw/
     ```
   - OIDC 공급자 저장 파일: `aws iam get-open-id-connect-provider --open-id-connect-provider-arn arn:aws:iam::<ACCOUNT>:oidc-provider/<발급자 URL에서 https:// 뺀 부분>` 출력을 `oidc-provider.json`(또는 `oidc-providers/` 아래 아무 이름)으로 저장합니다. 공급자가 없음을 기록하려면 `aws iam list-open-id-connect-providers` 출력을 `list-open-id-connect-providers.json`으로 저장하세요. 목록에 없으면 "없음"으로, 목록에 있는데 상세 파일이 없으면 `NOT_COLLECTED`로 기록합니다.
   - 목록 파일은 `--max-items` 없이 전체를 저장하세요. 출력에 `nextToken`이나 `NextToken`이 남아 있으면 그 섹션은 일부만 있는 것(`PARTIAL`)으로 기록합니다. 목록 키(`accessEntries`, `associations`)가 없거나 배열이 아닌 목록 파일은 그 섹션을 `ERROR`로 기록합니다.
   - 저장 파일은 UTF-8(BOM 있어도 됨)이나 BOM이 있는 UTF-16(Windows PowerShell 5.1의 `>` 출력)으로 읽습니다. `--aws-cluster`·`--aws-region`(또는 kubeconfig에서 추출한 값)이 `describe-cluster.json`의 클러스터 이름·`cluster.arn` 리전과 다르면 수집을 중단합니다.
   - AWS CLI에는 AWS 이름·ARN에 쓰는 문자(영문·숫자와 `_ + = , . @ : / * -`)만 인자로 넘깁니다. 클러스터에서 읽은 역할 이름, 경로에 `#`·`!` 같은 문자가 든 IAM 주체 ARN 등은 호출하지 않고 해당 섹션을 `PARTIAL`로 남깁니다(클러스터 이름·프로필이면 수집 전체가 `ERROR`). 리전은 `AWS_REGION`·`AWS_DEFAULT_REGION` 환경 변수로, 프로필은 `--profile` 인자로 넘깁니다(환경에 다른 계정 키가 있어도 지정한 프로필이 우선).

5. **네트워크 접근 안내:**
   - 수집 단계만 클러스터 API 엔드포인트에 닿으면 되고, 평가와 보고서 생성은 오프라인입니다.
   - **public 엔드포인트:** `publicAccessCidrs`에 스캔을 실행하는 호스트/CI 러너의 송신 IP 대역이 포함되어 있어야 합니다.
   - **private 전용 엔드포인트:** 클러스터 VPC 안의 EC2·CI 러너나 VPN/Direct Connect처럼 API 엔드포인트에 도달할 수 있는 네트워크에서 `kubeseek collect -o snap/`을 실행한 뒤, `snap/`을 옮겨 오프라인에서 `kubeseek scan snap/`을 실행할 수 있습니다.

### EKS 인클러스터 설치 (ECR·EBS·Fargate, 미검증)

EKS 클러스터 안에서 정기 스캔이나 대시보드를 운영하려면, 이미지를 직접 빌드해 Amazon ECR에 올리고 설치합니다.

```sh
# 1. ECR 저장소 생성 및 로그인
aws ecr create-repository --repository-name kubeseek --region <REGION>
aws ecr get-login-password --region <REGION> | \
  docker login --username AWS --password-stdin <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com

# 2. 멀티아키텍처(amd64·arm64) 이미지 빌드 및 push (Graviton 노드 포함)
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=$(git describe --always) \
  -t <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/kubeseek:<TAG> --push .

# 3. 인클러스터 설치 (Fargate와 혼용하는 클러스터에서는 EC2 노드에 고정)
kubeseek install \
  --image <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/kubeseek:<TAG> \
  --node-selector eks.amazonaws.com/compute-type=ec2
```

- **EBS CSI 애드온:** 기본(또는 지정한) StorageClass가 EBS(`ebs.csi.aws.com`, `kubernetes.io/aws-ebs`)인데 `CSIDriver` `ebs.csi.aws.com`이 없으면 PVC가 Pending으로 남습니다. Amazon EBS CSI 드라이버 애드온(`aws-ebs-csi-driver`)과 IAM 역할을 먼저 설치하세요(`kubeseek install`도 적용 전에 경고합니다).
- **Fargate 노드 주의:** EKS Fargate 노드(`eks.amazonaws.com/compute-type=fargate`)는 EBS 볼륨을 붙일 수 없습니다. Fargate 프로필이 `kubeseek` 네임스페이스에 걸려 있다면 `--node-selector KEY=VALUE`(예: EC2 관리형 노드 그룹의 라벨)로 스캔 CronJob과 대시보드 Deployment를 EC2 노드에 고정하세요. 매니페스트(`deploy/run/job.yaml`, `deploy/run/cronjob.yaml`, `deploy/dashboard/server.yaml`)를 직접 적용할 때도 Pod 템플릿 `spec.nodeSelector`에 같은 라벨을 지정할 수 있습니다.

## 온프레미스에서 읽기 전용 kubeconfig 만들기

kubeadm, k3s, RKE2 같은 온프레미스 클러스터에는 컨트롤 플레인 노드에 관리자 kubeconfig가 있습니다.

| 설치 방식 | 관리자 kubeconfig |
| --- | --- |
| kubeadm | `/etc/kubernetes/admin.conf` |
| k3s | `/etc/rancher/k3s/k3s.yaml` |
| RKE2 | `/etc/rancher/rke2/rke2.yaml` |

이 파일로도 검사할 수 있지만 관리자 권한 전부가 들어 있습니다. 검사용으로는 읽기 전용 서비스 계정의 만료 있는 토큰을 담은 kubeconfig를 따로 받는 편이 낫습니다. 관리자 kubeconfig가 있는 곳(보통 컨트롤 플레인 노드)에서 한 번 실행합니다.

```sh
kubeseek install --agentless
```

권한을 만든 뒤 터미널에서 이렇게 묻습니다. 대괄호 안이 기본값이고 Enter로 받습니다.

```text
스캔할 컴퓨터에서 API 서버에 닿는 주소 [https://10.0.0.1:6443]: https://127.0.0.1:16443
주소가 바뀌면 API 서버 인증서에 그 주소가 없을 수 있어, 인증서에 든 이름으로 확인합니다(없으면 -).
API 서버 인증서에 든 이름 [10.0.0.1]: kubernetes
토큰 유효기간 [30d]:
kubeconfig를 쓸 곳 [kubeseek-reader-kubernetes-admin-kubernetes.kubeconfig]: scanner.kubeconfig
```

검사할 컴퓨터에는 이 파일 하나만 옮깁니다. 그 컴퓨터에는 kubectl이 없어도 됩니다.

```sh
kubeseek scan --kubeconfig scanner.kubeconfig --html
```

`kubeseek`만 쳐서 여는 첫 화면에서는 "클러스터 바꾸기"에서 이 파일을 고릅니다. 지금 폴더의 `kubeseek-reader-*.kubeconfig`는 목록에 바로 보이고, 다른 이름이면 "다른 kubeconfig 파일 열기"에 경로를 적습니다. 고른 파일은 그 실행에서만 쓰고 원래 kubeconfig는 바꾸지 않습니다.

- **무엇을 만드나:** 네임스페이스 `kubeseek`, 서비스 계정 `kubeseek-reader`, 읽기 전용 ClusterRole과 이를 그 서비스 계정과 그룹 `kubeseek-readers`에 연결하는 ClusterRoleBinding(`rbac/agentless/`). Pod와 이미지는 없습니다.
- **토큰:** API 서버의 TokenRequest로 받는 만료 있는 토큰입니다(`kubectl create token`과 같음). 클러스터에 Secret으로 저장되지 않습니다. API 서버가 `--service-account-max-token-expiration`으로 더 짧게 주면 그렇게 알려 줍니다. 만료 7일 전부터 `scan`과 첫 화면이 알려 주고, 만료되면 `scan`은 수집 전에 멈춥니다. `kubeseek doctor --kubeconfig 파일`은 만료일, 접속, 읽기 권한을 한 번에 봅니다.
- **서버 주소와 인증서 이름:** 주소에는 검사할 컴퓨터에서 API 서버에 닿는 주소(노드 IP, 로드밸런서, SSH 터널)를 씁니다. 관리자 kubeconfig의 주소가 `https://127.0.0.1:6443`(k3s 등)이면 기본값이 없으니 꼭 적습니다.
  - 주소가 API 서버 인증서의 이름(SAN)에 없으면 인증서 확인에서 막힙니다. 그래서 주소가 바뀌면 인증서에 든 이름을 묻고 `tls-server-name`으로 적습니다. kubeseek은 이 이름을 확인하려고 API 서버에 따로 접속하지 않습니다.
  - kubeadm 인증서에는 보통 `127.0.0.1`이 없고 `kubernetes`가 들어 있어서, SSH 터널로 붙을 때 `kubernetes`라고 답합니다. k3s 인증서에는 `127.0.0.1`이 들어 있습니다.

  ```sh
  # 인증서에 든 이름 보기 (kubeadm 컨트롤 플레인)
  openssl x509 -in /etc/kubernetes/pki/apiserver.crt -noout -ext subjectAltName
  # 검사할 컴퓨터에서 터널 열기 (따로 둔 창에서)
  ssh -N -L 16443:127.0.0.1:6443 사용자@컨트롤플레인
  ```
- **묻지 않고(CI):** `kubeseek install --agentless --yes --secrets --server https://127.0.0.1:16443 --tls-server-name kubernetes --token-duration 30d --output scanner.kubeconfig`. 주지 않은 값은 기본값을 쓰고, `--output` 파일이 이미 있으면 아무것도 바꾸지 않고 멈춥니다(종료 코드 2).
- **파일 권한:** 쓴 사람만 읽을 수 있게 막아 둡니다(Windows는 상속을 끊고 본인만 남긴 ACL, Linux·macOS는 0600). 막지 못하면 파일은 남기고 직접 막는 명령(`icacls`, `chmod 600`)을 보여 줍니다. 토큰이 든 파일은 그 자체가 접속 권한이니 메신저나 메일로 돌리지 않습니다.
- **기한과 회수:** 토큰이 끝나면 `kubeseek access`로 새로 받습니다. 다시 설치하지 않고, 지난번 주소와 인증서 이름을 기본값으로 씁니다. 준 토큰은 하나씩 취소할 수 없습니다. 모두 끊으려면 `kubeseek uninstall --agentless`로 서비스 계정을 지웁니다.
- **정리:** 권한을 지울 때 `kubectl delete -f`로 통째로 지우면, 클러스터 안 설치와 함께 쓰는 ClusterRole `kubeseek-read`까지 지워집니다. `kubeseek uninstall --agentless`를 씁니다. 네임스페이스 `kubeseek`는 안에 클러스터 안 설치나 그 결과 볼륨이 남아 있으면 남기고, 없으면 함께 지웁니다. 전부 지워 설치 전 상태로 돌리려면 `kubeseek uninstall`(터미널에서 물어봄)이나 `kubeseek uninstall --all --yes`를 씁니다.

kubeseek을 쓰지 않는 관리자라면 YAML과 kubectl만으로 같은 파일을 만듭니다.

```sh
kubeseek install --agentless --dry-run > kubeseek-agentless.yaml   # 또는 deploy/rbac의 base 두 파일과 agentless 세 파일
kubectl apply -f kubeseek-agentless.yaml
TOKEN=$(kubectl -n kubeseek create token kubeseek-reader --duration=720h)
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt
kubectl --kubeconfig scanner.kubeconfig config set-cluster onprem --server=https://주소:6443 --certificate-authority=ca.crt --embed-certs
kubectl --kubeconfig scanner.kubeconfig config set-credentials kubeseek-reader --token="$TOKEN"
kubectl --kubeconfig scanner.kubeconfig config set-context onprem --cluster=onprem --user=kubeseek-reader
kubectl --kubeconfig scanner.kubeconfig config use-context onprem
chmod 600 scanner.kubeconfig && rm ca.crt
```

- 주소가 인증서에 없으면 `set-cluster`에 `--tls-server-name=kubernetes`처럼 인증서에 든 이름을 더합니다.
- `base64 -d`는 GNU coreutils 기준입니다. macOS에서는 `base64 -D`를 씁니다.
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

kubeseek CLI가 있으면 `kubeseek uninstall`이 클러스터에 있는 것을 보여 주고, 전부(설치 전 상태로) 또는 하나씩 지울지 묻는다. 묻지 않고 전부 지우려면 `kubeseek uninstall --all --yes`. CLI 없이 kubectl만으로:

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
