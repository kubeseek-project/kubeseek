// Korean names for the effect codes a connection may carry (the engine's
// engine/internal/connection/testdata/project-vocabulary.json) and for the
// paths' own effects (the scenarios' effect_key), in the same
// words as the HTML report (engine/internal/htmlreport/render.go effectLabels)
// and the CLI (cli/cmd/kubeseek/codelabels.go). A code without a name is shown
// as the engine gives it; exports keep the codes.

export const EFFECT_LABEL: Record<string, string> = {
  INTERNAL_DISCOVERY_REACHABILITY: "내부 서비스 도달",
  SECRET_READ: "Secret 읽기",
  SECRET_EXFILTRATION: "Secret 외부 유출",
  NODE_SCOPED_CREDENTIAL_ACCESS: "노드 범위 자격 증명 획득",
  HOST_FILE_READ: "호스트 파일 읽기",
  OTHER_WORKLOAD_EXECUTION: "다른 워크로드에서 코드 실행",
  SCHEDULED_PERSISTENCE: "예약 실행으로 지속",
  WORKLOAD_TEMPLATE_INJECTION: "워크로드 템플릿 주입",
  SERVICE_DENIAL: "서비스 거부",
  CLOUD_WEB_IDENTITY_TOKEN_OBTAINED: "클라우드 웹 신원 토큰 획득",
  CLOUD_POD_IDENTITY_OBTAINED: "클라우드 Pod Identity 역할 획득",
  CLOUD_NODE_IAM_ROLE_OBTAINED: "노드 IMDS로 노드 IAM 역할 획득",
  ADMIN_API_IDENTITY: "클러스터 관리자 신원 확보",
  EVENT_EVIDENCE_REDUCTION: "이벤트 기록 지우기",
  SAME_POD_IMAGE_CODE_EXECUTION: "Pod 이미지로 코드 실행",
  NATIVE_ADMISSION_MUTATION: "어드미션에서 요청 변조",
  HOST_ROOT: "노드 root 확보",
  MULTI_NODE_EXEC: "여러 노드에서 코드 실행",
  TRAFFIC_REDIRECTION: "트래픽 우회",
  TRAFFIC_SNIFFING: "트래픽 엿보기",
  HOST_FILE_ACCESS: "호스트 파일 접근",
  RELOCATED_POD_CREDENTIAL_ACCESS: "옮겨진 Pod의 자격 증명 획득",
  AGGREGATED_REQUEST_RESPONSE_CONTROL: "집계 API 요청·응답 조작",
  MULTI_NODE_RESOURCE_IMPACT: "여러 노드 자원 고갈",
  EXTERNAL_REACH: "외부에서 도달",
  // a path's own effect (scenario effect_key) where it differs from its connections', as the CLI names it
  POD_EXEC: "Pod에서 코드 실행",
  TARGET_POD_EXEC: "다른 Pod에서 코드 실행",
  SCHEDULED_EXEC: "예약 실행",
  SERVICE_REACHABLE: "내부 서비스 도달",
  SECRET_EXPORTED: "Secret 외부 유출",
  INTERNAL_SERVICE_ACCESS: "내부 서비스 접근",
};

/** The effect's Korean name, or the code itself when it has none. */
export const effectLabel = (code: string): string => EFFECT_LABEL[code] ?? code;
