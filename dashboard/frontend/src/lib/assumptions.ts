// The assumptions a path or connection rests on, as the engine's digest
// names them (the engine): a decided path's [{name, category}], a
// connection's names, and `assumed` on a connection end the engine supplied
// (a HostFile, the attacker's Receiver). The engine decides which
// assumptions a path used and their category; this file only words them.
// Sentences follow scenarios/policy/model-plan.json (semantic_default) and
// the engine's own assumptions; a name not listed here shows as its code.
import type {DigestPath} from "../api/client.ts";

export type Assumption = {name: string; category: string};

/** Category order and wording: what the reader must weigh first comes first. */
export const CATEGORY: Record<string, {label: string; order: number}> = {
  VULNERABLE: {label: "취약 환경 가정", order: 0},
  ATTACKER: {label: "공격자 능력", order: 1},
  GENERAL: {label: "일반 환경 가정", order: 2},
  ENTRY: {label: "시작 조건", order: 3},
  GUARD: {label: "확인 조건", order: 4},
  UNCLASSIFIED: {label: "분류 없음", order: 5},
};

const TEXT: Record<string, string> = {
  // VULNERABLE (model-plan core_defaults)
  HOST_FILE_EXISTS: "노드에 대상 호스트 파일이 있다",
  HOST_FILE_ACCESS: "그 호스트 파일을 읽을 수 있다 (추가 ACL·LSM 차단 없음)",
  HOST_WRITE_ACCESS: "manifest 경로에 쓸 수 있다 (추가 DAC·LSM 차단 없음)",
  HOST_ROOT_CAPABILITY: "특권 방법으로 호스트를 제어할 수 있다 (호스트 격리가 막지 않음)",
  HOST_ESCAPE_PROFILE: "컨테이너 탈출 방법을 커널·런타임 격리가 막지 않는다",
  PTRACE_HOST_TARGET: "대상 호스트 프로세스가 있고 같은 PID 네임스페이스에서 보인다",
  PTRACE_POLICY: "ptrace가 허용된다 (Yama 등 추가 차단 없음)",
  STATUS_IP_ROUTING: "바꾼 status 주소를 API가 받아들이고, 복구 전에 컨트롤러가 그 주소로 연결한다",
  TRAFFIC_VISIBILITY: "대상 트래픽이 그 인터페이스에서 보인다",
  TRAFFIC_PLAINTEXT: "대상 트래픽이 평문이다",
  API_ANONYMOUS_AUTH: "API 서버가 익명 요청을 받아들인다",
  CONFIG_BRANCH_BACKEND_SUPPLY: "공격자가 제어하는 백엔드를 쓸 수 있다",
  NONSTANDARD_NODE_CREDENTIAL_ACCESS: "장악한 노드에 비표준 자격 증명이 있고 읽을 수 있다",
  UNCOLLECTED_POLICY_EXTENSION_NO_DENY: "수집하지 못한 정책 확장이 이 흐름을 막지 않는다",
  PSA_EXEMPTION: "Pod Security Admission 예외가 적용된다",
  // ATTACKER
  ATTACKER_CONTROLLED_EXTERNAL_RECEIVER: "공격자가 클러스터 밖에 수신 서버를 갖고 있다",
  // GENERAL (core_defaults and scope_gates)
  KUBELET_EXEC_ENDPOINT: "표준 kubelet exec 인터페이스가 있다",
  EXTERNAL_NETWORK_FILTER: "클러스터 밖 경로의 추가 필터가 이 흐름을 막지 않는다",
  CSR_SIGNING_CONFIG: "기본 client signer가 설정되어 동작한다",
  CLIENT_CA_TRUST: "그 signer의 CA를 API 서버가 신뢰한다",
  NODE_AUTHORIZER: "표준 Node authorizer가 켜져 있다",
  STATIC_POD_CONFIG: "kubeadm 방식 static Pod 디렉터리(/etc/kubernetes/manifests)를 쓴다",
  STANDARD_API_CONNECTIVITY: "시작점에서 API 서버까지 표준 연결이 된다",
  API_NETWORK_SCOPE: "API 연결과 인증이 표준 범위에서 된다",
  STANDARD_EXEC_SUPPORT: "표준 kubelet·CRI exec를 지원한다",
  STANDARD_IMAGE_DELIVERY: "공격자 이미지를 표준 방식으로 받아 실행할 수 있다",
  native_network_scope: "지원하는 CNI·Service 의미대로 동작한다",
  token_secret_controller: "표준 Token Secret 컨트롤러가 동작한다",
  projected_token_scope: "projected ServiceAccount 토큰이 표준대로 묶인다",
  aggregation_tls: "통제한 백엔드가 APIService caBundle에 맞는 인증서를 낸다",
  ASSUMED_ADMISSION_ALLOW: "수집하지 못한 ValidatingAdmissionPolicy 본문이 요청을 허용한다",
  PSA_CONFIGURATION_DEFAULT: "Pod Security Admission 설정이 기본값이다",
  EKS_AUTHORIZER_CHAIN_DEFAULT: "EKS 기본 인가 체인(Node, RBAC, EKS 액세스 정책)을 따른다",
  EKS_AWS_AUTH_HONORED: "EKS 인증 모드가 API 전용이 아니어서 aws-auth ConfigMap이 적용된다",
  EKS_ANONYMOUS_HEALTH_ONLY: "EKS 1.32 이상은 익명 요청을 상태 점검 엔드포인트(/healthz, /livez, /readyz)에서만 인증한다",
  EKS_ADMISSION_PLUGINS_DEFAULT: "EKS API 서버는 그 Kubernetes 버전에 대해 AWS가 문서로 밝힌 어드미션 컨트롤러만 켠다",
};

/** The sentence for an assumption; its code when there is none. */
export const assumptionText = (name: string) => TEXT[name] ?? name;

/** "…다고 가정했습니다." for an assumption; its code when it has no sentence. */
export function assumedSentence(name: string): string {
  const text = TEXT[name];
  return text ? `${text.replace(/ \([^)]*\)$/, "")}고 가정했습니다.` : `${name} 가정을 썼습니다.`;
}

export const categoryLabel =(category: string) => CATEGORY[category]?.label ?? category;

/** A path's assumptions, the weightiest category first, by name within. */
export function pathAssumptions(path: Pick<DigestPath, "assumptions">): Assumption[] {
  const list = (path.assumptions ?? []).filter((a): a is Assumption => !!a && typeof a.name === "string" && a.name !== "");
  const order = (c: string) => CATEGORY[c]?.order ?? 9;
  return [...list].sort((a, b) => order(a.category) - order(b.category) || a.name.localeCompare(b.name));
}

/** Holds only under a vulnerable-environment assumption. */
export const restsOnVulnerable = (path: Pick<DigestPath, "assumptions">) => (path.assumptions ?? []).some(a => a?.category === "VULNERABLE");

/** The assumptions by category, in pathAssumptions order. */
export function byCategory(list: Assumption[]): {category: string; names: string[]}[] {
  const out: {category: string; names: string[]}[] = [];
  for (const a of list) {
    const last = out[out.length - 1];
    if (last?.category === a.category) last.names.push(a.name);
    else out.push({category: a.category, names: [a.name]});
  }
  return out;
}
