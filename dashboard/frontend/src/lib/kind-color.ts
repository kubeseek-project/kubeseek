// One colour per family of asset kinds, shared by the asset structure and the path
// graphs, so a Pod or a Service reads the same everywhere. Red and orange stay out:
// they mean "path effect" and "path start" in the path graph and severity elsewhere.

export type KindFamily = "workload" | "replica" | "pod" | "network" | "identity" | "config" | "node" | "scope";

export const FAMILY_LABEL: Record<KindFamily, string> = {
  workload: "워크로드",
  replica: "ReplicaSet",
  pod: "Pod",
  network: "네트워크",
  identity: "권한·신원",
  config: "설정·시크릿",
  node: "노드·호스트",
  scope: "네임스페이스",
};

/** Legend order. */
export const FAMILIES = Object.keys(FAMILY_LABEL) as KindFamily[];

const IDENTITY = new Set(["ServiceAccount", "CloudIdentity", "클라우드 신원", "사용자", "노드 자격", "NodeClientStart", "ConditionalNodeIdentity"]);

export function kindFamily(kind: string): KindFamily {
  if (kind === "Namespace") return "scope";
  if (kind === "Node" || /^Host/.test(kind)) return "node";
  // 사용자, 노드 자격, 클라우드 신원 and 클러스터 외부: the ends the graph names in Korean (lib/paths.ts startEnd)
  if (IDENTITY.has(kind) || /Role|Binding|User|Group/.test(kind)) return "identity";
  if (kind === "클러스터 외부" || kind === "ExternalNetworkStart" || kind === "IPAddress" || /Service$|Endpoint|Receiver|Ingress|NetworkPolicy|Gateway/.test(kind)) return "network";
  if (kind === "Secret" || kind === "ConfigMap" || /Volume|DB|Database|Token|Credential|Key/i.test(kind)) return "config";
  if (/^Pod/.test(kind)) return "pod";
  if (kind === "ReplicaSet" || kind === "ControllerRevision") return "replica";
  return "workload";
}

/** CSS colour for a kind's ring and icon; the values live in theme.css per theme. */
export const familyTint = (family: KindFamily) => `var(--graph-kind-${family})`;
export const kindTint = (kind: string) => familyTint(kindFamily(kind));
