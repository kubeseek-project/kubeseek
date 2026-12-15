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

export function kindFamily(kind: string): KindFamily {
  if (kind === "Namespace") return "scope";
  if (kind === "Node" || /^Host/.test(kind)) return "node";
  // 사용자 and 클러스터 외부: the start kinds the graph names in Korean (lib/paths.ts startEnd)
  if (kind === "ServiceAccount" || kind === "CloudIdentity" || kind === "사용자" || /Role|Binding|User|Group/.test(kind)) return "identity";
  if (kind === "클러스터 외부" || kind === "ExternalNetworkStart" || /Service$|Endpoint|Receiver|Ingress|NetworkPolicy|Gateway/.test(kind)) return "network";
  if (kind === "Secret" || kind === "ConfigMap" || /Volume|DB|Database|Token|Credential|Key/i.test(kind)) return "config";
  if (/^Pod/.test(kind)) return "pod";
  if (kind === "ReplicaSet" || kind === "ControllerRevision") return "replica";
  return "workload";
}

/** CSS colour for a kind's ring and icon; the values live in theme.css per theme. */
export const familyTint = (family: KindFamily) => `var(--graph-kind-${family})`;
export const kindTint = (kind: string) => familyTint(kindFamily(kind));
