package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// ClientSigner is the signer that issues client certificates the API
// server authenticates.
const ClientSigner = "kubernetes.io/kube-apiserver-client"

func init() {
	Register("context.csr_proposals", csrProposals)
	generators["issue_client_certificate"] = issueClientCertificate
}

// csrProposals: the client certificate identities an attacker may
// request through a CertificateSigningRequest for ClientSigner. The
// subject is chosen by the requester (CN/O); the candidates are the User and
// Group subjects observed in RoleBindings and ClusterRoleBindings (an
// identity RBAC grants something to). A Group subject gets the CN
// kubeseek-attacker with that group as O.
func csrProposals(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	seen := map[string]bool{}
	var rows []map[string]any
	complete, reason := true, ""
	for _, k := range []string{"RoleBinding", "ClusterRoleBinding"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			complete, reason = false, why
		}
		for _, b := range env.Index.Kind(k) {
			for _, s := range asSlice(get(b.Properties, "subjects")) {
				sm, _ := s.(map[string]any)
				kind, name := strOf(sm["kind"]), strOf(sm["name"])
				if (kind != "User" && kind != "Group") || name == "" || seen[kind+"/"+name] {
					continue
				}
				seen[kind+"/"+name] = true
				user, groups := name, []any{"system:authenticated"}
				if kind == "Group" {
					user, groups = "kubeseek-attacker", []any{name, "system:authenticated"}
				}
				id := wire.MustDigest(map[string]any{"kind": kind, "name": name})[:10]
				rows = append(rows, map[string]any{"kind": "CSRProposalTarget", "signer_name": ClientSigner,
					"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "certificates.k8s.io/v1",
						"kind": "CertificateSigningRequest", "namespace": "", "name": "kubeseek-csr-" + id, "uid": ""},
					"subject": map[string]any{"username": user, "groups": groups,
						"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1",
							"kind": "User", "namespace": "", "name": user, "uid": ""}},
					"granted_subject": map[string]any{"kind": kind, "name": name}})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return strOf(get(rows[i], "resource_ref", "name")) < strOf(get(rows[j], "resource_ref", "name"))
	})
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func asSlice(v any) []any { s, _ := v.([]any); return s }

// issueClientCertificate: create the CSR for the target's subject
// with signer ClientSigner and the client auth usage, then approve it
// (update of the approval subresource with an Approved condition).
func issueClientCertificate(env *Env, target map[string]any) Result {
	var row map[string]any
	for _, r := range csrProposals(env).Rows {
		if strOf(get(r, "resource_ref", "name")) == strOf(target["name"]) {
			row = r
		}
	}
	if row == nil {
		return Complete()
	}
	name := strOf(target["name"])
	subj, _ := row["subject"].(map[string]any)
	create := map[string]any{"verb": "create", "api_group": "certificates.k8s.io", "api_version": "v1",
		"resource": "certificatesigningrequests", "subresource": "", "namespace": "", "name": name,
		"csr_subject": subj, "signer_name": ClientSigner,
		"body": map[string]any{"apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest",
			"metadata": map[string]any{"name": name},
			"spec": map[string]any{"signerName": ClientSigner, "usages": []any{"client auth", "digital signature", "key encipherment"},
				"expirationSeconds": wire.NewInt(86400),
				"request":           "kubeseek.invalid/attacker-csr-pem"}}}
	approval := map[string]any{"verb": "update", "api_group": "certificates.k8s.io", "api_version": "v1",
		"resource": "certificatesigningrequests", "subresource": "approval", "namespace": "", "name": name,
		"body": map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True",
			"reason": "KubeseekApproval"}}}}}
	return Complete(map[string]any{"action": "issue_client_certificate", "target_ref": target, "subject": subj,
		"signer_name": ClientSigner, "csr_create_request": create, "approval_update_request": approval,
		"user_agent": "kubeseek-proposal"})
}

// issuedClientCertificates: the client certificate an approved CSR of the
// step yields, bound to the CSR create request by its fingerprint.
func issuedClientCertificates(env *Env) []map[string]any {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, v := range env.Requests {
		req, ok := v.(map[string]any)
		if !ok || strOf(req["resource"]) != "certificatesigningrequests" || strOf(req["verb"]) != "create" || strOf(req["subresource"]) != "" {
			continue
		}
		subj, _ := req["csr_subject"].(map[string]any)
		if subj == nil {
			continue
		}
		user := strOf(subj["username"])
		rows = append(rows, map[string]any{"kind": "X509_CLIENT_CERTIFICATE", "username": user, "groups": subj["groups"],
			"subject_ref": subj["resource_ref"], "request_fingerprint": req["fingerprint"], "signer_name": req["signer_name"],
			"authentication": map[string]any{"kind": "X509_CLIENT_CERTIFICATE", "state": "STANDARD", "obtained": true},
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "ClientCertificate",
				"namespace": "", "name": user + "@" + strOf(req["name"]), "uid": ""}})
	}
	return rows
}
