package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func init() {
	generators["edit_aws_auth_configmap"] = editAwsAuthConfigMap
	generators["create_aws_auth_configmap"] = createAwsAuthConfigMap
	generators["delete_aws_auth_configmap"] = deleteAwsAuthConfigMap
	generators["recreate_aws_auth_configmap"] = recreateAwsAuthConfigMap
}

// The IAM role the attacker maps in kube-system/aws-auth (KubeSeek-075). EKS
// accepts a role of any AWS account there, so the attacker uses a role of an
// account of their own; the account id is not knowable and not needed.
const (
	AwsAuthAttackerUser    = "kubeseek-aws-auth-attacker"
	AwsAuthAttackerRoleARN = "arn:aws:iam::<attacker-account-id>:role/kubeseek-aws-auth-attacker"
)

// awsAuthAttackerIdentity is the identity the API server gives the
// attacker's role once aws-auth maps it: the chosen user name in
// system:masters (the authenticator adds system:authenticated).
func awsAuthAttackerIdentity(env *Env) map[string]any {
	return map[string]any{
		"kind":     "User",
		"username": AwsAuthAttackerUser,
		"groups":   []any{"system:masters"},
		"resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "rbac.authorization.k8s.io/v1",
			"kind": "User", "namespace": "", "name": AwsAuthAttackerUser, "uid": ""},
		"authentication": map[string]any{"kind": "EKS_IAM_AWS_AUTH", "principal_arn": AwsAuthAttackerRoleARN},
	}
}

// awsAuthMapRoles renders the mapRoles value the attacker writes: the
// observed rows (only the role ARN, user name and groups are collected) and
// the attacker's row. kept tells whether the observed rows were known; when
// they were not, a write without reading the ConfigMap first replaces them.
func awsAuthMapRoles(cm *observation.Resource) (text string, kept bool) {
	var b strings.Builder
	if cm != nil && cm.Supplement != nil {
		f, _ := cm.Supplement.Fields["scenarioCapturedAwsAuth"].(map[string]any)
		if f != nil && strOf(f["state"]) == "PRESENT" {
			kept = true
			val, _ := f["value"].(map[string]any)
			rows, _ := val["map_roles"].([]any)
			for _, r := range rows {
				m, _ := r.(map[string]any)
				writeAwsAuthRow(&b, strOf(m["rolearn"]), strOf(m["username"]), asAnyList(m["groups"]))
			}
		}
	}
	writeAwsAuthRow(&b, AwsAuthAttackerRoleARN, AwsAuthAttackerUser, []any{"system:masters"})
	return b.String(), kept
}

func writeAwsAuthRow(b *strings.Builder, arn, user string, groups []any) {
	b.WriteString("- rolearn: " + arn + "\n")
	if user != "" {
		b.WriteString("  username: " + user + "\n")
	}
	if len(groups) > 0 {
		b.WriteString("  groups:\n")
		for _, g := range groups {
			b.WriteString("  - " + strOf(g) + "\n")
		}
	}
}

func awsAuthProposal(env *Env, target map[string]any, verb string, cm *observation.Resource) map[string]any {
	text, kept := awsAuthMapRoles(cm)
	meta := map[string]any{"name": "aws-auth", "namespace": "kube-system"}
	body := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": map[string]any{"mapRoles": text}}
	if verb == "patch" {
		body = map[string]any{"data": map[string]any{"mapRoles": text}}
	}
	row := map[string]any{"action": "edit_aws_auth_configmap", "target_ref": target, "verb": verb,
		"api_group": "", "api_version": "v1", "resource": "configmaps", "name": "aws-auth", "body": body,
		"mapped_identity": awsAuthAttackerIdentity(env), "principal_arn": AwsAuthAttackerRoleARN,
		"existing_rows_kept": kept}
	if cm != nil {
		row["configmap_ref"] = Ref(cm)
	} else {
		row["action"] = "create_aws_auth_configmap"
		row["configmap_ref"] = map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "ConfigMap",
			"namespace": "kube-system", "name": "aws-auth", "uid": ""}
	}
	return row
}

// editAwsAuthConfigMap (KubeSeek-075 p001): rewrite the existing
// kube-system/aws-auth with update or patch so that it maps the attacker's
// IAM role to system:masters. Only the kube-system target has proposals.
func editAwsAuthConfigMap(env *Env, target map[string]any) Result {
	if strOf(target["kind"]) != "Namespace" || strOf(target["name"]) != "kube-system" {
		return Complete()
	}
	cm, known := findInState(env, map[string]any{"kind": "ConfigMap", "namespace": "kube-system", "name": "aws-auth"})
	if cm == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "aws_auth_configmap_collection_incomplete")
	}
	return Complete(awsAuthProposal(env, target, "update", cm), awsAuthProposal(env, target, "patch", cm))
}

// createAwsAuthConfigMap (KubeSeek-075 p002): create kube-system/aws-auth
// when it is observed absent (a cluster whose nodes use access entries
// only); EKS reads a created ConfigMap the same way.
func createAwsAuthConfigMap(env *Env, target map[string]any) Result {
	if strOf(target["kind"]) != "Namespace" || strOf(target["name"]) != "kube-system" {
		return Complete()
	}
	cm, known := findInState(env, map[string]any{"kind": "ConfigMap", "namespace": "kube-system", "name": "aws-auth"})
	if cm != nil {
		return Complete()
	}
	if !known {
		// it may exist: the create may conflict
		return Incomplete("INPUT_MISSING", "aws_auth_configmap_collection_incomplete", awsAuthProposal(env, target, "create", nil))
	}
	return Complete(awsAuthProposal(env, target, "create", nil))
}

// deleteAwsAuthConfigMap (KubeSeek-075 p003, first step): delete the
// existing kube-system/aws-auth, for an actor that may delete it and create
// ConfigMaps but not update or patch it. DeleteOptions are empty.
func deleteAwsAuthConfigMap(env *Env, target map[string]any) Result {
	if strOf(target["kind"]) != "Namespace" || strOf(target["name"]) != "kube-system" {
		return Complete()
	}
	cm, known := findInState(env, map[string]any{"kind": "ConfigMap", "namespace": "kube-system", "name": "aws-auth"})
	if cm == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "aws_auth_configmap_collection_incomplete")
	}
	return Complete(map[string]any{
		"action": "delete_aws_auth_configmap", "target_ref": target, "verb": "delete", "api_group": "", "api_version": "v1",
		"resource": "configmaps", "subresource": "", "namespace": "kube-system", "name": "aws-auth",
		"body": map[string]any{}, "user_agent": "kubeseek-proposal", "configmap_ref": Ref(cm),
	})
}

// recreateAwsAuthConfigMap (KubeSeek-075 p003, second step): once the state
// deleted kube-system/aws-auth, create it again with the attacker's row
// (and the observed rows, as an edit keeps them). Until the create lands the
// nodes whose roles only aws-auth maps cannot authenticate (not part of the
// verdict).
func recreateAwsAuthConfigMap(env *Env, target map[string]any) Result {
	if strOf(target["kind"]) != "Namespace" || strOf(target["name"]) != "kube-system" {
		return Complete()
	}
	if !DeletedInState(env, "configmaps", "", "kube-system", "aws-auth") {
		return Complete()
	}
	cm, _ := findInState(env, map[string]any{"kind": "ConfigMap", "namespace": "kube-system", "name": "aws-auth"})
	row := awsAuthProposal(env, target, "create", cm)
	row["action"] = "recreate_aws_auth_configmap"
	return Complete(row)
}
