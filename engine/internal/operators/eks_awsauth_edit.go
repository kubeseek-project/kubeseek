package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func init() {
	Register("eks.aws_auth_honored", eksAwsAuthHonoredCheck)
}

// eksAwsAuthHonoredCheck (KubeSeek-075): an IAM role written into
// kube-system/aws-auth authenticates as the mapping says. EKS reads the
// ConfigMap in authentication modes CONFIG_MAP and API_AND_CONFIG_MAP and
// ignores it in API. The attacker's role is new, so no access entry can
// shadow it. Without the mode the ConfigMap is read only under the named
// assumption EKSAwsAuthHonored (approved models); deterministic: UNKNOWN.
//
// The attacker owning an AWS account and an IAM role in it is the
// scenario's premise (claim limit ATTACKER_AWS_IDENTITY_PREMISE): anyone can
// create one, and EKS accepts a role of any account in aws-auth.
//
// read_before_write tells whether the actor may also get the ConfigMap; a
// write without it replaces the observed node role rows and cuts the nodes
// off (not part of the verdict).
func eksAwsAuthHonoredCheck(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	if oc == nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "context_unavailable", nil)
	}
	d := map[string]any{"principal_arn": str(args["principal_arn"]), "premise": "attacker_aws_identity",
		"claim_limit": "ATTACKER_AWS_IDENTITY_PREMISE", "verification": "unverified_on_live_eks"}
	if st, ok := stateOf(args, "state"); ok {
		if subj, ok := SubjectOf(args["actor"]); ok {
			get := authorize(env, st, subj, Request{Verb: "get", Resource: "configmaps", Namespace: "kube-system", Name: "aws-auth"}, "aws_auth_get")
			switch get.Value {
			case evaluate.True:
				d["read_before_write"] = true
			case evaluate.False:
				d["read_before_write"] = false
			default:
				d["read_before_write"] = "unknown"
			}
		}
	}
	if !isEKSCluster(oc) {
		// another authenticator reading aws-auth (aws-iam-authenticator on a
		// self-managed cluster) is not observable
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_cluster_not_observed", d)
	}
	mode := ""
	if oc.AWSSupplement != nil && oc.AWSSupplement.Cluster != nil {
		mode = oc.AWSSupplement.Cluster.AuthenticationMode
	}
	d["authentication_mode"] = mode
	switch mode {
	case "CONFIG_MAP", "API_AND_CONFIG_MAP":
		return evaluate.Decided(true, "eks_aws_auth_honored", d)
	case "API":
		return evaluate.Decided(false, "eks_authentication_mode_api", d)
	case "":
		if !modelActive(env) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_authentication_mode_unknown", d)
		}
		d["assumption_basis"] = "provider_documented_default"
		r := evaluate.Decided(true, "eks_aws_auth_honored", d)
		r.Assumptions = []string{EKSAwsAuthHonored}
		return r
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "eks_authentication_mode_unrecognized", d)
}
