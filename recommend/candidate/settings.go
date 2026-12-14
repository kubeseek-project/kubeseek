package candidate

import (
	"fmt"
	"strings"

	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
)

// ---- workload.security (WORKLOAD_SECURITY) ----

// UnsupportedWorkloadKind: the engine named an object whose Pod template
// this module does not know how to change.
const UnsupportedWorkloadKind = "workload_kind_not_supported"

// planWorkloadSettings removes the container's host access settings from
// the object that carries its Pod spec (the engine folds a Pod into its top
// workload controller). How the change is applied depends on that object:
//   - Deployment, DaemonSet, StatefulSet: edit the Pod template; the
//     controller replaces the Pods (rollout).
//   - ReplicaSet, ReplicationController: edit the template; existing Pods
//     keep the old spec until they are replaced.
//   - CronJob: edit the job template; the next runs use it.
//   - Job, bare Pod: the Pod spec is immutable: delete and recreate.
//   - mirror Pod: edit the static Pod manifest file on its node; the
//     kubelet recreates the Pod.
func (c *Candidate) planWorkloadSettings(ix *cluster.Index) {
	for _, o := range c.Alternative {
		c.Targets = append(c.Targets, o)
		ch := Change{Object: o, Container: c.container, Settings: append([]string{}, c.settings...)}
		res, ok := ix.Lookup(o)
		ch.Observed = ok
		switch o.Kind {
		case "Pod":
			node := c.staticPodOfNode
			if node == "" && ok {
				node, _ = cluster.MirrorNode(res)
			}
			if node != "" {
				ch.Mode, ch.Node = "edit_static_manifest", node
				ch.Limitations = append(ch.Limitations, LimitStaticManifest)
			} else {
				ch.Mode = "recreate_workload"
				ch.Limitations = append(ch.Limitations, LimitImmutableTemplate)
			}
			if ok && cluster.ControlPlane(res) {
				ch.Limitations = append(ch.Limitations, LimitControlPlane)
			}
		default:
			templateChange(&ch)
		}
		if ok {
			if kind := cluster.WorkloadNodeInfrastructure(res); kind != "" {
				c.Infrastructure = kind
				if kind == cluster.InfraDaemonSet {
					ch.Limitations = append(ch.Limitations, LimitNodeInfrastructure)
				}
			}
		}
		ch.Limitations = uniqSorted(ch.Limitations)
		c.Changes = append(c.Changes, ch)
	}
}

// templateChange sets how a Pod template owner is changed: the controller
// replaces its Pods (Deployment, DaemonSet, StatefulSet), keeps the old ones
// (ReplicaSet, ReplicationController), uses it for the next runs (CronJob),
// or cannot change it (Job: delete and recreate).
func templateChange(ch *Change) {
	switch ch.Object.Kind {
	case "Deployment", "DaemonSet", "StatefulSet":
		ch.Mode = "edit_pod_template"
	case "ReplicaSet", "ReplicationController":
		ch.Mode = "edit_pod_template"
		ch.Limitations = append(ch.Limitations, LimitPodsNotReplaced)
	case "CronJob":
		ch.Mode = "edit_pod_template"
		ch.Limitations = append(ch.Limitations, LimitNextRunsOnly)
	case "Job":
		ch.Mode = "recreate_workload"
		ch.Limitations = append(ch.Limitations, LimitImmutableTemplate)
	default:
		ch.Mode = "edit_pod_template"
		ch.Unsupported = UnsupportedWorkloadKind
		ch.Limitations = append(ch.Limitations, UnsupportedWorkloadKind)
	}
}

// ---- serviceaccount.automount (TOKEN_EXPOSURE) ----

// AutomountSetting is the field the change writes.
const AutomountSetting = "automountServiceAccountToken: false"

// planAutomount turns off the token automount where the engine says it is
// decided: on the Pod template owner (the Pod field wins over the
// ServiceAccount's), or on the ServiceAccount. The admission plugin mounts
// the token when the Pod is made, so a Pod keeps its token until it is made
// again: a template change on a controller replaces the Pods (rollout), a
// ServiceAccount change needs the Pods that run as it made again.
func (c *Candidate) planAutomount(ix *cluster.Index) {
	for _, o := range c.Alternative {
		c.Targets = append(c.Targets, o)
		ch := Change{Object: o, Settings: []string{AutomountSetting}}
		res, ok := ix.Lookup(o)
		ch.Observed = ok
		switch o.Kind {
		case "ServiceAccount":
			ch.Mode = "edit_service_account"
			ch.Limitations = append(ch.Limitations, LimitExistingPodsKeepToken)
		case "Pod":
			// a Pod without owner (the engine makes no point for a mirror Pod)
			ch.Mode = "recreate_workload"
			ch.Limitations = append(ch.Limitations, LimitImmutableTemplate)
			if ok && cluster.ControlPlane(res) {
				ch.Limitations = append(ch.Limitations, LimitControlPlane)
			}
		default:
			templateChange(&ch)
		}
		ch.Limitations = uniqSorted(ch.Limitations)
		c.Changes = append(c.Changes, ch)
	}
}

// TokenSA is the ServiceAccount whose token the candidate takes away.
func (c *Candidate) TokenSA() *adapter.Ref { return c.tokenSA }

// Grants are the (binding, role, rule) grants the engine reported for the
// candidate's requests (RBAC families).
func (c *Candidate) Grants() []adapter.Grant { return c.grants }

// ---- node.setting (NODE_SETTING) ----

// ModeEC2IMDSOptions is the procedure mode of the EC2 instance metadata
// options change.
const ModeEC2IMDSOptions = "ec2_imds_options"

// planNodeSetting changes either the node's kubelet configuration
// (staticPodPath, file + kubelet restart) or cloud instance metadata options
// (EC2 IMDSv2 + hop limit 1, AWS EC2 API + Launch Template). The metadata
// change restarts nothing, but the node's Pods outside the host network
// lose IMDS (node role credentials, region): whether they still work
// without it is not evaluated.
func (c *Candidate) planNodeSetting(ix *cluster.Index) {
	if c.Assumed != "" {
		c.addLimit(LimitSettingAssumed)
	}
	if c.Fix == "enforce_imdsv2_hop_limit_1" {
		c.addLimit(LimitWorkloadFunction)
		for _, o := range c.Alternative {
			c.Targets = append(c.Targets, o)
			ch := Change{
				Object:      o,
				Mode:        ModeEC2IMDSOptions,
				Settings:    append([]string{}, c.settings...),
				Node:        o.Name,
				Limitations: []string{LimitCloudInstanceConfig, LimitNodePodsLoseIMDS},
			}
			_, ch.Observed = ix.Lookup(o)
			c.Changes = append(c.Changes, ch)
		}
		return
	}
	for _, o := range c.Alternative {
		c.Targets = append(c.Targets, o)
		ch := Change{Object: o, Mode: "kubelet_config", Settings: append([]string{}, c.settings...), Node: o.Name,
			Limitations: []string{LimitNodeFile}}
		_, ch.Observed = ix.Lookup(o)
		if mirrors := ix.MirrorPodsOfNode(o.Name); len(mirrors) > 0 {
			ch.Limitations = append(ch.Limitations, LimitStaticPodsStop)
			for _, p := range mirrors {
				if cluster.ControlPlane(p) {
					ch.Limitations = append(ch.Limitations, LimitControlPlane)
					break
				}
			}
		}
		ch.Limitations = uniqSorted(ch.Limitations)
		c.Changes = append(c.Changes, ch)
	}
}

// ---- cloud.iam_trust (CLOUD_IAM_TRUST) ----

// ModeIAMTrustPolicy is the procedure mode of the IAM role trust policy
// change.
const ModeIAMTrustPolicy = "iam_trust_policy"

// IAMTrustSetting names the trust policy condition the change rewrites
// (setting-impact.yaml cloud rows).
const IAMTrustSetting = "iam_trust_policy_sub"

// planIAMTrust narrows the role's trust policy with the cloud API: the
// statement that trusts the cluster's OIDC provider keeps only the
// subjects meant to use the role (the ServiceAccounts that name it) with
// StringEquals and the audience fixed; with none, the statement goes. The
// role is an AWS object, not in the snapshot: the engine names it only
// from the collected trust policy, so the change counts as observed.
func (c *Candidate) planIAMTrust() {
	c.addLimit(LimitUnnamedSubjectsLose)
	for _, o := range c.Alternative {
		c.Targets = append(c.Targets, o)
		c.Changes = append(c.Changes, Change{
			Object:      o,
			Mode:        ModeIAMTrustPolicy,
			Observed:    true,
			Settings:    c.iamTrustSettings(),
			Limitations: []string{LimitCloudIAMPolicy, LimitIssuedSessionsRemain},
		})
	}
}

// iamTrustSettings: the conditions the narrowed statement keeps.
func (c *Candidate) iamTrustSettings() []string {
	if len(c.intended) == 0 {
		return []string{IAMTrustSetting + ": remove the statement trusting " + c.oidcProvider}
	}
	return []string{
		IAMTrustSetting + ": StringEquals " + strings.Join(c.intended, ", "),
		"iam_trust_policy_aud: StringEquals " + c.audience,
	}
}

// ---- cloud.pod_identity (CLOUD_POD_IDENTITY_ASSOCIATION) ----

// ModePodIdentityAssociation is the procedure mode of an EKS Pod Identity
// association changed with the EKS API (procedures.yaml).
const ModePodIdentityAssociation = "eks_pod_identity_association"

// PodIdentityAssociationSetting names the association the change deletes
// (setting-impact.yaml).
const PodIdentityAssociationSetting = "eks_pod_identity_association"

// planPodIdentity deletes the association whose ServiceAccount does not
// exist: no observed Pod uses it, and a ServiceAccount created under that
// name later no longer gets the role.
func (c *Candidate) planPodIdentity() {
	c.addLimit(LimitPreprovisionedAssociation)
	for _, o := range c.Alternative {
		c.Targets = append(c.Targets, o)
		c.Changes = append(c.Changes, Change{
			Object:      o,
			Mode:        ModePodIdentityAssociation,
			Observed:    c.association != nil,
			Settings:    c.podIdentitySettings(),
			Limitations: []string{LimitEKSAssociationAPI},
		})
	}
}

// podIdentitySettings: the association deleted and what it binds.
func (c *Candidate) podIdentitySettings() []string {
	a := c.association
	if a == nil {
		return []string{PodIdentityAssociationSetting + ": delete"}
	}
	role := a.RoleARN
	if a.TargetRoleARN != "" {
		role += " -> " + a.TargetRoleARN
	}
	return []string{PodIdentityAssociationSetting + ": delete " + a.ID + " (" + a.Namespace + "/" + a.ServiceAccount + " -> " + role + ", ServiceAccount not found)"}
}

// PodIdentity returns the association of a cloud.pod_identity candidate.
func (c *Candidate) PodIdentity() *adapter.PodIdentityAssociation { return c.association }

// IAMTrust returns the trusted OIDC provider, the audience and the
// subjects meant to use the role (cloud.iam_trust).
func (c *Candidate) IAMTrust() (provider, audience string, intended []string) {
	return c.oidcProvider, c.audience, append([]string{}, c.intended...)
}

// describeSettings lists at most three settings.
func describeSettings(s []string) string {
	if len(s) <= 3 {
		return strings.Join(s, ", ")
	}
	return fmt.Sprintf("%s 외 %d개", strings.Join(s[:3], ", "), len(s)-3)
}
