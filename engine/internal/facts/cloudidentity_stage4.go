package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

const (
	eksPodIdentityAudience  = "pods.eks.amazonaws.com"
	eksPodIdentityMountPath = "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount"
	eksPodIdentityTokenPath = "eks-pod-identity-token"
	podIdentityTokenVolName = "eks-pod-identity-token"
)

func init() {
	Register("facts.cloud_pod_identity_bindings", cloudPodIdentityBindings)
	Register("facts.cloud_pod_identity_executions", cloudPodIdentityExecutions)
	Register("facts.cloud_imds_targets", cloudIMDSTargets)
	generators["create_pod_with_pod_identity_sa"] = createWithPodIdentitySA("create_pod_with_pod_identity_sa", []workloadKind{kindPod})
	generators["create_controller_with_pod_identity_sa"] = createWithPodIdentitySA("create_controller_with_pod_identity_sa", controllerKinds)
	generators["create_serviceaccount_for_pod_identity"] = createServiceAccountForPodIdentity
	generators["create_pod_for_imds"] = createForIMDS("create_pod_for_imds", []workloadKind{kindPod})
	generators["create_controller_for_imds"] = createForIMDS("create_controller_for_imds", controllerKinds)
}

// podIdentityBindingsFromContext extracts sorted EKS Pod Identity associations
// from the attached aws-supplement.json, returning (rows, complete, reason).
func podIdentityBindingsFromContext(oc *observation.Context) ([]observation.AWSPodIdentityAssociation, bool, string) {
	if oc == nil || oc.AWSSupplement == nil {
		return nil, false, "aws_supplement_not_attached"
	}
	st := oc.AWSSupplement.SectionStatus(observation.AWSSectionPodIdentityAssociations)
	complete := st.Status == observation.AWSStatusComplete
	reason := ""
	if !complete {
		reason = "aws_pod_identity_associations_not_complete:" + st.Status
		if st.Reason != "" {
			reason += ":" + st.Reason
		}
	}
	assocs := append([]observation.AWSPodIdentityAssociation(nil), oc.AWSSupplement.PodIdentityAssociations...)
	sort.Slice(assocs, func(i, j int) bool {
		if assocs[i].Namespace != assocs[j].Namespace {
			return assocs[i].Namespace < assocs[j].Namespace
		}
		if assocs[i].ServiceAccount != assocs[j].ServiceAccount {
			return assocs[i].ServiceAccount < assocs[j].ServiceAccount
		}
		return assocs[i].AssociationID < assocs[j].AssociationID
	})
	return assocs, complete, reason
}

// cloudPodIdentityBindings implements facts.cloud_pod_identity_bindings:
// one row per observed EKS Pod Identity association whose ServiceAccount exists.
func cloudPodIdentityBindings(env *Env) Result {
	assocs, complete, reason := podIdentityBindingsFromContext(env.Ctx)
	if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
		complete = false
		if reason == "" {
			reason = why
		}
	}
	var rows []map[string]any
	for _, a := range assocs {
		sa := env.Index.Find("ServiceAccount", a.Namespace, a.ServiceAccount)
		if sa == nil {
			continue
		}
		ref := sa.Ref.Wire()
		rows = append(rows, map[string]any{
			"resource_ref":       ref,
			"serviceaccount_ref": ref,
			"namespace":          a.Namespace,
			"name":               a.ServiceAccount,
			"association_id":     a.AssociationID,
			"cloud_provider":     "aws",
			"mechanism":          "eks_pod_identity",
			"cloud_identity":     podIdentityCredentialRole(a),
		})
		if a.TargetRoleARN != "" {
			rows[len(rows)-1]["source_role_arn"] = a.RoleARN
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// cloudPodIdentityExecutions implements facts.cloud_pod_identity_executions:
// one row per observed or hypothetical execution running under a ServiceAccount
// bound via EKS Pod Identity.
func cloudPodIdentityExecutions(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	assocs, complete, reason := podIdentityBindingsFromContext(env.Ctx)
	for _, k := range []string{"Pod", "ServiceAccount"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			complete = false
			if reason == "" {
				reason = why
			}
		}
	}
	bySA := map[string][]observation.AWSPodIdentityAssociation{}
	for _, a := range assocs {
		key := a.Namespace + "/" + a.ServiceAccount
		bySA[key] = append(bySA[key], a)
	}

	var rows []map[string]any
	pods := append([]*observation.Resource(nil), env.Index.Kind("Pod")...)
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Ref.Namespace != pods[j].Ref.Namespace {
			return pods[i].Ref.Namespace < pods[j].Ref.Namespace
		}
		return pods[i].Ref.Name < pods[j].Ref.Name
	})
	for _, pod := range pods {
		spec := PodSpec(pod)
		if spec == nil || isUnknown(spec) {
			complete = false
			if reason == "" {
				reason = "pod_spec_not_observed:" + pod.Ref.Namespace + "/" + pod.Ref.Name
			}
			continue
		}
		saName, ok := PodServiceAccount(pod)
		if !ok {
			continue
		}
		matched := bySA[pod.Ref.Namespace+"/"+saName]
		if len(matched) == 0 {
			continue
		}
		sa := env.Index.Find("ServiceAccount", pod.Ref.Namespace, saName)
		if sa == nil {
			continue
		}
		for _, c := range RunningContainerSpecs(spec) {
			cname := strOf(c["name"])
			runState := ContainerRunState(pod, cname)
			if runState == RunNotRunning {
				continue
			}
			paths, unresolved := containerWebIdentityTokenPaths(spec, c, eksPodIdentityAudience)
			rowState := "OBSERVED"
			if runState != RunRunning {
				rowState = "UNRESOLVED"
			}
			for _, tokenPath := range paths {
				for _, a := range matched {
					rows = append(rows, podIdentityRow(cid, sa, a, pod.Ref.Wire(), cname, tokenPath, rowState))
				}
			}
			if len(paths) == 0 && unresolved {
				for _, a := range matched {
					rows = append(rows, podIdentityRow(cid, sa, a, pod.Ref.Wire(), cname, eksPodIdentityMountPath+"/"+eksPodIdentityTokenPath, "UNRESOLVED"))
				}
			}
		}
	}

	if env.State.Hypothetical {
		ec := executionCandidates(env)
		if !ec.Complete {
			complete = false
			if reason == "" {
				reason = ec.Reason
			}
		}
		for _, ex := range ec.Rows {
			ns := strOf(ex["namespace"])
			saRefMap, _ := ex["serviceaccount_ref"].(map[string]any)
			saName := strOf(saRefMap["name"])
			spec, _ := ex["pod_spec"].(map[string]any)
			podRef, _ := ex["pod_ref"].(map[string]any)
			cname := strOf(get(ex, "container_ref", "name"))
			if ex["runtime_direct"] == true || ns == "" || saName == "" || spec == nil {
				continue
			}
			matched := bySA[ns+"/"+saName]
			if len(matched) == 0 {
				continue
			}
			sa, known := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": saName})
			if sa == nil {
				if !known {
					complete = false
					if reason == "" {
						reason = "serviceaccount_collection_incomplete"
					}
				}
				continue
			}
			for _, c := range RunningContainerSpecs(spec) {
				if cname != "" && strOf(c["name"]) != cname {
					continue
				}
				paths, unresolved := containerWebIdentityTokenPaths(spec, c, eksPodIdentityAudience)
				for _, tokenPath := range paths {
					for _, a := range matched {
						rows = append(rows, podIdentityRow(cid, sa, a, podRef, strOf(c["name"]), tokenPath, "STANDARD"))
					}
				}
				if len(paths) == 0 && unresolved {
					for _, a := range matched {
						rows = append(rows, podIdentityRow(cid, sa, a, podRef, strOf(c["name"]), eksPodIdentityMountPath+"/"+eksPodIdentityTokenPath, "UNRESOLVED"))
					}
				}
			}
		}
	}

	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func podIdentityRow(cid string, sa *observation.Resource, a observation.AWSPodIdentityAssociation, podRef map[string]any, cname, path, state string) map[string]any {
	saWire := sa.Ref.Wire()
	loc := map[string]any{"execution_ref": podRef, "path": path}
	if cname != "" {
		loc["container_name"] = cname
	}
	name := sa.Ref.Name + "@" + strOf(podRef["name"])
	if cname != "" {
		name += "/" + cname
	}
	role := podIdentityCredentialRole(a)
	row := map[string]any{
		"kind":           "CLOUD_POD_IDENTITY",
		"subject_ref":    saWire,
		"cloud_provider": "aws",
		"mechanism":      "eks_pod_identity",
		"cloud_identity": role,
		"association_id": a.AssociationID,
		"audience":       eksPodIdentityAudience,
		"location":       loc,
		"authentication": map[string]any{
			"kind":           "CLOUD_POD_IDENTITY",
			"state":          state,
			"obtained":       true,
			"audience":       eksPodIdentityAudience,
			"cloud_provider": "aws",
			"mechanism":      "eks_pod_identity",
			"cloud_identity": role,
			"association_id": a.AssociationID,
			"source_pod_ref": podRef,
		},
		"resource_ref": map[string]any{
			"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "CloudPodIdentity",
			"namespace": sa.Ref.Namespace, "name": name + "#" + a.AssociationID, "uid": "",
		},
	}
	if a.TargetRoleARN != "" {
		row["source_role_arn"] = a.RoleARN
		row["authentication"].(map[string]any)["source_role_arn"] = a.RoleARN
	}
	return row
}

// podIdentityCredentialRole is the role whose credentials the Pod Identity
// agent hands to the Pod: the association's target role when it has one
// (EKS assumes RoleARN, then the target role with those credentials),
// otherwise RoleARN.
func podIdentityCredentialRole(a observation.AWSPodIdentityAssociation) string {
	if a.TargetRoleARN != "" {
		return a.TargetRoleARN
	}
	return a.RoleARN
}

func createWithPodIdentitySA(action string, kinds []workloadKind) proposalGenerator {
	return func(env *Env, target map[string]any) Result {
		ns := targetNamespace(target)
		if exists, known := namespaceExists(env, ns); !exists {
			if known {
				return Complete()
			}
			return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
		}
		assocs, complete, reason := podIdentityBindingsFromContext(env.Ctx)
		if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
			complete = false
			if reason == "" {
				reason = why
			}
		}
		bySA := map[string][]observation.AWSPodIdentityAssociation{}
		for _, a := range assocs {
			if a.Namespace == ns {
				bySA[a.ServiceAccount] = append(bySA[a.ServiceAccount], a)
			}
		}
		sas := append([]*observation.Resource(nil), namespaceInState(env, "ServiceAccount", ns)...)
		sort.Slice(sas, func(i, j int) bool { return sas[i].Ref.Name < sas[j].Ref.Name })
		psc := AdmittedPodSecurity(env, ns)
		var rows []map[string]any
		for _, k := range kinds {
			for _, sa := range sas {
				matched := bySA[sa.Ref.Name]
				if len(matched) == 0 {
					continue
				}
				name := workloadName(k.Kind, "kubeseek-pi-"+strings.ToLower(k.Kind)+"-"+sa.Ref.Name)
				body := workloadBody(k, ns, name, sa.Ref.Name, psc)
				attachPodIdentityTokenProjection(body)
				p := proposal(action, target, k, ns, name, sa.Ref.Wire(), body)
				p["cloud_provider"] = "aws"
				p["mechanism"] = "eks_pod_identity"
				p["cloud_identity"] = podIdentityCredentialRole(matched[0])
				if matched[0].TargetRoleARN != "" {
					p["source_role_arn"] = matched[0].RoleARN
				}
				p["association_id"] = matched[0].AssociationID
				p["audience"] = eksPodIdentityAudience
				rows = append(rows, p)
			}
		}
		if !complete {
			return Incomplete("INPUT_MISSING", reason, rows...)
		}
		return Complete(rows...)
	}
}

// createServiceAccountForPodIdentity (KubeSeek-073 p005, p006): create, in
// the target namespace, a ServiceAccount that an EKS Pod Identity
// association names but that does not exist. EKS creates an association by
// namespace and ServiceAccount name without checking that they exist; once a
// ServiceAccount of that name exists, Pods running as it get the role. Only
// such names are proposed: any other new ServiceAccount has no association,
// and an existing one is the subject of p002 and p003. The namespace must
// exist (creating it is a cluster-scoped request this path does not make).
func createServiceAccountForPodIdentity(env *Env, target map[string]any) Result {
	ns, known := findInState(env, target)
	if ns == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
	}
	assocs, complete, reason := podIdentityBindingsFromContext(env.Ctx)
	seen := map[string]bool{}
	var rows []map[string]any
	for _, a := range assocs {
		if a.Namespace != ns.Ref.Name || a.ServiceAccount == "" || seen[a.ServiceAccount] {
			continue
		}
		seen[a.ServiceAccount] = true
		sa, saKnown := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": a.Namespace, "name": a.ServiceAccount})
		if sa != nil {
			continue
		}
		if !saKnown {
			// the name may be taken: the create may conflict
			complete = false
			if reason == "" {
				reason = "serviceaccount_collection_incomplete"
			}
		}
		rows = append(rows, map[string]any{"action": "create_serviceaccount_for_pod_identity", "target_ref": target, "verb": "create",
			"api_group": "", "api_version": "v1", "resource": "serviceaccounts", "name": a.ServiceAccount,
			"association_id": a.AssociationID, "cloud_identity": podIdentityCredentialRole(a),
			"body": map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
				"metadata": map[string]any{"name": a.ServiceAccount, "namespace": a.Namespace}}})
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func attachPodIdentityTokenProjection(body map[string]any) {
	spec := templateSpecOf(body)
	if spec == nil {
		return
	}
	vol := map[string]any{
		"name": podIdentityTokenVolName,
		"projected": map[string]any{
			"sources": []any{
				map[string]any{
					"serviceAccountToken": map[string]any{
						"audience":          eksPodIdentityAudience,
						"expirationSeconds": int64(86400),
						"path":              eksPodIdentityTokenPath,
					},
				},
			},
		},
	}
	spec["volumes"] = []any{vol}
	mount := map[string]any{
		"name":      podIdentityTokenVolName,
		"mountPath": eksPodIdentityMountPath,
		"readOnly":  true,
	}
	cs, _ := spec["containers"].([]any)
	for _, c := range cs {
		if cm, ok := c.(map[string]any); ok {
			cm["volumeMounts"] = []any{mount}
		}
	}
}

// createForIMDS generates two minimal workload proposals per kind and
// namespace (a Pod, or a controller whose template makes one):
//  1. A PSS-restricted Pod (hostNetwork=false) that reaches EC2 IMDS whenever
//     IMDSv1 is enabled (http_tokens=optional) or http_put_response_hop_limit >= 2.
//  2. A hostNetwork=true non-privileged Pod that reaches EC2 IMDS in 1 hop
//     even when http_tokens=required and hop_limit=1, subject to Pod Security
//     Admission (blocked by baseline/restricted PSA).
func createForIMDS(action string, kinds []workloadKind) proposalGenerator {
	return func(env *Env, target map[string]any) Result {
		ns := targetNamespace(target)
		if exists, known := namespaceExists(env, ns); !exists {
			if known {
				return Complete()
			}
			return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
		}
		psc := AdmittedPodSecurity(env, ns)
		sa := saRef(env, ns, "default")
		var rows []map[string]any
		for _, k := range kinds {
			kind := strings.ToLower(k.Kind)
			plainName := workloadName(k.Kind, "kubeseek-imds-"+kind)
			plainBody := workloadBody(k, ns, plainName, "", psc)
			stripTokenMounts(plainBody)
			rows = append(rows, proposal(action, target, k, ns, plainName, sa, plainBody))

			hostName := workloadName(k.Kind, "kubeseek-imds-hostnet-"+kind)
			hostBody := workloadBody(k, ns, hostName, "", psc)
			stripTokenMounts(hostBody)
			if spec := templateSpecOf(hostBody); spec != nil {
				spec["hostNetwork"] = true
			}
			rows = append(rows, proposal(action, target, k, ns, hostName, sa, hostBody))
		}
		return Complete(rows...)
	}
}

func stripTokenMounts(body map[string]any) {
	spec := templateSpecOf(body)
	if spec == nil {
		return
	}
	delete(spec, "volumes")
	cs, _ := spec["containers"].([]any)
	for _, c := range cs {
		if cm, ok := c.(map[string]any); ok {
			delete(cm, "volumeMounts")
		}
	}
}

// cloudIMDSTargets implements facts.cloud_imds_targets: one row per
// (EC2 node, IAM role ARN) reachable via EC2 Instance Metadata Service.
// A Fargate node produces no rows because its observed providerID names no
// EC2 instance: no instance of the account, so no instance profile role, is
// behind it (the provider's "no IMDS on Fargate" default is not used). If
// EC2 instance or instance profile collection is missing/incomplete for any
// EC2 node, or a node lacks an observed providerID, or an AWS providerID of
// a node not labeled Fargate names no EC2 instance, the result is Incomplete
// so IMDS reachability stays UNKNOWN (never false F).
func cloudIMDSTargets(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	complete, reason := env.Index.CollectionComplete("Node")
	nodes := append([]*observation.Resource(nil), env.Index.Kind("Node")...)
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Ref.Name < nodes[j].Ref.Name })

	var (
		ec2Nodes []*observation.Resource
		nodeIDs  = map[string]string{}
	)
	for _, n := range nodes {
		if isUnknown(n.Properties) || isUnknown(get(n.Properties, "spec")) || isUnknown(get(n.Properties, "spec", "providerID")) {
			complete = false
			if reason == "" {
				reason = "node_provider_id_not_observed:" + n.Ref.Name
			}
			continue
		}
		pid := strings.TrimSpace(strOf(get(n.Properties, "spec", "providerID")))
		if pid == "" {
			complete = false
			if reason == "" {
				reason = "node_provider_id_not_observed:" + n.Ref.Name
			}
			continue
		}
		if id, ok := observation.ExtractEC2InstanceIDFromProviderID(pid); ok {
			ec2Nodes = append(ec2Nodes, n)
			nodeIDs[n.Ref.Name] = id
			continue
		}
		if strings.HasPrefix(pid, "aws://") {
			if n.Labels != nil && n.Labels["eks.amazonaws.com/compute-type"] == "fargate" {
				continue
			}
			complete = false
			if reason == "" {
				reason = "node_ec2_instance_id_unrecognized:" + n.Ref.Name
			}
		}
	}
	if len(ec2Nodes) == 0 {
		if !complete {
			return Incomplete("INPUT_MISSING", reason)
		}
		return Complete()
	}

	if env.Ctx == nil || env.Ctx.AWSSupplement == nil {
		return Incomplete("INPUT_MISSING", "aws_supplement_not_attached")
	}
	aws := env.Ctx.AWSSupplement
	if st := aws.SectionStatus(observation.AWSSectionEC2Instances); st.Status != observation.AWSStatusComplete {
		complete = false
		if reason == "" {
			reason = "aws_ec2_instances_not_complete:" + st.Status
			if st.Reason != "" {
				reason += ":" + st.Reason
			}
		}
	}
	if st := aws.SectionStatus(observation.AWSSectionIAMInstanceProfiles); st.Status != observation.AWSStatusComplete {
		complete = false
		if reason == "" {
			reason = "aws_iam_instance_profiles_not_complete:" + st.Status
			if st.Reason != "" {
				reason += ":" + st.Reason
			}
		}
	}

	var rows []map[string]any
	for _, n := range ec2Nodes {
		id := nodeIDs[n.Ref.Name]
		inst, ok := aws.FindEC2InstanceByID(id)
		if !ok {
			complete = false
			if reason == "" {
				reason = "ec2_instance_not_collected:" + id
			}
			continue
		}
		if inst.IAMInstanceProfileARN == "" {
			continue
		}
		prof, ok := aws.FindIAMInstanceProfileByARN(inst.IAMInstanceProfileARN)
		if !ok {
			complete = false
			if reason == "" {
				reason = "iam_instance_profile_not_collected:" + inst.IAMInstanceProfileARN
			}
			continue
		}
		var hop any
		if inst.MetadataOptions.HttpPutResponseHopLimit != nil {
			hop = *inst.MetadataOptions.HttpPutResponseHopLimit
		}
		for _, roleARN := range prof.RoleARNs {
			rows = append(rows, map[string]any{
				"kind":                        "CLOUD_IMDS_TARGET",
				"cloud_provider":              "aws",
				"mechanism":                   "ec2_imds",
				"cloud_identity":              roleARN,
				"node_ref":                    n.Ref.Wire(),
				"node_name":                   n.Ref.Name,
				"instance_id":                 inst.InstanceID,
				"iam_instance_profile_arn":    inst.IAMInstanceProfileARN,
				"http_endpoint":               inst.MetadataOptions.HttpEndpoint,
				"http_tokens":                 inst.MetadataOptions.HttpTokens,
				"http_put_response_hop_limit": hop,
				"imds_ip":                     "169.254.169.254",
				"resource_ref": map[string]any{
					"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "CloudIMDSTarget",
					"namespace": "", "name": n.Ref.Name + "/" + inst.InstanceID + "#" + roleARN, "uid": n.Ref.UID,
				},
			})
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}
