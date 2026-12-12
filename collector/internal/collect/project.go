package collect

import "strings"

// Projections: the fields of each kind the scenario engine reads
// (docs/input-contract.md 2.7), and nothing else. Values withheld for
// security are never on these lists: Secret and ConfigMap contents (except
// parsed kube-system/aws-auth IAM-to-group mappings in the supplement), env
// values, container command and args, annotations (except the allow-listed
// mirror marker, EKS IRSA role ARN, and AWS LB/ALB exposure annotations),
// CSR bodies and issued certificates, admission policy CEL expressions with
// non-public literals (celpublic.go), webhook CA bundles and URLs, PV
// provider options. A test (contract_test.go) checks the lists against the
// contract document.

// metadataPaths are kept on every kind. Row identity (uid, name,
// namespace, labels, resourceVersion, ownerReferences) is copied to the
// inventory row separately.
var metadataPaths = []string{
	"metadata.{deletionTimestamp,finalizers,ownerReferences}",
	// readiness and completion conditions (type and status only, never
	// the message) are read on several kinds
	"status.conditions.{type,status}",
}

// containerPaths are kept on every container, init and ephemeral
// container. env keeps the variable name and the referenced object names,
// never a value.
var containerPaths = []string{
	"{name,image,restartPolicy,volumeDevices,securityContext}",
	// hostPort is read by the posture checks (PSS baseline Host Ports)
	"ports.{containerPort,name,protocol,hostPort}",
	// the host of probe and lifecycle handlers, for the posture checks (PSS
	// baseline Host Probes / Lifecycle Hooks); exec commands, paths and
	// headers are not kept
	"{livenessProbe,readinessProbe,startupProbe}.{httpGet,tcpSocket}.host",
	"lifecycle.{postStart,preStop}.{httpGet,tcpSocket}.host",
	"volumeMounts.{name,mountPath,readOnly,subPath,subPathExpr}",
	"resources.{requests,limits}",
	"env.name",
	"env.valueFrom.{secretKeyRef,configMapKeyRef}.name",
	"envFrom.{secretRef,configMapRef}.name",
}

// podSpecPaths are kept on a Pod spec and every Pod template spec.
var podSpecPaths = append([]string{
	"{nodeName,serviceAccountName,serviceAccount,automountServiceAccountToken,hostNetwork,hostPID,hostIPC,hostUsers}",
	"{priorityClassName,activeDeadlineSeconds,overhead,restartPolicy,runtimeClassName,securityContext}",
	// scheduler placement (the engine's placement check reads an absent
	// field of a kept spec as no constraint)
	"{nodeSelector,tolerations,affinity}",
	// the Pod OS, for the posture checks (PSS restricted controls that do
	// not apply to Windows Pods)
	"os.name",
	"resources.{requests,limits}",
	"imagePullSecrets.name",
	"volumes.name",
	"volumes.hostPath.{path,type}",
	"volumes.secret.secretName",
	"volumes.configMap.name",
	"volumes.persistentVolumeClaim.claimName",
	"volumes.projected.sources.{secret,configMap}.name",
	"volumes.projected.sources.serviceAccountToken",
	"volumes.csi.{driver,readOnly}",
	"volumes.csi.nodePublishSecretRef.name",
	"volumes.azureFile.secretName",
	"volumes.{cephfs,cinder,flexVolume,iscsi,rbd,scaleIO,storageos}.secretRef.name",
	"volumes.{awsElasticBlockStore,azureDisk,gcePersistentDisk,portworxVolume,vsphereVolume}@",
	"volumes.ephemeral.volumeClaimTemplate@",
	// the remaining volume types, presence only, so that every volume has
	// its type (PSS restricted Volume Types). The types above are already
	// present through their kept fields.
	"volumes.{emptyDir,downwardAPI,gitRepo,nfs,fc,glusterfs,quobyte,photonPersistentDisk,flocker,image}@",
}, prefixed("{containers,initContainers,ephemeralContainers}.", containerPaths)...)

// podTemplatePaths are kept on a Pod template (metadata and spec).
var podTemplatePaths = append([]string{"metadata.labels"}, prefixed("spec.", podSpecPaths)...)

// containerStatusPaths keep the run state of a container, not its
// messages or image digests.
var containerStatusPaths = []string{
	"{name,ready,started,restartCount,allocatedResources}",
	"state.{running,waiting,terminated}.{startedAt,finishedAt,exitCode,reason}",
	"state.{running,waiting,terminated}@",
}

var celKinds = map[string]bool{"ValidatingAdmissionPolicy": true, "MutatingAdmissionPolicy": true}

// kindPaths are the per-kind allow-lists. A kind without an entry keeps
// metadata only.
var kindPaths = map[string][]string{
	"Pod": concat(
		[]string{`metadata.annotations["kubernetes.io/config.mirror"]`},
		prefixed("spec.", podSpecPaths),
		[]string{"status.{phase,podIP,podIPs,qosClass}", "status.conditions.{type,status}"},
		prefixed("status.{containerStatuses,initContainerStatuses,ephemeralContainerStatuses}.", containerStatusPaths),
	),
	"PodTemplate":           prefixed("template.", podTemplatePaths),
	"ReplicationController": concat([]string{"spec.replicas"}, prefixed("spec.template.", podTemplatePaths)),
	"Deployment":            concat([]string{"spec.{replicas,paused}", "spec.strategy.type"}, prefixed("spec.template.", podTemplatePaths)),
	"StatefulSet":           concat([]string{"spec.replicas", "spec.updateStrategy"}, prefixed("spec.template.", podTemplatePaths)),
	"DaemonSet":             concat([]string{"spec.updateStrategy"}, prefixed("spec.template.", podTemplatePaths)),
	"ReplicaSet":            concat([]string{"spec.replicas"}, prefixed("spec.template.", podTemplatePaths)),
	"Job":                   concat([]string{"spec.suspend", "status.completionTime"}, prefixed("spec.template.", podTemplatePaths)),
	"CronJob":               concat([]string{"spec.{suspend,schedule}"}, prefixed("spec.jobTemplate.spec.template.", podTemplatePaths)),
	"Node": {
		"spec.{providerID,unschedulable}", "spec.taints.{key,value,effect}",
		"status.addresses.{type,address}", "status.allocatable",
		"status.nodeInfo.{kubeletVersion,containerRuntimeVersion,operatingSystem}",
		"status.daemonEndpoints.kubeletEndpoint.Port", "status.conditions.{type,status}",
	},
	"Namespace": {"spec.finalizers"},
	"ServiceAccount": {
		`metadata.annotations["eks.amazonaws.com/role-arn"]`,
		"automountServiceAccountToken",
	},
	"Service": {
		`metadata.annotations["service.beta.kubernetes.io/aws-load-balancer-scheme"]`,
		`metadata.annotations["service.beta.kubernetes.io/aws-load-balancer-internal"]`,
		`metadata.annotations["service.beta.kubernetes.io/aws-load-balancer-type"]`,
		"spec.{clusterIP,type,ipFamilies,publishNotReadyAddresses,externalIPs,externalTrafficPolicy}",
		"spec.{loadBalancerSourceRanges,internalTrafficPolicy,selector}",
		"spec.ports.{name,port,protocol,targetPort,appProtocol,nodePort}",
		"status.loadBalancer.ingress.{ip,hostname,ipMode}",
	},
	"Ingress": {
		`metadata.annotations["alb.ingress.kubernetes.io/scheme"]`,
		`metadata.annotations["alb.ingress.kubernetes.io/inbound-cidrs"]`,
	},
	"Endpoints": {
		"subsets.addresses.ip", "subsets.addresses.targetRef.{kind,name,namespace}", "subsets.ports.{name,port}",
	},
	"ServiceCIDR":           {"spec.cidrs"},
	"NetworkPolicy":         {"spec.{podSelector,policyTypes,ingress,egress}"},
	"PersistentVolumeClaim": {"spec.volumeName"},
	"PersistentVolume": {
		"spec.csi.driver",
		"spec.csi.{nodePublishSecretRef,nodeStageSecretRef,nodeExpandSecretRef,controllerPublishSecretRef,controllerExpandSecretRef}.{name,namespace}",
		"spec.{hostPath,local}.path",
		"spec.nodeAffinity.required.nodeSelectorTerms.{matchExpressions,matchFields}.{key,operator,values}",
		"spec.{cephfs,cinder,flexVolume,iscsi,rbd,scaleIO,storageos}.secretRef.{name,namespace}",
		"spec.azureFile.{secretName,secretNamespace}",
		"spec.{awsElasticBlockStore,azureDisk,gcePersistentDisk,portworxVolume,vsphereVolume}@",
	},
	"CSIDriver":     {"spec.tokenRequests.audience"},
	"ResourceQuota": {"spec.{hard,scopes}", "spec.scopeSelector.matchExpressions.{scopeName,operator,values}", "status.{hard,used}"},
	"LimitRange":    {"spec.limits.{type,default,defaultRequest,max,min,maxLimitRequestRatio}"},
	"PodDisruptionBudget": {
		"spec.{selector,unhealthyPodEvictionPolicy}", "status.disruptionsAllowed",
	},
	"PriorityClass":           {"{globalDefault,value}"},
	"HorizontalPodAutoscaler": {"spec.minReplicas", "spec.scaleTargetRef.{kind,name}"},
	"RuntimeClass":            {"handler"},
	"Role":                    {"rules.{apiGroups,resources,verbs,resourceNames,nonResourceURLs}"},
	"ClusterRole":             {"rules.{apiGroups,resources,verbs,resourceNames,nonResourceURLs}", "aggregationRule.clusterRoleSelectors"},
	"RoleBinding":             {"roleRef.{apiGroup,kind,name}", "subjects.{kind,name,namespace,apiGroup}"},
	"ClusterRoleBinding":      {"roleRef.{apiGroup,kind,name}", "subjects.{kind,name,namespace,apiGroup}"},
	"APIService":              {"spec.{group,version}"},
	"CustomResourceDefinition": {
		"spec.{group,scope}", "spec.names.{kind,plural,singular}",
		"spec.versions.{name,served,storage}", "spec.versions.schema.openAPIV3Schema",
	},
	"ValidatingWebhookConfiguration": webhookPaths,
	"MutatingWebhookConfiguration":   webhookPaths,
	// CEL expressions are added masked by maskCEL
	"ValidatingAdmissionPolicy":        {"spec.{failurePolicy,matchConstraints,paramKind}"},
	"ValidatingAdmissionPolicyBinding": {"spec.{policyName,paramRef,matchResources,validationActions}"},
	"MutatingAdmissionPolicy":          {"spec.{failurePolicy,matchConstraints,paramKind,reinvocationPolicy}"},
	"MutatingAdmissionPolicyBinding":   {"spec.{policyName,paramRef,matchResources}"},
	"Event":                            {"involvedObject.{apiVersion,kind,namespace,name,uid}", "regarding.{apiVersion,kind,namespace,name,uid}"},
}

// webhookPaths keep the matching configuration and the backing Service of
// a webhook; the CA bundle and an external URL are dropped.
var webhookPaths = []string{
	"webhooks.{name,failurePolicy,matchPolicy,namespaceSelector,objectSelector,rules,sideEffects}",
	"webhooks.clientConfig.service.{namespace,name,path,port}",
}

func concat(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var trees = func() map[string]*node {
	m := map[string]*node{}
	for kind, paths := range kindPaths {
		m[kind] = newTree(append(append([]string(nil), metadataPaths...), paths...)...)
	}
	return m
}()

var metadataOnly = newTree(metadataPaths...)

// project returns the inventory properties of an API object: the
// allow-listed fields, with credential-bearing values inside kept fields
// masked.
func project(kind string, obj map[string]any) map[string]any {
	t := trees[kind]
	if t == nil {
		t = metadataOnly
	}
	v, _ := t.keep(obj)
	out, _ := v.(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	// annotations are withheld: an emptied map must not read as "none"
	if md, _ := out["metadata"].(map[string]any); md != nil {
		if a, _ := md["annotations"].(map[string]any); a != nil && len(a) == 0 {
			delete(md, "annotations")
		}
	}
	maskSecurityContexts(out)
	if celKinds[kind] {
		maskCEL(out, obj)
	}
	return out
}

// unknown is the engine's marker for a value that exists but is withheld.
func unknown() map[string]any { return map[string]any{"$kubeseek_unknown": true} }

// maskSecurityContexts withholds inline Windows gMSA credential specs
// (credential material inside an otherwise public securityContext).
func maskSecurityContexts(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if strings.EqualFold(k, "gmsaCredentialSpec") {
				x[k] = unknown()
				continue
			}
			maskSecurityContexts(child)
		}
	case []any:
		for _, e := range x {
			maskSecurityContexts(e)
		}
	}
}

// maskCEL keeps the position and name of every CEL entry of an admission
// policy (variables, validations, matchConditions, mutations). An
// expression is published when publicCEL allows it (mutations never: the
// engine does not evaluate them); otherwise it is withheld, and the engine
// reads it as not evaluable (its ASSUMED_ADMISSION_ALLOW model may bridge
// it). Messages and message expressions are never kept.
func maskCEL(out, obj map[string]any) {
	src, _ := obj["spec"].(map[string]any)
	if src == nil {
		return
	}
	spec, _ := out["spec"].(map[string]any)
	if spec == nil {
		spec = map[string]any{}
		out["spec"] = spec
	}
	for _, key := range []string{"variables", "validations", "matchConditions", "mutations"} {
		rows, ok := src[key].([]any)
		if !ok {
			continue
		}
		masked := make([]any, 0, len(rows))
		for _, r := range rows {
			e := map[string]any{"expression": unknown()}
			if rm, _ := r.(map[string]any); rm != nil {
				if src, ok := rm["expression"].(string); ok && key != "mutations" {
					if text, ok := publicCEL(src); ok {
						e["expression"] = text
					}
				}
				if n, ok := rm["name"].(string); ok && key != "validations" {
					e["name"] = n
				}
				if pt, ok := rm["patchType"].(string); ok {
					e["patchType"] = pt
				}
			}
			masked = append(masked, e)
		}
		spec[key] = masked
	}
}
