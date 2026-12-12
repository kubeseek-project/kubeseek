package cel

import (
	"fmt"
	"sort"
	"strings"
)

// Static collected-field allow-list validation for custom posture checks.
//
// The collector projects Kubernetes objects to an explicit allow-list
// (collector/internal/collect/project.go). Uncollected fields such as
// ConfigMap data, container env.value, container command/args, and
// non-allowlisted annotations are absent from every snapshot. Evaluating
// !has(e.value) or !has(object.data) at runtime would treat uncollected data
// as confirmed absent and emit false PASS verdicts.
//
// ValidateFields walks a parsed CEL program against the target kind's
// collected field tree and rejects any reference to an uncollected field,
// uncollected annotation key, presence-only subfield, or aggregate operation
// over a partially collected object at load time.

type fieldKind int

const (
	fieldScalar     fieldKind = iota // leaf scalar value
	fieldPresence                    // presence-only marker (@): only has(parent.field) is valid
	fieldAny                         // whole subtree collected (labels, securityContext, selectors, ...)
	fieldPartialMap                  // map where only allow-listed literal keys are collected (annotations)
	fieldStruct                      // object with a fixed allow-list of collected child fields
	fieldList                        // slice whose elements have schema elem
	fieldMixed                       // conditional combining incompatible object schemas
)

type fieldNode struct {
	kind        fieldKind
	children    map[string]*fieldNode // fieldStruct
	elem        *fieldNode            // fieldList
	allowedKeys map[string]bool       // fieldPartialMap
	postureOnly bool                  // only present when snapshot has collector.posture_fields
}

func fScalar() *fieldNode          { return &fieldNode{kind: fieldScalar} }
func fScalarPosture() *fieldNode   { return &fieldNode{kind: fieldScalar, postureOnly: true} }
func fPresencePosture() *fieldNode { return &fieldNode{kind: fieldPresence, postureOnly: true} }
func fAny() *fieldNode             { return &fieldNode{kind: fieldAny} }
func fList(e *fieldNode) *fieldNode {
	return &fieldNode{kind: fieldList, elem: e}
}
func fPartialMap(keys ...string) *fieldNode {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return &fieldNode{kind: fieldPartialMap, allowedKeys: m}
}
func fStruct(children map[string]*fieldNode) *fieldNode {
	return &fieldNode{kind: fieldStruct, children: children}
}
func fStructPosture(children map[string]*fieldNode) *fieldNode {
	return &fieldNode{kind: fieldStruct, children: children, postureOnly: true}
}

func containerSchema() *fieldNode {
	probeHandler := fStructPosture(map[string]*fieldNode{
		"httpGet":   fStructPosture(map[string]*fieldNode{"host": fScalarPosture()}),
		"tcpSocket": fStructPosture(map[string]*fieldNode{"host": fScalarPosture()}),
	})
	return fStruct(map[string]*fieldNode{
		"name":            fScalar(),
		"image":           fScalar(),
		"restartPolicy":   fScalar(),
		"volumeDevices":   fAny(),
		"securityContext": fAny(),
		"ports": fList(fStruct(map[string]*fieldNode{
			"containerPort": fScalar(),
			"name":          fScalar(),
			"protocol":      fScalar(),
			"hostPort":      fScalarPosture(),
		})),
		"livenessProbe":  probeHandler,
		"readinessProbe": probeHandler,
		"startupProbe":   probeHandler,
		"lifecycle": fStructPosture(map[string]*fieldNode{
			"postStart": probeHandler,
			"preStop":   probeHandler,
		}),
		"volumeMounts": fList(fStruct(map[string]*fieldNode{
			"name":        fScalar(),
			"mountPath":   fScalar(),
			"readOnly":    fScalar(),
			"subPath":     fScalar(),
			"subPathExpr": fScalar(),
		})),
		"resources": fStruct(map[string]*fieldNode{
			"requests": fAny(),
			"limits":   fAny(),
		}),
		// env.value is intentionally NOT collected.
		"env": fList(fStruct(map[string]*fieldNode{
			"name": fScalar(),
			"valueFrom": fStruct(map[string]*fieldNode{
				"secretKeyRef":    fStruct(map[string]*fieldNode{"name": fScalar()}),
				"configMapKeyRef": fStruct(map[string]*fieldNode{"name": fScalar()}),
			}),
		})),
		"envFrom": fList(fStruct(map[string]*fieldNode{
			"secretRef":    fStruct(map[string]*fieldNode{"name": fScalar()}),
			"configMapRef": fStruct(map[string]*fieldNode{"name": fScalar()}),
		})),
	})
}

func podSpecSchema() *fieldNode {
	secretRef := fStruct(map[string]*fieldNode{"secretRef": fStruct(map[string]*fieldNode{"name": fScalar()})})
	containerList := fList(containerSchema())
	return fStruct(map[string]*fieldNode{
		"nodeName":                     fScalar(),
		"serviceAccountName":           fScalar(),
		"serviceAccount":               fScalar(),
		"automountServiceAccountToken": fScalar(),
		"hostNetwork":                  fScalar(),
		"hostPID":                      fScalar(),
		"hostIPC":                      fScalar(),
		"hostUsers":                    fScalar(),
		"priorityClassName":            fScalar(),
		"activeDeadlineSeconds":        fScalar(),
		"overhead":                     fAny(),
		"restartPolicy":                fScalar(),
		"runtimeClassName":             fScalar(),
		"securityContext":              fAny(),
		"nodeSelector":                 fAny(),
		"tolerations":                  fAny(),
		"affinity":                     fAny(),
		"os":                           fStructPosture(map[string]*fieldNode{"name": fScalarPosture()}),
		"resources": fStruct(map[string]*fieldNode{
			"requests": fAny(),
			"limits":   fAny(),
		}),
		"imagePullSecrets": fList(fStruct(map[string]*fieldNode{"name": fScalar()})),
		"volumes": fList(fStruct(map[string]*fieldNode{
			"name":                  fScalar(),
			"hostPath":              fStruct(map[string]*fieldNode{"path": fScalar(), "type": fScalar()}),
			"secret":                fStruct(map[string]*fieldNode{"secretName": fScalar()}),
			"configMap":             fStruct(map[string]*fieldNode{"name": fScalar()}),
			"persistentVolumeClaim": fStruct(map[string]*fieldNode{"claimName": fScalar()}),
			"projected": fStruct(map[string]*fieldNode{
				"sources": fList(fStruct(map[string]*fieldNode{
					"secret":              fStruct(map[string]*fieldNode{"name": fScalar()}),
					"configMap":           fStruct(map[string]*fieldNode{"name": fScalar()}),
					"serviceAccountToken": fAny(),
				})),
			}),
			"csi": fStruct(map[string]*fieldNode{
				"driver":               fScalar(),
				"readOnly":             fScalar(),
				"nodePublishSecretRef": fStruct(map[string]*fieldNode{"name": fScalar()}),
			}),
			"azureFile":            fStruct(map[string]*fieldNode{"secretName": fScalar()}),
			"cephfs":               secretRef,
			"cinder":               secretRef,
			"flexVolume":           secretRef,
			"iscsi":                secretRef,
			"rbd":                  secretRef,
			"scaleIO":              secretRef,
			"storageos":            secretRef,
			"awsElasticBlockStore": fPresencePosture(),
			"azureDisk":            fPresencePosture(),
			"gcePersistentDisk":    fPresencePosture(),
			"portworxVolume":       fPresencePosture(),
			"vsphereVolume":        fPresencePosture(),
			"ephemeral":            fStruct(map[string]*fieldNode{"volumeClaimTemplate": fPresencePosture()}),
			"emptyDir":             fPresencePosture(),
			"downwardAPI":          fPresencePosture(),
			"gitRepo":              fPresencePosture(),
			"nfs":                  fPresencePosture(),
			"fc":                   fPresencePosture(),
			"glusterfs":            fPresencePosture(),
			"quobyte":              fPresencePosture(),
			"photonPersistentDisk": fPresencePosture(),
			"flocker":              fPresencePosture(),
			"image":                fPresencePosture(),
		})),
		"containers":          containerList,
		"initContainers":      containerList,
		"ephemeralContainers": containerList,
	})
}

func podTemplateSchema() *fieldNode {
	return fStruct(map[string]*fieldNode{
		"metadata": fStruct(map[string]*fieldNode{
			"labels": fAny(),
		}),
		"spec": podSpecSchema(),
	})
}

func baseObjectSchema(extraMeta map[string]*fieldNode, extraRoot map[string]*fieldNode) *fieldNode {
	meta := map[string]*fieldNode{
		"name":              fScalar(),
		"namespace":         fScalar(),
		"labels":            fAny(),
		"deletionTimestamp": fScalar(),
		"finalizers":        fList(fScalar()),
		"ownerReferences":   fAny(),
	}
	for k, v := range extraMeta {
		meta[k] = v
	}
	root := map[string]*fieldNode{
		"apiVersion": fScalar(),
		"kind":       fScalar(),
		"metadata":   fStruct(meta),
		"status": fStruct(map[string]*fieldNode{
			"conditions": fList(fStruct(map[string]*fieldNode{
				"type":   fScalar(),
				"status": fScalar(),
			})),
		}),
	}
	for k, v := range extraRoot {
		root[k] = v
	}
	return fStruct(root)
}

var collectedSchemas = func() map[string]*fieldNode {
	rbacRules := fList(fStruct(map[string]*fieldNode{
		"apiGroups":       fList(fScalar()),
		"resources":       fList(fScalar()),
		"verbs":           fList(fScalar()),
		"resourceNames":   fList(fScalar()),
		"nonResourceURLs": fList(fScalar()),
	}))
	rbacBindingExtra := map[string]*fieldNode{
		"roleRef": fStruct(map[string]*fieldNode{
			"apiGroup": fScalar(),
			"kind":     fScalar(),
			"name":     fScalar(),
		}),
		"subjects": fList(fStruct(map[string]*fieldNode{
			"kind":      fScalar(),
			"name":      fScalar(),
			"namespace": fScalar(),
			"apiGroup":  fScalar(),
		})),
	}
	statusConds := fList(fStruct(map[string]*fieldNode{"type": fScalar(), "status": fScalar()}))
	return map[string]*fieldNode{
		// Pod checks run against both real Pods and workload Pod templates
		// (from_template: true), so only fields collected for both are allowed.
		"Pod": fStruct(map[string]*fieldNode{
			"apiVersion": fScalar(),
			"kind":       fScalar(),
			"metadata": fStruct(map[string]*fieldNode{
				"name":      fScalar(),
				"namespace": fScalar(),
				"labels":    fAny(),
			}),
			"spec": podSpecSchema(),
		}),
		"Namespace": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{"finalizers": fList(fScalar())}),
		}),
		"ServiceAccount": baseObjectSchema(
			map[string]*fieldNode{
				"annotations": fPartialMap("eks.amazonaws.com/role-arn"),
			},
			map[string]*fieldNode{
				"automountServiceAccountToken": fScalar(),
			},
		),
		"Service": baseObjectSchema(
			map[string]*fieldNode{
				"annotations": fPartialMap(
					"service.beta.kubernetes.io/aws-load-balancer-scheme",
					"service.beta.kubernetes.io/aws-load-balancer-internal",
					"service.beta.kubernetes.io/aws-load-balancer-type",
				),
			},
			map[string]*fieldNode{
				"spec": fStruct(map[string]*fieldNode{
					"clusterIP":                fScalar(),
					"type":                     fScalar(),
					"ipFamilies":               fList(fScalar()),
					"publishNotReadyAddresses": fScalar(),
					"externalIPs":              fList(fScalar()),
					"externalTrafficPolicy":    fScalar(),
					"loadBalancerSourceRanges": fList(fScalar()),
					"internalTrafficPolicy":    fScalar(),
					"selector":                 fAny(),
					"ports": fList(fStruct(map[string]*fieldNode{
						"name":        fScalar(),
						"port":        fScalar(),
						"protocol":    fScalar(),
						"targetPort":  fScalar(),
						"appProtocol": fScalar(),
						"nodePort":    fScalar(),
					})),
				}),
				"status": fStruct(map[string]*fieldNode{
					"conditions": statusConds,
					"loadBalancer": fStruct(map[string]*fieldNode{
						"ingress": fList(fStruct(map[string]*fieldNode{
							"ip":       fScalar(),
							"hostname": fScalar(),
							"ipMode":   fScalar(),
						})),
					}),
				}),
			},
		),
		"NetworkPolicy": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{
				"podSelector": fAny(),
				"policyTypes": fList(fScalar()),
				"ingress":     fAny(),
				"egress":      fAny(),
			}),
		}),
		"Role": baseObjectSchema(nil, map[string]*fieldNode{
			"rules": rbacRules,
		}),
		"ClusterRole": baseObjectSchema(nil, map[string]*fieldNode{
			"rules": rbacRules,
			"aggregationRule": fStruct(map[string]*fieldNode{
				"clusterRoleSelectors": fAny(),
			}),
		}),
		"RoleBinding":        baseObjectSchema(nil, rbacBindingExtra),
		"ClusterRoleBinding": baseObjectSchema(nil, rbacBindingExtra),
		"Deployment": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{
				"replicas": fScalar(),
				"paused":   fScalar(),
				"strategy": fStruct(map[string]*fieldNode{"type": fScalar()}),
				"template": podTemplateSchema(),
			}),
		}),
		"StatefulSet": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{
				"replicas":       fScalar(),
				"updateStrategy": fAny(),
				"template":       podTemplateSchema(),
			}),
		}),
		"DaemonSet": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{
				"updateStrategy": fAny(),
				"template":       podTemplateSchema(),
			}),
		}),
		"Job": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{
				"suspend":  fScalar(),
				"template": podTemplateSchema(),
			}),
			"status": fStruct(map[string]*fieldNode{
				"conditions":     statusConds,
				"completionTime": fScalar(),
			}),
		}),
		"CronJob": baseObjectSchema(nil, map[string]*fieldNode{
			"spec": fStruct(map[string]*fieldNode{
				"suspend":  fScalar(),
				"schedule": fScalar(),
				"jobTemplate": fStruct(map[string]*fieldNode{
					"spec": fStruct(map[string]*fieldNode{
						"template": podTemplateSchema(),
					}),
				}),
			}),
		}),
	}
}()

// SupportedKinds returns the sorted target kinds supported by ValidateFields.
func SupportedKinds() []string {
	out := make([]string, 0, len(collectedSchemas))
	for k := range collectedSchemas {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type pathRef struct {
	node *fieldNode // nil for non-object literals/computed scalars
	path string     // dot-separated path relative to object ("" for root)
}

func joinPath(base, name string) string {
	if base == "" {
		return name
	}
	return base + "." + name
}

type fieldValidator struct {
	kind         string
	needsPosture bool
}

// ValidateFields verifies that every field path accessed by p is collected by
// the KubeSeek collector for target kind. It returns needsPosture=true when
// the rule accesses fields that require collector.posture_fields.
func (p *Program) ValidateFields(kind string) (needsPosture bool, err error) {
	root := collectedSchemas[kind]
	if root == nil {
		return false, fmt.Errorf("target kind %q is not supported for custom checks", kind)
	}
	v := &fieldValidator{kind: kind}
	env := map[string]pathRef{"object": {node: root, path: ""}}
	if _, err := v.check(p.root, env, false); err != nil {
		return false, err
	}
	return v.needsPosture, nil
}

func (v *fieldValidator) check(n *node, env map[string]pathRef, inHas bool) (pathRef, error) {
	switch n.op {
	case "lit":
		return pathRef{}, nil
	case "ident":
		ref, ok := env[n.name]
		if !ok {
			return pathRef{}, fmt.Errorf("unknown identifier %q", n.name)
		}
		return ref, nil
	case "member":
		base, err := v.check(n.args[0], env, false)
		if err != nil {
			return pathRef{}, err
		}
		return v.stepField(base, n.name, inHas)
	case "index":
		base, err := v.check(n.args[0], env, false)
		if err != nil {
			return pathRef{}, err
		}
		if _, err := v.check(n.args[1], env, false); err != nil {
			return pathRef{}, err
		}
		if base.node == nil {
			return pathRef{}, nil
		}
		switch base.node.kind {
		case fieldAny:
			return pathRef{node: fAny(), path: base.path}, nil
		case fieldList:
			return pathRef{node: base.node.elem, path: base.path}, nil
		case fieldPartialMap:
			key, ok := litString(n.args[1])
			if !ok {
				return pathRef{}, fmt.Errorf("field %q is only partially collected for target %s; index with a specific collected key literal", base.path, v.kind)
			}
			if !base.node.allowedKeys[key] {
				return pathRef{}, fmt.Errorf("field %q key %q is not collected for target %s", base.path, key, v.kind)
			}
			return pathRef{node: fScalar(), path: fmt.Sprintf("%s[%q]", base.path, key)}, nil
		case fieldStruct:
			key, ok := litString(n.args[1])
			if !ok {
				return pathRef{}, fmt.Errorf("cannot index partially collected object %q with a dynamic key for target %s", displayPath(base.path), v.kind)
			}
			return v.stepField(base, key, inHas)
		case fieldPresence:
			return pathRef{}, fmt.Errorf("field %q collects presence only for target %s; use has(...) without reading subfields", base.path, v.kind)
		case fieldMixed:
			return pathRef{}, fmt.Errorf("cannot index conditional expression with mixed object schemas for target %s", v.kind)
		default:
			return pathRef{}, fmt.Errorf("cannot index scalar field %q for target %s", base.path, v.kind)
		}
	case "not", "neg":
		if _, err := v.check(n.args[0], env, false); err != nil {
			return pathRef{}, err
		}
		return pathRef{}, nil
	case "cond":
		if _, err := v.check(n.args[0], env, false); err != nil {
			return pathRef{}, err
		}
		a, err := v.check(n.args[1], env, false)
		if err != nil {
			return pathRef{}, err
		}
		b, err := v.check(n.args[2], env, false)
		if err != nil {
			return pathRef{}, err
		}
		if a.node == b.node {
			return a, nil
		}
		if a.node != nil || b.node != nil {
			return pathRef{node: &fieldNode{kind: fieldMixed}, path: displayPath(a.path)}, nil
		}
		return pathRef{}, nil
	case "list":
		hasSchema := false
		for _, a := range n.args {
			ref, err := v.check(a, env, false)
			if err != nil {
				return pathRef{}, err
			}
			if ref.node != nil {
				hasSchema = true
			}
		}
		if hasSchema {
			return pathRef{node: &fieldNode{kind: fieldMixed}, path: "list"}, nil
		}
		return pathRef{}, nil
	case "bin":
		if n.name == "in" {
			if _, err := v.check(n.args[0], env, false); err != nil {
				return pathRef{}, err
			}
			rhs, err := v.check(n.args[1], env, false)
			if err != nil {
				return pathRef{}, err
			}
			if rhs.node != nil {
				switch rhs.node.kind {
				case fieldPartialMap:
					key, ok := litString(n.args[0])
					if !ok {
						return pathRef{}, fmt.Errorf("field %q is only partially collected for target %s; check membership with a specific collected key literal", rhs.path, v.kind)
					}
					if !rhs.node.allowedKeys[key] {
						return pathRef{}, fmt.Errorf("field %q key %q is not collected for target %s", rhs.path, key, v.kind)
					}
				case fieldStruct:
					key, ok := litString(n.args[0])
					if !ok {
						return pathRef{}, fmt.Errorf("cannot check dynamic key membership on partially collected object %q for target %s", displayPath(rhs.path), v.kind)
					}
					if _, err := v.stepField(rhs, key, true); err != nil {
						return pathRef{}, err
					}
				case fieldPresence:
					return pathRef{}, fmt.Errorf("field %q collects presence only for target %s; use has(...) instead of 'in'", rhs.path, v.kind)
				case fieldMixed:
					return pathRef{}, fmt.Errorf("cannot use 'in' on conditional expression with mixed object schemas for target %s", v.kind)
				}
			}
			return pathRef{}, nil
		}
		lhs, err := v.check(n.args[0], env, false)
		if err != nil {
			return pathRef{}, err
		}
		rhs, err := v.check(n.args[1], env, false)
		if err != nil {
			return pathRef{}, err
		}
		for _, side := range []pathRef{lhs, rhs} {
			if side.node != nil && side.node.kind == fieldPartialMap {
				return pathRef{}, fmt.Errorf("field %q is only partially collected for target %s; compare a specific collected key instead", side.path, v.kind)
			}
		}
		return pathRef{}, nil
	case "call":
		return v.checkCall(n, env)
	}
	return pathRef{}, nil
}

func (v *fieldValidator) stepField(base pathRef, name string, inHas bool) (pathRef, error) {
	if base.node == nil {
		return pathRef{}, fmt.Errorf("cannot access field %q on non-object expression", name)
	}
	nextPath := joinPath(base.path, name)
	switch base.node.kind {
	case fieldAny:
		return pathRef{node: fAny(), path: nextPath}, nil
	case fieldPartialMap:
		if !base.node.allowedKeys[name] {
			return pathRef{}, fmt.Errorf("field %q key %q is not collected for target %s", base.path, name, v.kind)
		}
		return pathRef{node: fScalar(), path: fmt.Sprintf("%s[%q]", base.path, name)}, nil
	case fieldStruct:
		child := base.node.children[name]
		if child == nil {
			return pathRef{}, fmt.Errorf("field %q is not collected for target %s", nextPath, v.kind)
		}
		if child.postureOnly {
			v.needsPosture = true
		}
		if child.kind == fieldPartialMap && inHas {
			return pathRef{}, fmt.Errorf("field %q is only partially collected for target %s; check a specific collected key with 'in' instead of has()", nextPath, v.kind)
		}
		if child.kind == fieldPresence && !inHas {
			return pathRef{}, fmt.Errorf("field %q collects presence only for target %s; use has(object.%s) without reading subfields", nextPath, v.kind, nextPath)
		}
		return pathRef{node: child, path: nextPath}, nil
	case fieldPresence:
		return pathRef{}, fmt.Errorf("field %q collects presence only for target %s; subfield %q is not collected", base.path, v.kind, nextPath)
	default:
		return pathRef{}, fmt.Errorf("field %q is not an object for target %s (cannot access %q)", displayPath(base.path), v.kind, name)
	}
}

func (v *fieldValidator) checkCall(n *node, env map[string]pathRef) (pathRef, error) {
	switch n.name {
	case "has":
		if _, err := v.check(n.args[0], env, true); err != nil {
			return pathRef{}, err
		}
		return pathRef{}, nil
	case "size", ".size":
		arg, err := v.check(n.args[0], env, false)
		if err != nil {
			return pathRef{}, err
		}
		if arg.node != nil && (arg.node.kind == fieldStruct || arg.node.kind == fieldPartialMap || arg.node.kind == fieldPresence || arg.node.kind == fieldMixed) {
			return pathRef{}, fmt.Errorf("cannot call %s() on partially collected object %q for target %s", n.name, displayPath(arg.path), v.kind)
		}
		return pathRef{}, nil
	case ".startsWith", ".endsWith", ".contains", ".matches":
		for _, a := range n.args {
			if _, err := v.check(a, env, false); err != nil {
				return pathRef{}, err
			}
		}
		return pathRef{}, nil
	case ".all", ".exists", ".exists_one", ".filter":
		target, err := v.check(n.args[0], env, false)
		if err != nil {
			return pathRef{}, err
		}
		var elem pathRef
		if target.node != nil {
			switch target.node.kind {
			case fieldList:
				elem = pathRef{node: target.node.elem, path: target.path}
			case fieldAny:
				// Iterating a fully collected map yields string keys; iterating an
				// arbitrary collected list yields any values.
				elem = pathRef{node: fAny(), path: target.path}
			case fieldStruct, fieldPartialMap, fieldPresence, fieldMixed:
				return pathRef{}, fmt.Errorf("cannot iterate partially collected object %q with %s() for target %s", displayPath(target.path), n.name, v.kind)
			default:
				return pathRef{}, fmt.Errorf("cannot iterate scalar field %q with %s() for target %s", target.path, n.name, v.kind)
			}
		}
		childEnv := make(map[string]pathRef, len(env)+1)
		for k, val := range env {
			childEnv[k] = val
		}
		childEnv[n.args[1].name] = elem
		if _, err := v.check(n.args[2], childEnv, false); err != nil {
			return pathRef{}, err
		}
		if n.name == ".filter" {
			return target, nil
		}
		return pathRef{}, nil
	}
	return pathRef{}, nil
}

func litString(n *node) (string, bool) {
	if n.op == "lit" {
		s, ok := n.val.(string)
		return s, ok
	}
	return "", false
}

func displayPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return "object"
	}
	return p
}
