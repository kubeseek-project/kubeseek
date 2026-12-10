// Command apivalidate runs the request bodies the
// engine's proposal generators form through the API server's own create and
// update path of one Kubernetes version: decoding with defaulting into the
// internal type, the resource's REST strategy (PrepareForCreate/Update,
// Validate/ValidateUpdate, declarative validation) and the common object
// metadata checks, as rest.BeforeCreate and rest.BeforeUpdate run them.
// Admission is not part of it (the engine evaluates admission itself).
//
// It is built per version by build.ps1 from the upstream sources in the
// module cache; it is not part of the engine module.
//
// Input: JSON lines {id, operation, subresource, namespace, object,
// old_object, want_object}. operation is create, update, merge-patch or
// strategic-merge-patch; for the patches object is the patch and old_object
// the stored object. Output: JSON lines {id, accepted, errors, object}, where
// object is the stored form (defaulted and prepared) when want_object is set.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/kubernetes/pkg/api/legacyscheme"
	"k8s.io/kubernetes/pkg/apis/authentication"
	authnvalidation "k8s.io/kubernetes/pkg/apis/authentication/validation"
	"k8s.io/kubernetes/pkg/apis/autoscaling"
	autoscalingvalidation "k8s.io/kubernetes/pkg/apis/autoscaling/validation"
	_ "k8s.io/kubernetes/pkg/apis/admissionregistration/install"
	_ "k8s.io/kubernetes/pkg/apis/apps/install"
	_ "k8s.io/kubernetes/pkg/apis/authentication/install"
	_ "k8s.io/kubernetes/pkg/apis/autoscaling/install"
	_ "k8s.io/kubernetes/pkg/apis/batch/install"
	_ "k8s.io/kubernetes/pkg/apis/certificates/install"
	_ "k8s.io/kubernetes/pkg/apis/core/install"
	_ "k8s.io/kubernetes/pkg/apis/rbac/install"
	"k8s.io/kubernetes/pkg/capabilities"
	"k8s.io/kubernetes/pkg/registry/admissionregistration/mutatingwebhookconfiguration"
	"k8s.io/kubernetes/pkg/registry/admissionregistration/validatingwebhookconfiguration"
	"k8s.io/kubernetes/pkg/registry/apps/daemonset"
	"k8s.io/kubernetes/pkg/registry/apps/deployment"
	"k8s.io/kubernetes/pkg/registry/apps/replicaset"
	"k8s.io/kubernetes/pkg/registry/apps/statefulset"
	"k8s.io/kubernetes/pkg/registry/batch/cronjob"
	"k8s.io/kubernetes/pkg/registry/batch/job"
	"k8s.io/kubernetes/pkg/registry/certificates/certificates"
	"k8s.io/kubernetes/pkg/registry/core/configmap"
	"k8s.io/kubernetes/pkg/registry/core/namespace"
	"k8s.io/kubernetes/pkg/registry/core/pod"
	"k8s.io/kubernetes/pkg/registry/core/replicationcontroller"
	"k8s.io/kubernetes/pkg/registry/core/secret"
	"k8s.io/kubernetes/pkg/registry/core/service"
	"k8s.io/kubernetes/pkg/registry/core/serviceaccount"
	"k8s.io/kubernetes/pkg/registry/rbac/clusterrole"
	"k8s.io/kubernetes/pkg/registry/rbac/clusterrolebinding"
	"k8s.io/kubernetes/pkg/registry/rbac/role"
	"k8s.io/kubernetes/pkg/registry/rbac/rolebinding"
)

type strategy interface {
	rest.RESTCreateStrategy
	rest.RESTUpdateStrategy
}

var strategies = map[schema.GroupKind]strategy{
	{Group: "", Kind: "Pod"}:                                                        pod.Strategy,
	{Group: "", Kind: "ReplicationController"}:                                      replicationcontroller.Strategy,
	{Group: "", Kind: "Service"}:                                                    service.Strategy,
	{Group: "", Kind: "ServiceAccount"}:                                             serviceaccount.Strategy,
	{Group: "", Kind: "Namespace"}:                                                  namespace.Strategy,
	{Group: "", Kind: "Secret"}:                                                     secret.Strategy,
	{Group: "", Kind: "ConfigMap"}:                                                  configmap.Strategy,
	{Group: "apps", Kind: "Deployment"}:                                             deployment.Strategy,
	{Group: "apps", Kind: "DaemonSet"}:                                              daemonset.Strategy,
	{Group: "apps", Kind: "StatefulSet"}:                                            statefulset.Strategy,
	{Group: "apps", Kind: "ReplicaSet"}:                                             replicaset.Strategy,
	{Group: "batch", Kind: "Job"}:                                                   job.Strategy,
	{Group: "batch", Kind: "CronJob"}:                                               cronjob.Strategy,
	{Group: "rbac.authorization.k8s.io", Kind: "Role"}:                              role.Strategy,
	{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}:                       clusterrole.Strategy,
	{Group: "rbac.authorization.k8s.io", Kind: "RoleBinding"}:                       rolebinding.Strategy,
	{Group: "rbac.authorization.k8s.io", Kind: "ClusterRoleBinding"}:                clusterrolebinding.Strategy,
	{Group: "admissionregistration.k8s.io", Kind: "ValidatingWebhookConfiguration"}: validatingwebhookconfiguration.Strategy,
	{Group: "admissionregistration.k8s.io", Kind: "MutatingWebhookConfiguration"}:   mutatingwebhookconfiguration.Strategy,
	{Group: "certificates.k8s.io", Kind: "CertificateSigningRequest"}:               certificates.Strategy,
}

// subresource strategies of an update
var subresourceStrategies = map[string]rest.RESTUpdateStrategy{
	"certificates.k8s.io/CertificateSigningRequest/approval": certificates.ApprovalStrategy,
}

type request struct {
	ID          string          `json:"id"`
	Operation   string          `json:"operation"`
	Subresource string          `json:"subresource"`
	Namespace   string          `json:"namespace"`
	Object      json.RawMessage `json:"object"`
	OldObject   json.RawMessage `json:"old_object"`
	WantObject  bool            `json:"want_object"`
	// the API server's --allow-privileged (absent: true, as kubeadm and
	// the observed clusters run it; the flag's own default is false)
	AllowPrivileged *bool `json:"allow_privileged"`
}

type result struct {
	ID       string          `json:"id"`
	Accepted bool            `json:"accepted"`
	Errors   []string        `json:"errors,omitempty"`
	Object   json.RawMessage `json:"object,omitempty"`
}

func decode(raw []byte) (runtime.Object, schema.GroupVersionKind, error) {
	obj, gvk, err := legacyscheme.Codecs.UniversalDecoder().Decode(raw, nil, nil)
	if err != nil {
		return nil, schema.GroupVersionKind{}, err
	}
	return obj, *gvk, nil
}

func encode(obj runtime.Object, gv schema.GroupVersion) (json.RawMessage, error) {
	var buf bytes.Buffer
	if err := legacyscheme.Codecs.LegacyCodec(gv).Encode(obj, &buf); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}

// patched applies a patch to the stored object as the API server's patcher
// does for the two patch types.
func patched(op string, old, patch []byte) ([]byte, error) {
	switch op {
	case "merge-patch":
		return jsonpatch.MergePatch(old, patch)
	case "strategic-merge-patch":
		_, gvk, err := legacyscheme.Codecs.UniversalDeserializer().Decode(old, nil, nil)
		if err != nil {
			return nil, err
		}
		versioned, err := legacyscheme.Scheme.New(*gvk)
		if err != nil {
			return nil, err
		}
		return strategicpatch.StrategicMergePatch(old, patch, versioned)
	}
	return nil, fmt.Errorf("unknown operation %q", op)
}

// allowUnconditionalUpdate: the strategy method takes the request context
// from 1.37 on.
func allowUnconditionalUpdate(ctx context.Context, s any) bool {
	switch x := s.(type) {
	case interface{ AllowUnconditionalUpdate(context.Context) bool }:
		return x.AllowUnconditionalUpdate(ctx)
	case interface{ AllowUnconditionalUpdate() bool }:
		return x.AllowUnconditionalUpdate()
	}
	return false
}

func requestContext(ns, verb string, gvk schema.GroupVersionKind, sub string) context.Context {
	ctx := genericapirequest.WithNamespace(context.Background(), ns)
	return genericapirequest.WithRequestInfo(ctx, &genericapirequest.RequestInfo{IsResourceRequest: true, Verb: verb,
		APIGroup: gvk.Group, APIVersion: gvk.Version, Namespace: ns, Subresource: sub})
}

func check(r request) (res result) {
	out := result{ID: r.ID}
	fail := func(err error) result { out.Errors = append(out.Errors, err.Error()); return out }
	// the API server's handler recovers a panic of the validation and fails
	// the request (1.33 validates CronJob schedules without its own recovery)
	defer func() {
		if p := recover(); p != nil {
			res = result{ID: r.ID, Errors: []string{fmt.Sprintf("panic: %v", p)}}
		}
	}()
	allow := r.AllowPrivileged == nil || *r.AllowPrivileged
	capabilities.ResetForTest()
	capabilities.Setup(allow, 0)
	newRaw := []byte(r.Object)
	if r.Operation == "merge-patch" || r.Operation == "strategic-merge-patch" {
		merged, err := patched(r.Operation, r.OldObject, r.Object)
		if err != nil {
			return fail(err)
		}
		newRaw = merged
	}
	obj, gvk, err := decode(newRaw)
	if err != nil {
		return fail(err)
	}
	// serviceaccounts/token: the TokenRequest the token REST validates;
	// <workload>/scale: the Scale the scale REST validates (old_object is
	// the Scale the server renders from the stored workload)
	if tr, ok := obj.(*authentication.TokenRequest); ok && r.Subresource == "token" {
		if errs := authnvalidation.ValidateTokenRequest(tr); len(errs) > 0 {
			return fail(errs.ToAggregate())
		}
		out.Accepted = true
		return out
	}
	if sc, ok := obj.(*autoscaling.Scale); ok && r.Subresource == "scale" {
		if errs := autoscalingvalidation.ValidateScale(sc); len(errs) > 0 {
			return fail(errs.ToAggregate())
		}
		out.Accepted = true
		return out
	}
	s := strategies[gvk.GroupKind()]
	if s == nil {
		return fail(fmt.Errorf("no strategy for %s", gvk))
	}
	switch {
	case r.Operation == "create" && r.Subresource == "":
		ctx := requestContext(r.Namespace, "create", gvk, "")
		if m, err := meta.Accessor(obj); err == nil {
			rest.FillObjectMetaSystemFields(m)
			// the create handler generates the name before the strategy runs
			if m.GetName() == "" && m.GetGenerateName() != "" {
				m.SetName(m.GetGenerateName() + "x7k2q")
			}
		}
		if err := rest.BeforeCreate(s, ctx, obj); err != nil {
			return fail(err)
		}
	case r.Operation != "create":
		var us rest.RESTUpdateStrategy = s
		if r.Subresource != "" {
			us = subresourceStrategies[gvk.Group+"/"+gvk.Kind+"/"+r.Subresource]
			if us == nil {
				return fail(fmt.Errorf("no strategy for %s/%s", gvk, r.Subresource))
			}
		}
		old, _, err := decode(r.OldObject)
		if err != nil {
			return fail(err)
		}
		// the registry store: an update without a resourceVersion is
		// accepted only by strategies that allow unconditional updates
		om, err1 := meta.Accessor(obj)
		oldm, err2 := meta.Accessor(old)
		if err1 != nil || err2 != nil {
			return fail(fmt.Errorf("object metadata: %v %v", err1, err2))
		}
		ctx := requestContext(r.Namespace, "update", gvk, r.Subresource)
		if om.GetResourceVersion() == "" {
			if !allowUnconditionalUpdate(ctx, us) {
				return fail(fmt.Errorf("metadata.resourceVersion: must be specified for an update"))
			}
			om.SetResourceVersion(oldm.GetResourceVersion())
		}
		if err := rest.BeforeUpdate(us, ctx, obj, old); err != nil {
			return fail(err)
		}
	default:
		return fail(fmt.Errorf("unsupported create of subresource %q", r.Subresource))
	}
	out.Accepted = true
	if r.WantObject {
		if out.Object, err = encode(obj, gvk.GroupVersion()); err != nil {
			return fail(err)
		}
	}
	return out
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 64<<20)
	enc := json.NewEncoder(os.Stdout)
	for in.Scan() {
		line := bytes.TrimPrefix(in.Bytes(), []byte("\xef\xbb\xbf"))
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r request
		if err := json.Unmarshal(line, &r); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := enc.Encode(check(r)); err != nil {
			os.Exit(2)
		}
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
