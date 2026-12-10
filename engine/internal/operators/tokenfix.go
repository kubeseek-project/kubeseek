package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Fix points, TOKEN_EXPOSURE: an
// identity a witness starts from is the ServiceAccount token the
// ServiceAccount admission plugin mounted into a Pod. With automount off the
// Pod gets no token, so the identity is not usable from it. Either change
// works on its own, so each is an enabler of the result:
//
//   - the Pod template owner's spec.automountServiceAccountToken: false
//     (the Pod field wins over the ServiceAccount's);
//   - the ServiceAccount's automountServiceAccountToken: false, only while
//     the Pod spec does not set the field (true there would keep it).
//
// Only the admission plugin's own volume counts. A projected
// serviceAccountToken volume the Pod declares itself stays with automount
// off; a token Secret volume is another evidence; a mirror Pod never gets a
// token. When the Pod holds such a token besides the automounted one, no
// enabler is made: turning automount off would leave a token.

// automountVolumePrefix is the name the ServiceAccount admission plugin
// gives the token volume it adds (kube-api-access-<random>).
const automountVolumePrefix = "kube-api-access-"

// tokenExposureEnablers are the TOKEN_EXPOSURE enablers of a usable
// identity, nil when its token is not an automounted one.
func tokenExposureEnablers(env Env, auth map[string]any) *evaluate.Enablers {
	if str(auth["kind"]) != "SERVICEACCOUNT_TOKEN" || str(auth["evidence"]) != "projected_serviceaccount_token_volume" ||
		auth["obtained"] == true {
		return nil
	}
	switch str(auth["state"]) {
	case "OBSERVED", "STANDARD":
	default:
		return nil
	}
	pref := refOf(auth["source_pod_ref"])
	if pref == nil {
		return nil
	}
	// decided once per Pod: identity.usable runs in every state of a path
	oc := ctxOf(env)
	ns, name := str(pref["namespace"]), str(pref["name"])
	return internEnablers(oc, "TOKEN_EXPOSURE\x00"+ns+"\x00"+name, func() *evaluate.Enablers {
		return podTokenEnablers(oc, ns, name)
	})
}

// podTokenEnablers are the TOKEN_EXPOSURE enablers of the automounted token
// of a Pod (nil when it has none).
func podTokenEnablers(oc *observation.Context, ns, name string) *evaluate.Enablers {
	ix := facts.IndexOf(oc)
	pod := ix.Find("Pod", ns, name)
	if pod == nil || facts.IsMirrorPod(pod) {
		return nil
	}
	spec := facts.PodSpec(pod)
	volume, ok := automountedTokenVolume(spec)
	if !ok {
		return nil
	}
	saName, ok := facts.PodServiceAccount(pod)
	if !ok {
		return nil
	}
	podValue, podSet := spec["automountServiceAccountToken"].(bool)
	if podSet && !podValue {
		return nil // the volume is not the plugin's: it adds none with automount off
	}
	sa := ix.Find("ServiceAccount", pod.Ref.Namespace, saName)
	saRef := map[string]any{"cluster_id": pod.Ref.ClusterID, "apiVersion": "v1", "kind": "ServiceAccount",
		"namespace": pod.Ref.Namespace, "name": saName, "uid": ""}
	var saValue any
	if sa != nil {
		saRef = sa.Ref.Wire()
		if b, ok := get(sa.Properties, "automountServiceAccountToken").(bool); ok {
			saValue = b
			if !b && !podSet {
				return nil // automount is off: the volume is not the plugin's
			}
		}
	}
	governed := "default"
	var podField any
	switch {
	case podSet:
		governed, podField = "pod_spec", podValue
	case saValue != nil:
		governed = "service_account"
	}
	owner, node := workloadOwner(oc, pod)
	if node != "" {
		return nil
	}
	request := "token of Pod " + pod.Ref.Namespace + "/" + pod.Ref.Name + " (volume " + volume + ")"
	detail := func() map[string]any {
		return map[string]any{"pod": pod.Ref.Wire(), "service_account": saRef, "volume": volume, "governed_by": governed,
			"pod_spec_value": podField, "service_account_value": saValue}
	}
	ownerKey := "TOKEN_EXPOSURE|" + refKeyOf(owner)
	list := []*evaluate.Enabler{{Kind: "TOKEN_EXPOSURE", Key: ownerKey, Objects: []map[string]any{owner},
		Detail: detail(), Request: request, Fix: "disable_automount"}}
	if !podSet {
		saKey := "TOKEN_EXPOSURE|" + refKeyOf(saRef)
		list = append(list, &evaluate.Enabler{Kind: "TOKEN_EXPOSURE", Key: saKey, Objects: []map[string]any{saRef},
			Detail: detail(), Request: request, Fix: "disable_automount"})
	}
	return &evaluate.Enablers{List: list}
}

// automountedTokenVolume names the token volume the admission plugin added,
// false when there is none or the Pod also declares a projected token of its
// own (that one stays with automount off).
func automountedTokenVolume(spec map[string]any) (string, bool) {
	var auto string
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		hasToken := false
		for _, s := range asList(get(vm, "projected", "sources")) {
			if mapOf(s)["serviceAccountToken"] != nil {
				hasToken = true
			}
		}
		if !hasToken {
			continue
		}
		name := str(vm["name"])
		if !strings.HasPrefix(name, automountVolumePrefix) || auto != "" {
			return "", false
		}
		auto = name
	}
	return auto, auto != ""
}
