package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("credential.provided", credentialProvided)
	Register("credential.readable", credentialReadable)
	Register("credential.valid_for", credentialValidFor)
	Register("authn.accepted", authnAccepted)
}

func credState(cred map[string]any) string {
	auth, _ := cred["authentication"].(map[string]any)
	return str(auth["state"])
}

func undecidedState(cred map[string]any, what string) *evaluate.Result {
	switch credState(cred) {
	case "OBSERVED", "STANDARD":
		return nil
	case "UNRESOLVED":
		return evaluate.Unresolved(evaluate.StatusInputMissing, what+"_token_mount_unresolved", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, what+"_credential_state_unknown", nil)
}

// credentialProvided: the credential is mounted into the execution.
func credentialProvided(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	exec, _ := args["execution"].(map[string]any)
	if cred == nil || exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "credential_or_execution_argument_invalid", nil)
	}
	if ref := refOf(cred); ref != nil && str(ref["kind"]) == "HostFile" {
		return hostFileProvided(env, cred, exec)
	}
	loc, _ := cred["location"].(map[string]any)
	if !SameRefLoose(refOf(loc["execution_ref"]), refOf(exec)) && !SameRefLoose(refOf(loc["execution_ref"]), refOf(exec["pod_ref"])) {
		return evaluate.Decided(false, "credential_not_in_execution", nil)
	}
	if r := undecidedState(cred, "provided"); r != nil {
		return r
	}
	return evaluate.Decided(true, "credential_provided", map[string]any{"path": loc["path"]})
}

// credentialReadable: code in the execution can read the token file. The
// projected token file is created with mode 0644 (defaultMode 420) unless
// the pod sets another mode on the projected volume.
func credentialReadable(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	exec, _ := args["execution"].(map[string]any)
	if cred == nil || exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "credential_or_execution_argument_invalid", nil)
	}
	if r := undecidedState(cred, "readable"); r != nil {
		return r
	}
	return evaluate.Decided(true, "token_file_world_readable_default_mode", nil)
}

// serviceAccountAbsent decides whether a ServiceAccount a token names is
// absent from the state the check runs in: observed, or created by a
// request of the hypothetical state (KubeSeek-011 creates the
// ServiceAccount it then issues a token for). nil when it exists.
func serviceAccountAbsent(env Env, args map[string]any, ns, name, reason string) *evaluate.Result {
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	if ix.Find("ServiceAccount", ns, name) != nil {
		return nil
	}
	if st, ok := stateOf(args, "state"); ok && st.Hypothetical {
		r, known := facts.FindInState(&facts.Env{Ctx: oc, Index: ix, State: st},
			map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name})
		switch {
		case r != nil:
			return nil
		case !known:
			return evaluate.Unresolved(evaluate.StatusInputMissing, reason+":state_objects_incomplete", nil)
		}
	}
	return absentObject(ix, "ServiceAccount", reason)
}

// absentObject decides a missing object: F only when the kind's collection
// is complete, otherwise undecided.
func absentObject(ix *facts.Index, kind, reason string) *evaluate.Result {
	if ok, why := ix.CollectionComplete(kind); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, reason+":collection_incomplete:"+why, nil)
	}
	return evaluate.Decided(false, reason, nil)
}

// credentialValidFor: the token authenticates at the target API server:
// it belongs to an observed ServiceAccount and carries the API server's
// default audience.
func credentialValidFor(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	if cred == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "credential_argument_invalid", nil)
	}
	if r := undecidedState(cred, "valid_for"); r != nil {
		return r
	}
	if str(cred["kind"]) == "X509_CLIENT_CERTIFICATE" {
		// issuance already required the signer and the API server's
		// trust in it; the certificate authenticates as its CN/O
		return evaluate.Decided(true, "client_certificate_from_approved_csr", nil)
	}
	sref, _ := cred["subject_ref"].(map[string]any)
	if sref == nil {
		sref, _ = cred["resource_ref"].(map[string]any)
	}
	if str(sref["kind"]) == "ServiceAccount" && str(sref["uid"]) == "" && cred["hypothetical"] != true {
		// absent only when the collection is complete
		if r := serviceAccountAbsent(env, args, str(sref["namespace"]), str(sref["name"]), "serviceaccount_not_observed"); r != nil {
			return r
		}
	}
	// a token without an explicit audience (TokenRequest
	// with empty audiences, the automounted or default projected token, a
	// legacy token Secret) carries the API server's own audiences, so the
	// authenticator accepts it while its ServiceAccount exists; no model is
	// needed. A projected token with only explicit audiences is accepted
	// only if --api-audiences lists one of them, which is not observed.
	auth, _ := cred["authentication"].(map[string]any)
	if str(auth["evidence"]) == "projected_serviceaccount_token_volume" {
		if pref := refOf(auth["source_pod_ref"]); pref != nil {
			if pod := facts.IndexOf(ctxOf(env)).Find("Pod", str(pref["namespace"]), str(pref["name"])); pod != nil {
				if auds, def := projectedTokenAudiences(facts.PodSpec(pod)); !def && len(auds) > 0 {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "token_audience_not_observed",
						map[string]any{"audiences": auds})
				}
			}
		}
	}
	return evaluate.Decided(true, "bound_serviceaccount_token_valid", map[string]any{"basis": "DEFAULT_API_AUDIENCE"})
}

// projectedTokenAudiences lists the explicit audiences of a pod's projected
// ServiceAccount token sources; def reports a source without one (the API
// server's default audiences).
func projectedTokenAudiences(spec map[string]any) (auds []any, def bool) {
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		srcs, _ := get(vm, "projected", "sources").([]any)
		for _, s := range srcs {
			t, ok := mapOf(s)["serviceAccountToken"].(map[string]any)
			if !ok {
				continue
			}
			if a := str(t["audience"]); a != "" {
				auds = append(auds, a)
			} else {
				def = true
			}
		}
	}
	return auds, def
}

// authnAccepted: the API server authenticates the credential as subject.
func authnAccepted(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	if cred == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "credential_argument_invalid", nil)
	}
	if inner, ok := cred["credential"].(map[string]any); ok {
		cred = inner // authentication evidence that wraps an obtained credential
		args = map[string]any{"credential": cred, "subject": args["subject"], "state": args["state"], "target": args["target"]}
	}
	ss, ok2 := SubjectOf(args["subject"])
	if !ok2 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "subject_argument_invalid", nil)
	}
	if _, isEvidence := cred["username"]; !isEvidence {
		// the argument is the subject's own authentication evidence
		subj, _ := args["subject"].(map[string]any)
		withAuth := map[string]any{"authentication": cred, "subject_ref": subj["resource_ref"]}
		if str(cred["kind"]) == "ANONYMOUS" {
			return authnAnonymous(env, map[string]any{"target": args["target"]})
		}
		return credentialValidFor(env, map[string]any{"credential": withAuth, "state": args["state"], "target": args["target"]})
	}
	cs, ok1 := SubjectOf(cred)
	if !ok1 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "credential_argument_invalid", nil)
	}
	if cs.User != ss.User {
		return evaluate.Decided(false, "credential_authenticates_other_subject", nil)
	}
	return credentialValidFor(env, args)
}

// standardHostPaths are the kubeadm default locations of the host file
// purposes the collector records (Kubernetes documentation). They are used
// only when the collector did not record the path and the model approves
// HOST_FILE_EXISTS for the path.
var standardHostPaths = map[string]string{
	"kubelet_kubeconfig":            "/etc/kubernetes/kubelet.conf",
	"kubelet_client_ca":             "/etc/kubernetes/pki/ca.crt",
	"kubelet_config":                "/var/lib/kubelet/config.yaml",
	"kubelet_dropin":                "/usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf",
	"kubelet_service_unit":          "/usr/lib/systemd/system/kubelet.service",
	"apiserver_manifest":            "/etc/kubernetes/manifests/kube-apiserver.yaml",
	"controller_manager_manifest":   "/etc/kubernetes/manifests/kube-controller-manager.yaml",
	"scheduler_manifest":            "/etc/kubernetes/manifests/kube-scheduler.yaml",
	"etcd_manifest":                 "/etc/kubernetes/manifests/etcd.yaml",
	"etcd_data_directory":           "/var/lib/etcd",
	"administrative_kubeconfig":     "/etc/kubernetes/admin.conf",
	"scheduler_kubeconfig":          "/etc/kubernetes/scheduler.conf",
	"controller_manager_kubeconfig": "/etc/kubernetes/controller-manager.conf",
	"kubernetes_pki_tree":           "/etc/kubernetes/pki",
	"kubernetes_pki_certificate":    "/etc/kubernetes/pki/ca.crt",
	"kubernetes_pki_private_key":    "/etc/kubernetes/pki/ca.key",
	"cni_config":                    "/etc/cni/net.d",
}

// hostFileProvided: a hostPath volume mounted into the execution's
// container covers the host file.
func hostFileProvided(env Env, file, exec map[string]any) *evaluate.Result {
	spec, _ := exec["pod_spec"].(map[string]any)
	if spec == nil {
		if p := podOfExec(env, exec); p != nil {
			spec, _ = p.Properties["spec"].(map[string]any)
		}
	}
	if spec == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_spec_not_observed", nil)
	}
	cname := str(get(exec, "container_ref", "name"))
	hostVols := map[string]string{}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			hostVols[str(vm["name"])] = str(hp["path"])
		}
		// a PVC bound to a hostPath PV (pv_hostpath) mounts the PV's path
		if via, ok := exec["host_path_via_pv"].(map[string]any); ok {
			if claim := str(get(vm, "persistentVolumeClaim", "claimName")); claim != "" && claim == str(via["claim"]) {
				hostVols[str(vm["name"])] = str(via["path"])
			}
		}
	}
	// a volumeMount with subPath exposes only <hostPath>/<subPath>;
	// subPathExpr expands environment variables at runtime: undecided
	var mounted, labels []string
	expr := false
	for _, ct := range containersOf(spec) {
		if cname != "" && str(ct["name"]) != cname {
			continue
		}
		for _, m := range asList(ct["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			p, ok := hostVols[str(mm["name"])]
			if !ok {
				continue
			}
			if str(mm["subPathExpr"]) != "" {
				expr = true
				continue
			}
			if sp := str(mm["subPath"]); sp != "" {
				p = strings.TrimSuffix(p, "/") + "/" + strings.TrimPrefix(sp, "/")
			}
			mounted = append(mounted, p)
			labels = append(labels, mountLabel("hostPath", p, str(mm["name"]), mm["readOnly"] == true))
		}
	}
	if len(mounted) == 0 {
		if expr {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "hostpath_subpath_expression_runtime", nil)
		}
		return evaluate.Decided(false, "no_hostpath_mount_in_execution", nil)
	}
	path := str(file["host_path"])
	// a grouped kubelet token row: the first member a mount covers
	if members := facts.TokenFilePaths(file); len(members) > 1 {
	pick:
		for _, member := range members {
			for _, m := range mounted {
				if covers(m, member) {
					path = member
					break pick
				}
			}
		}
	}
	var assumption []string
	if path == "" {
		std := standardHostPaths[str(file["purpose"])]
		if std == "" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "host_file_path_not_collected", nil)
		}
		if r := assumed(env, "HOST_FILE_EXISTS", "x", nil); r == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "host_file_path_not_collected", map[string]any{"mounted": strsAny(mounted)})
		}
		path, assumption = std, []string{"HOST_FILE_EXISTS"}
	}
	// fix points (WORKLOAD_SECURITY): every mount that covers the file;
	// with none of them the file is not provided
	var covering []string
	first := ""
	for i, m := range mounted {
		if covers(m, path) {
			if first == "" {
				first = m
			}
			covering = append(covering, labels[i])
		}
	}
	if first != "" {
		r := evaluate.Decided(true, "hostpath_mount_covers_file", map[string]any{"mount": first, "path": path})
		r.Assumptions = assumption
		if !expr {
			withEnablers(r, workloadEnabler(env, exec, covering, "read host file "+path))
		}
		return r
	}
	d := map[string]any{"path": path, "mounted": strsAny(mounted)}
	if assumption != nil {
		// the path is only the assumed standard location: another layout may
		// put the file under a mount, so an assumption never refutes
		return evaluate.Unresolved(evaluate.StatusInputMissing, "assumed_host_file_path_not_covered", d)
	}
	if expr {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "hostpath_subpath_expression_runtime", d)
	}
	return evaluate.Decided(false, "hostpath_mounts_do_not_cover_file", d)
}

func covers(mount, path string) bool {
	m := strings.TrimSuffix(mount, "/")
	return m == "" || path == m || strings.HasPrefix(path, m+"/")
}

func strsAny(s []string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

func podOfExec(env Env, exec map[string]any) *observation.Resource {
	ref := refOf(exec["pod_ref"])
	if ref == nil {
		ref = refOf(exec)
	}
	if ref == nil {
		return nil
	}
	return facts.IndexOf(ctxOf(env)).Find("Pod", str(ref["namespace"]), str(ref["name"]))
}
