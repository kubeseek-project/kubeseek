package checks

import (
	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/contracts/workload"
)

// The Pod Security Standards judges. The rules follow the PSS page
// (kubernetes.io/docs/concepts/security/pod-security-standards) and, where
// the page and the admission controller differ, what the built-in Pod
// Security Admission of the cluster version enforces (principle 2):
//
//   - restricted volume types allow image volumes (PSA does; the page
//     table does not list them)
//   - host ports allow only 0 (the page's "known list" is not enforced)
//   - from 1.35, procMount (baseline), runAsNonRoot and runAsUser do not
//     apply to Pods with hostUsers false; restricted keeps procMount
//     (pod.proc-mount-restricted). Before 1.35 the relaxation sat behind an
//     alpha feature gate that is off by default.
//   - the host of probes and lifecycle hooks is judged from 1.34
//   - safe sysctls grow with the version (pssSysctls)
//
// Containers are init, regular and ephemeral containers, in that order (the
// admission controller visits all three).
//
// Every input read names its keys literally (get, tally.at, tally.at2) so
// that the input contract test can list them (engine/docs/input-contract.md
// 2.10).

// Reason codes an object or a check can carry.
const (
	reasonNotCollected      = "NOT_COLLECTED"
	reasonWithheld          = "WITHHELD"
	reasonVersion           = "VERSION_UNSUPPORTED"
	reasonTargetsIncomplete = "TARGETS_INCOMPLETE"
	reasonNoObjects         = "NO_OBJECTS"
)

var reasonCodes = []string{reasonNotCollected, reasonWithheld, reasonVersion, reasonTargetsIncomplete, reasonNoObjects}

// reasonRank orders the reasons of unknown fields: an object names the
// first (a missing input outranks an unsupported version).
var reasonRank = map[string]int{reasonNotCollected: 0, reasonWithheld: 1, reasonVersion: 2}

// pssMinMinor..pssMaxMinor is the range the PSS rules are written for (the
// engine's verified Kubernetes families).
const (
	pssMinMinor = 33
	pssMaxMinor = 37
)

// podView is one Pod, or the Pod template of a workload without Pods, as
// the judges read it.
type podView struct {
	env *env
	// res is the Pod, or the workload of a template
	res        *observation.Resource
	spec       map[string]any
	containers []containerView
	// mirror: the API copy of a static Pod (no service account applies)
	mirror bool
	// posture: the snapshot's collector keeps the posture-only fields, so
	// their absence is a confirmed absence
	posture bool
	// minor is the PSS version (1.minor), 0 when unknown or unsupported
	minor int
	// blocked names the part of the Pod that was not read (no spec, or a
	// withheld spec or container list): every check is unknown
	blocked      string
	blockedState string
}

type containerView struct {
	name string
	m    map[string]any
	// list is the spec field that holds the container
	list string
}

// judgement is the result of one check on one Pod or object.
type judgement struct {
	result   string
	reason   string
	evidence []ch.Evidence
	skip     bool // true when a custom check's match filter excludes this object
}

type judge func(p *podView) judgement

// judges are the check functions by catalog id.
var judges = map[string]judge{
	"pod.windows-hostprocess":      judgeHostProcess,
	"pod.host-namespaces":          judgeHostNamespaces,
	"pod.privileged":               judgePrivileged,
	"pod.capabilities-added":       judgeCapabilitiesBaseline,
	"pod.hostpath-volume":          judgeHostPath,
	"pod.host-ports":               judgeHostPorts,
	"pod.apparmor-unconfined":      judgeAppArmor,
	"pod.selinux":                  judgeSELinux,
	"pod.proc-mount":               judgeProcMountBaseline,
	"pod.seccomp-unconfined":       judgeSeccompBaseline,
	"pod.unsafe-sysctls":           judgeSysctls,
	"pod.host-probes":              judgeHostProbes,
	"pod.volume-types":             judgeVolumeTypes,
	"pod.privilege-escalation":     judgePrivilegeEscalation,
	"pod.run-as-non-root":          judgeRunAsNonRoot,
	"pod.run-as-root-user":         judgeRunAsUser,
	"pod.seccomp-required":         judgeSeccompRestricted,
	"pod.capabilities-not-dropped": judgeCapabilitiesRestricted,
	"pod.proc-mount-restricted":    judgeProcMountRestricted,
}

// containerLists are the Pod spec fields that hold containers.
var containerLists = []string{"initContainers", "containers", "ephemeralContainers"}

func newPodView(r *observation.Resource, e *env) *podView {
	p := &podView{env: e, res: r, posture: e.posture, minor: e.minor}
	spec := get(r.Properties, "spec")
	if withheld(spec) {
		p.blocked, p.blockedState = "spec", ch.Withheld
		return p
	}
	p.spec, _ = spec.(map[string]any)
	p.readContainers("spec")
	return p
}

// newTemplateView reads the Pod template of a workload.
func newTemplateView(w *observation.Resource, e *env) *podView {
	p := &podView{env: e, res: w, posture: e.posture, minor: e.minor}
	t := workload.PodTemplate(w.Properties)
	spec := get(t, "spec")
	if withheld(t) || withheld(spec) {
		p.blocked, p.blockedState = "template.spec", ch.Withheld
		return p
	}
	p.spec, _ = spec.(map[string]any)
	p.readContainers("template.spec")
	return p
}

// readContainers takes the containers of the spec; field names the spec.
func (p *podView) readContainers(field string) {
	if p.spec == nil {
		p.blocked, p.blockedState = field, ch.NotCollected
		return
	}
	for _, key := range containerLists {
		list := get(p.spec, key)
		if withheld(list) {
			p.blocked, p.blockedState = field+"."+key, ch.Withheld
			return
		}
		items, _ := list.([]any)
		for _, c := range items {
			m, _ := c.(map[string]any)
			if m == nil || withheld(m) {
				p.blocked, p.blockedState = field+"."+key, ch.Withheld
				return
			}
			name, _ := get(m, "name").(string)
			p.containers = append(p.containers, containerView{name: name, m: m, list: key})
		}
	}
}

// ---- reading helpers ----------------------------------------------------------

func get(v any, path ...string) any {
	for _, k := range path {
		m, _ := v.(map[string]any)
		if m == nil {
			return nil
		}
		v = m[k]
	}
	return v
}

// withheld reports a value the collector marked as withheld or as partly
// observed: an absent child of it is not a confirmed absence.
func withheld(v any) bool {
	m, _ := v.(map[string]any)
	return m != nil && (m["$kubeseek_unknown"] == true || m["$kubeseek_partial"] == true)
}

// tally collects the failures and unknowns of one judgement.
type tally struct {
	fail    []ch.Evidence
	unknown []ch.Evidence
	reason  string
}

// at reads parent[key]; field names the value. A withheld value is
// recorded and reads as nil (so does any child of it).
func (t *tally) at(container, field string, parent any, key string) any {
	v := get(parent, key)
	if withheld(v) {
		t.withheldAt(container, field)
		return nil
	}
	return v
}

// at2 reads parent[k1][k2]; prefix names parent.
func (t *tally) at2(container, prefix string, parent any, k1, k2 string) any {
	return t.at(container, join(join(prefix, k1), k2), t.at(container, join(prefix, k1), parent, k1), k2)
}

func join(prefix, k string) string {
	if prefix == "" {
		return k
	}
	return prefix + "." + k
}

func strp(s string) *string { return &s }

func (t *tally) failed(container, field string, observed any) {
	t.fail = append(t.fail, ev(container, field, observed, ch.Observed))
}

// missing is a failure because a required field is absent.
func (t *tally) missing(container, field string) {
	t.fail = append(t.fail, ev(container, field, nil, ch.Absent))
}

func (t *tally) unknownAs(e ch.Evidence, reason string) {
	t.unknown = append(t.unknown, e)
	if t.reason == "" || reasonRank[reason] < reasonRank[t.reason] {
		t.reason = reason
	}
}

func (t *tally) withheldAt(container, field string) {
	t.unknownAs(ev(container, field, nil, ch.Withheld), reasonWithheld)
}

func (t *tally) notCollected(container, field string) {
	t.unknownAs(ev(container, field, nil, ch.NotCollected), reasonNotCollected)
}

// versionUnknown: the value decides the result only in some versions and
// the cluster version is unknown or outside the PSS range.
func (t *tally) versionUnknown(container, field string, observed any) {
	t.unknownAs(ev(container, field, observed, ch.Observed), reasonVersion)
}

func (t *tally) done() judgement {
	switch {
	case len(t.fail) > 0:
		// the evidence of a failure is the failing fields only
		return judgement{result: ch.Fail, evidence: t.fail}
	case len(t.unknown) > 0:
		return judgement{result: ch.Unknown, reason: t.reason, evidence: t.unknown}
	}
	return judgement{result: ch.Pass, evidence: []ch.Evidence{}}
}

func ev(container, field string, observed any, state string) ch.Evidence {
	e := ch.Evidence{Field: field, Observed: observed, ValueState: state}
	if container != "" {
		e.Container = strp(container)
	}
	if state != ch.Observed {
		e.Observed = nil
	}
	return e
}

// podSecurityContext reads the Pod security context (nil when absent or
// withheld; withheld is recorded).
func (p *podView) podSecurityContext(t *tally) map[string]any {
	sc, _ := t.at("", "spec.securityContext", p.spec, "securityContext").(map[string]any)
	return sc
}

// securityContexts visits the Pod security context (container "") when
// podLevel, then each container's, with the field prefix of each. A
// withheld context is recorded and skipped; an absent one is visited as nil.
func (p *podView) securityContexts(t *tally, podLevel bool, visit func(container, prefix string, sc map[string]any)) {
	if podLevel {
		if sc := get(p.spec, "securityContext"); withheld(sc) {
			t.withheldAt("", "spec.securityContext")
		} else {
			m, _ := sc.(map[string]any)
			visit("", "spec.securityContext", m)
		}
	}
	for _, c := range p.containers {
		if sc := get(c.m, "securityContext"); withheld(sc) {
			t.withheldAt(c.name, "securityContext")
		} else {
			m, _ := sc.(map[string]any)
			visit(c.name, "securityContext", m)
		}
	}
}

// userNamespace reports a Pod with hostUsers false, and whether hostUsers
// was read.
func (p *podView) userNamespace() (userns, known bool) {
	v := get(p.spec, "hostUsers")
	if withheld(v) {
		return false, false
	}
	return v == false, true
}

// userNamespaceRelaxable: the version may relax a control for Pods with
// hostUsers false (1.35 and later, or a version the engine cannot tell).
func (p *podView) userNamespaceRelaxable() bool { return p.minor == 0 || p.minor >= 35 }

// windows reports a Pod with spec.os.name windows, and whether that is
// known (the field is collected only with the posture fields).
func (p *podView) windows() (win, known bool) {
	os := get(p.spec, "os")
	name := get(os, "name")
	if withheld(os) || withheld(name) {
		return false, false
	}
	if s, ok := name.(string); ok {
		return s == "windows", true
	}
	return false, p.posture
}

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// ---- baseline -----------------------------------------------------------------

func judgeHostProcess(p *podView) judgement {
	var t tally
	p.securityContexts(&t, true, func(c, prefix string, sc map[string]any) {
		if v := t.at2(c, prefix, sc, "windowsOptions", "hostProcess"); v == true {
			t.failed(c, prefix+".windowsOptions.hostProcess", v)
		}
	})
	return t.done()
}

// hostNamespaces are the Pod fields that share a node namespace.
var hostNamespaces = []string{"hostNetwork", "hostPID", "hostIPC"}

func judgeHostNamespaces(p *podView) judgement {
	var t tally
	for _, f := range hostNamespaces {
		if v := t.at("", "spec."+f, p.spec, f); v == true {
			t.failed("", "spec."+f, v)
		}
	}
	return t.done()
}

func judgePrivileged(p *podView) judgement {
	var t tally
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		if v := t.at(c, prefix+".privileged", sc, "privileged"); v == true {
			t.failed(c, prefix+".privileged", v)
		}
	})
	return t.done()
}

// baselineCapabilities is the PSS baseline list of capabilities a
// container may add.
var baselineCapabilities = set("AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
	"NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT")

func judgeCapabilitiesBaseline(p *podView) judgement {
	var t tally
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		add, _ := t.at2(c, prefix, sc, "capabilities", "add").([]any)
		for _, a := range add {
			if s, _ := a.(string); !baselineCapabilities[s] {
				t.failed(c, prefix+".capabilities.add", a)
			}
		}
	})
	return t.done()
}

// volumes returns the Pod volumes; a withheld volume list is recorded.
func (p *podView) volumes(t *tally) []map[string]any {
	list, _ := t.at("", "spec.volumes", p.spec, "volumes").([]any)
	var out []map[string]any
	for _, v := range list {
		if m, _ := v.(map[string]any); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func volumeField(v map[string]any) string {
	name, _ := get(v, "name").(string)
	return "spec.volumes[" + name + "]"
}

func judgeHostPath(p *podView) judgement {
	var t tally
	for _, v := range p.volumes(&t) {
		if withheld(v) {
			t.withheldAt("", volumeField(v))
			continue
		}
		if hp := get(v, "hostPath"); hp != nil {
			t.failed("", volumeField(v)+".hostPath", get(hp, "path"))
		}
	}
	return t.done()
}

func judgeHostPorts(p *podView) judgement {
	var t tally
	for _, c := range p.containers {
		ports, _ := t.at(c.name, "ports", c.m, "ports").([]any)
		for _, port := range ports {
			m, _ := port.(map[string]any)
			hp, present := m["hostPort"]
			n, isInt := wire.AsInt64(hp)
			switch {
			case withheld(m) || withheld(hp):
				t.withheldAt(c.name, "ports.hostPort")
			case isInt && n != 0:
				t.failed(c.name, "ports.hostPort", hp)
			case !present && !p.posture:
				t.notCollected(c.name, "ports.hostPort")
			}
		}
	}
	return t.done()
}

func judgeAppArmor(p *podView) judgement {
	var t tally
	p.securityContexts(&t, true, func(c, prefix string, sc map[string]any) {
		if v, ok := t.at2(c, prefix, sc, "appArmorProfile", "type").(string); ok && v != "RuntimeDefault" && v != "Localhost" {
			t.failed(c, prefix+".appArmorProfile.type", v)
		}
	})
	return t.done()
}

// seLinuxTypes are the SELinux types PSS baseline allows (container_engine_t
// since 1.31, before the engine's range).
var seLinuxTypes = set("", "container_t", "container_init_t", "container_kvm_t", "container_engine_t")

// seLinuxIdentity are the SELinux options PSS baseline forbids setting.
var seLinuxIdentity = []string{"user", "role"}

func judgeSELinux(p *podView) judgement {
	var t tally
	p.securityContexts(&t, true, func(c, prefix string, sc map[string]any) {
		if v, ok := t.at2(c, prefix, sc, "seLinuxOptions", "type").(string); ok && !seLinuxTypes[v] {
			t.failed(c, prefix+".seLinuxOptions.type", v)
		}
		for _, f := range seLinuxIdentity {
			if v, ok := t.at2(c, prefix, sc, "seLinuxOptions", f).(string); ok && v != "" {
				t.failed(c, prefix+".seLinuxOptions."+f, v)
			}
		}
	})
	return t.done()
}

// procMounts calls bad for each container whose procMount is not Default.
func procMounts(p *podView, t *tally, bad func(c, field string, v any)) {
	p.securityContexts(t, false, func(c, prefix string, sc map[string]any) {
		if v, ok := t.at(c, prefix+".procMount", sc, "procMount").(string); ok && v != "Default" {
			bad(c, prefix+".procMount", v)
		}
	})
}

func judgeProcMountBaseline(p *podView) judgement {
	var t tally
	userns, known := p.userNamespace()
	hostUsersNoted := false
	procMounts(p, &t, func(c, field string, v any) {
		switch {
		case !p.userNamespaceRelaxable() || (known && !userns):
			t.failed(c, field, v)
		case !known:
			// the failure stands unless hostUsers is false
			t.unknownAs(ev(c, field, v, ch.Observed), reasonWithheld)
			if !hostUsersNoted {
				t.withheldAt("", "spec.hostUsers")
				hostUsersNoted = true
			}
		case p.minor >= 35:
			// allowed for user-namespaced Pods from 1.35
		default:
			t.versionUnknown(c, field, v)
		}
	})
	return t.done()
}

func judgeProcMountRestricted(p *podView) judgement {
	var t tally
	procMounts(p, &t, t.failed)
	return t.done()
}

func judgeSeccompBaseline(p *podView) judgement {
	var t tally
	p.securityContexts(&t, true, func(c, prefix string, sc map[string]any) {
		if v, ok := t.at2(c, prefix, sc, "seccompProfile", "type").(string); ok && v == "Unconfined" {
			t.failed(c, prefix+".seccompProfile.type", v)
		}
	})
	return t.done()
}

// pssSysctls returns the safe sysctls of PSS baseline at version 1.minor
// (0: only the names safe at every version).
func pssSysctls(minor int) map[string]bool {
	s := set("kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
		"net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range")
	if minor == 0 {
		return s
	}
	// added in 1.27, 1.29 and 1.32: before the engine's range
	for _, n := range []string{"net.ipv4.ip_local_reserved_ports",
		"net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes",
		"net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"} {
		s[n] = true
	}
	if minor >= 37 {
		s["net.ipv4.tcp_slow_start_after_idle"], s["net.ipv4.tcp_notsent_lowat"] = true, true
	}
	return s
}

func judgeSysctls(p *podView) judgement {
	var t tally
	safe := pssSysctls(p.minor)
	list, _ := t.at("", "spec.securityContext.sysctls", p.podSecurityContext(&t), "sysctls").([]any)
	for _, s := range list {
		name := get(s, "name")
		n, _ := name.(string)
		switch {
		case withheld(s) || withheld(name):
			t.withheldAt("", "spec.securityContext.sysctls.name")
		case safe[n]:
		case p.minor == 0:
			t.versionUnknown("", "spec.securityContext.sysctls.name", n)
		default:
			t.failed("", "spec.securityContext.sysctls.name", n)
		}
	}
	return t.done()
}

// Probes, lifecycle hooks and the handlers whose host PSS baseline forbids
// from 1.34.
var (
	probeKinds     = []string{"livenessProbe", "readinessProbe", "startupProbe"}
	lifecycleHooks = []string{"postStart", "preStop"}
	hostHandlers   = []string{"httpGet", "tcpSocket"}
)

func judgeHostProbes(p *podView) judgement {
	var t tally
	if p.minor != 0 && p.minor < 34 {
		return t.done() // not part of PSS before 1.34
	}
	for _, c := range p.containers {
		if !p.posture {
			// older snapshots drop probes and hooks entirely
			t.notCollected(c.name, "{livenessProbe,readinessProbe,startupProbe,lifecycle}")
			continue
		}
		judgeHost := func(field string, host any) {
			s, _ := host.(string)
			switch {
			case s == "":
			case p.minor == 0:
				t.versionUnknown(c.name, field, s)
			default:
				t.failed(c.name, field, s)
			}
		}
		for _, probe := range probeKinds {
			for _, h := range hostHandlers {
				field := probe + "." + h + ".host"
				judgeHost(field, t.at(c.name, field, t.at2(c.name, "", c.m, probe, h), "host"))
			}
		}
		lc := t.at(c.name, "lifecycle", c.m, "lifecycle")
		for _, hook := range lifecycleHooks {
			for _, h := range hostHandlers {
				field := "lifecycle." + hook + "." + h + ".host"
				judgeHost(field, t.at(c.name, field, t.at2(c.name, "lifecycle", lc, hook, h), "host"))
			}
		}
	}
	return t.done()
}

// ---- restricted ---------------------------------------------------------------

// volumeSources are the volume source fields of a Kubernetes Volume. A
// volume with none of them has a type this engine does not know or a
// collector did not keep.
var volumeSources = []string{
	"awsElasticBlockStore", "azureDisk", "azureFile", "cephfs", "cinder", "configMap", "csi", "downwardAPI",
	"emptyDir", "ephemeral", "fc", "flexVolume", "flocker", "gcePersistentDisk", "gitRepo", "glusterfs",
	"hostPath", "image", "iscsi", "nfs", "persistentVolumeClaim", "photonPersistentDisk", "portworxVolume",
	"projected", "quobyte", "rbd", "scaleIO", "secret", "storageos", "vsphereVolume",
}

// restrictedVolumes are the volume types PSS restricted allows (image as
// the admission controller does).
var restrictedVolumes = set("configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret")

func judgeVolumeTypes(p *podView) judgement {
	var t tally
	for _, v := range p.volumes(&t) {
		if withheld(v) {
			t.withheldAt("", volumeField(v))
			continue
		}
		var types []string
		for _, typ := range volumeSources {
			if _, ok := v[typ]; ok {
				types = append(types, typ)
			}
		}
		if len(types) == 0 {
			// no known type key: an older snapshot, or a type the collector
			// does not keep
			t.notCollected("", volumeField(v))
			continue
		}
		for _, typ := range types {
			if !restrictedVolumes[typ] {
				t.failed("", volumeField(v), typ)
			}
		}
	}
	return t.done()
}

// linuxOnly applies a restricted control that does not bind Windows Pods
// (spec.os.name windows).
func linuxOnly(p *podView, t *tally) judgement {
	j := t.done()
	if j.result != ch.Fail {
		return j
	}
	win, known := p.windows()
	switch {
	case win:
		return judgement{result: ch.Pass, evidence: []ch.Evidence{}}
	case !known:
		state, reason := ch.NotCollected, reasonNotCollected
		if os := get(p.spec, "os"); withheld(os) || withheld(get(os, "name")) {
			state, reason = ch.Withheld, reasonWithheld
		}
		return judgement{result: ch.Unknown, reason: reason, evidence: append(j.evidence, ev("", "spec.os.name", nil, state))}
	}
	return j
}

func judgePrivilegeEscalation(p *podView) judgement {
	var t tally
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		raw := get(sc, "allowPrivilegeEscalation")
		v, ok := t.at(c, prefix+".allowPrivilegeEscalation", sc, "allowPrivilegeEscalation").(bool)
		switch {
		case ok && v:
			t.failed(c, prefix+".allowPrivilegeEscalation", v)
		case !ok && raw == nil:
			t.missing(c, prefix+".allowPrivilegeEscalation")
		}
	})
	return linuxOnly(p, &t)
}

// userNamespaceRelaxed applies a restricted control that, from 1.35, does
// not bind Pods with hostUsers false.
func userNamespaceRelaxed(p *podView, t *tally) judgement {
	j := t.done()
	if j.result != ch.Fail || !p.userNamespaceRelaxable() {
		return j
	}
	userns, known := p.userNamespace()
	switch {
	case !known:
		return judgement{result: ch.Unknown, reason: reasonWithheld, evidence: append(j.evidence, ev("", "spec.hostUsers", nil, ch.Withheld))}
	case !userns:
		return j
	case p.minor >= 35:
		return judgement{result: ch.Pass, evidence: []ch.Evidence{}}
	}
	return judgement{result: ch.Unknown, reason: reasonVersion, evidence: j.evidence}
}

func judgeRunAsNonRoot(p *podView) judgement {
	var t tally
	podNonRoot := false
	if v, ok := t.at("", "spec.securityContext.runAsNonRoot", p.podSecurityContext(&t), "runAsNonRoot").(bool); ok {
		if v {
			podNonRoot = true
		} else {
			t.failed("", "spec.securityContext.runAsNonRoot", v)
		}
	}
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		raw := get(sc, "runAsNonRoot")
		v, ok := t.at(c, prefix+".runAsNonRoot", sc, "runAsNonRoot").(bool)
		switch {
		case ok && !v:
			t.failed(c, prefix+".runAsNonRoot", v)
		case !ok && raw == nil && !podNonRoot:
			t.missing(c, prefix+".runAsNonRoot")
		}
	})
	return userNamespaceRelaxed(p, &t)
}

func judgeRunAsUser(p *podView) judgement {
	var t tally
	p.securityContexts(&t, true, func(c, prefix string, sc map[string]any) {
		v := t.at(c, prefix+".runAsUser", sc, "runAsUser")
		if n, ok := wire.AsInt64(v); ok && n == 0 {
			t.failed(c, prefix+".runAsUser", v)
		}
	})
	return userNamespaceRelaxed(p, &t)
}

func allowedSeccomp(v string) bool { return v == "RuntimeDefault" || v == "Localhost" }

func judgeSeccompRestricted(p *podView) judgement {
	var t tally
	podSet := false
	if v, ok := t.at2("", "spec.securityContext", p.podSecurityContext(&t), "seccompProfile", "type").(string); ok {
		podSet = true
		if !allowedSeccomp(v) {
			t.failed("", "spec.securityContext.seccompProfile.type", v)
		}
	}
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		before := len(t.unknown)
		v, ok := t.at2(c, prefix, sc, "seccompProfile", "type").(string)
		switch {
		case ok && !allowedSeccomp(v):
			t.failed(c, prefix+".seccompProfile.type", v)
		case !ok && !podSet && len(t.unknown) == before:
			t.missing(c, prefix+".seccompProfile.type")
		}
	})
	return linuxOnly(p, &t)
}

func judgeCapabilitiesRestricted(p *podView) judgement {
	var t tally
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		before := len(t.unknown)
		caps := t.at(c, prefix+".capabilities", sc, "capabilities")
		drop := t.at(c, prefix+".capabilities.drop", caps, "drop")
		if len(t.unknown) > before {
			return
		}
		dropped := false
		list, _ := drop.([]any)
		for _, d := range list {
			if d == "ALL" {
				dropped = true
			}
		}
		switch {
		case dropped:
		case drop == nil:
			t.missing(c, prefix+".capabilities.drop")
		default:
			t.failed(c, prefix+".capabilities.drop", drop)
		}
		add, _ := t.at(c, prefix+".capabilities.add", caps, "add").([]any)
		for _, a := range add {
			if a != "NET_BIND_SERVICE" {
				t.failed(c, prefix+".capabilities.add", a)
			}
		}
	})
	return linuxOnly(p, &t)
}
