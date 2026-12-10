package ingest

// Component option capture (supplement field scenarioCapturedComponentOptions,
// profile component-public-options-v1): the public flags of a control plane
// component the engine reads, normalized by kind, each PRESENT or
// ABSENT_IN_API (the flag is not on the command line: the component default
// applies, inferred by the engine).

// Component names.
const (
	APIServer         = "kube-apiserver"
	ControllerManager = "kube-controller-manager"
	Scheduler         = "kube-scheduler"
)

// publicOptions are the captured flags per component and their kinds.
var publicOptions = map[string]map[string]flagKind{
	APIServer: {
		"admission-control":                      kList,
		"admission-control-config-file":          kString,
		"allow-privileged":                       kBool,
		"anonymous-auth":                         kBool,
		"api-audiences":                          kList,
		"authorization-config":                   kString,
		"authorization-mode":                     kList,
		"bind-address":                           kString,
		"client-ca-file":                         kString,
		"default-not-ready-toleration-seconds":   kInt,
		"default-unreachable-toleration-seconds": kInt,
		"disable-admission-plugins":              kList,
		"enable-admission-plugins":               kList,
		"feature-gates":                          kMap,
		"runtime-config":                         kList,
		"secure-port":                            kInt,
		"service-account-issuer":                 kArray,
	},
	ControllerManager: {
		"cluster-signing-cert-file":                       kString,
		"cluster-signing-kube-apiserver-client-cert-file": kString,
		"controllers":                      kList,
		"feature-gates":                    kMap,
		"leader-elect":                     kBool,
		"service-account-private-key-file": kString,
		"use-service-account-credentials":  kBool,
	},
	Scheduler: {
		"feature-gates": kMap,
		"leader-elect":  kBool,
	},
}

// boolFlags are the flags (of any component) that take no separate value.
var boolFlags = map[string]bool{
	"allow-privileged": true, "anonymous-auth": true, "leader-elect": true, "use-service-account-credentials": true,
	"enable-debugging-handlers": true, "authentication-token-webhook": true, "profiling": true,
	"enable-bootstrap-token-auth": true, "enable-aggregator-routing": true, "rotate-certificates": true,
	"enable-server": true, "fail-swap-on": true, "make-iptables-util-chains": true, "protect-kernel-defaults": true,
	"cgroups-per-qos": true, "allow-metric-labels-manifest": true, "logtostderr": true, "alsologtostderr": true,
}

// ComponentOptions builds the captured options field value of one component
// from its argument vector (without the executable). source is where the
// arguments were read: MIRROR_POD_SPEC (the static Pod's container command)
// or PROCESS_CMDLINE (the running process).
func ComponentOptions(component, container string, args []string, source string) map[string]any {
	flags, other := ParseFlags(args, boolFlags)
	tracked := publicOptions[component]
	options, states := map[string]any{}, map[string]any{}
	for _, name := range sortedKeys(tracked) {
		if name == "authorization-config" {
			continue // a reference, reported below
		}
		f := flags[name]
		if f == nil {
			states[name] = "ABSENT_IN_API"
			continue
		}
		v, ok := normalize(tracked[name], f)
		if !ok {
			states[name] = "NOT_OBSERVED"
			continue
		}
		options[name], states[name] = v, "PRESENT"
	}
	for name := range flags {
		if _, ok := tracked[name]; !ok && name != "authentication-config" && name != "config" {
			other = true
		}
	}
	ref := func(flag string) string {
		if flags[flag] != nil {
			return "PRESENT"
		}
		return "ABSENT_IN_API"
	}
	v := map[string]any{
		"profile":                              "component-public-options-v1",
		"flag_parser_contract":                 "kubernetes-pflag-normalized-static-v2",
		"component":                            component,
		"container":                            container,
		"options":                              options,
		"option_states":                        states,
		"other_arguments_present":              other,
		"configuration_file_reference_present": flags["config"] != nil,
		"defaults_inferred":                    false,
		"runtime_effective_configuration_inferred": false,
		"source": source,
	}
	if component == APIServer {
		v["authentication_config_reference_state"] = ref("authentication-config")
		v["authorization_config_reference_state"] = ref("authorization-config")
	}
	return v
}

// ComponentOptionsField wraps the value as a PRESENT supplement field bound
// to the component's Pod.
func ComponentOptionsField(value map[string]any) map[string]any {
	return map[string]any{"state": "PRESENT", "value": value}
}
