package operators

// CategoryAttacker is the category of an assumption that stands for what
// the attacker brings rather than for the cluster: a receiver it runs
// outside the cluster, field values it picks for a body it writes.
const CategoryAttacker = "ATTACKER"

// AttackerReceiver is the assumption that an attacker-controlled receiver
// outside the cluster takes the exported bytes.
const AttackerReceiver = "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"

// engineAssumptions are the categories of the assumptions the engine itself
// records that the model plan does not declare: the PodSecurity defaults
// (the GENERAL model reads an uncollected configuration as the built-in
// default; only the VULNERABLE model assumes an exemption) and the
// attacker's own capabilities.
var engineAssumptions = map[string]string{
	PSAConfigurationDefault:    "GENERAL",
	PSAExemption:               "VULNERABLE",
	EKSAuthorizerChainDefault:  "GENERAL",
	EKSAwsAuthHonored:          "GENERAL",
	EKSAnonymousHealthOnly:     "GENERAL",
	EKSAdmissionPluginsDefault: "GENERAL",
	AttackerReceiver:           CategoryAttacker,
	AttackerSpecAdmissible:     CategoryAttacker,
}

// EngineAssumptionCategory is the category of an assumption the engine
// defines outside the model plan (false for any other).
func EngineAssumptionCategory(name string) (string, bool) {
	c, ok := engineAssumptions[name]
	return c, ok
}
