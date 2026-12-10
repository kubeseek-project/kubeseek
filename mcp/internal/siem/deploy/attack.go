package deploy

import "strings"

type tactic struct{ ID, Name, Sentinel string }

var tactics = map[string]tactic{
	"initial-access":       {"TA0001", "Initial Access", "InitialAccess"},
	"execution":            {"TA0002", "Execution", "Execution"},
	"persistence":          {"TA0003", "Persistence", "Persistence"},
	"privilege-escalation": {"TA0004", "Privilege Escalation", "PrivilegeEscalation"},
	"defense-evasion":      {"TA0005", "Defense Evasion", "DefenseEvasion"},
	"credential-access":    {"TA0006", "Credential Access", "CredentialAccess"},
	"discovery":            {"TA0007", "Discovery", "Discovery"},
	"lateral-movement":     {"TA0008", "Lateral Movement", "LateralMovement"},
	"collection":           {"TA0009", "Collection", "Collection"},
	"exfiltration":         {"TA0010", "Exfiltration", "Exfiltration"},
	"command-and-control":  {"TA0011", "Command and Control", "CommandAndControl"},
	"impact":               {"TA0040", "Impact", "Impact"},
}

// techniques used by the catalog and engine definitions, with their tactic.
var techniques = map[string]struct{ Name, Tactic string }{
	"T1053":     {"Scheduled Task/Job", "persistence"},
	"T1053.007": {"Container Orchestration Job", "persistence"},
	"T1070":     {"Indicator Removal", "defense-evasion"},
	"T1078":     {"Valid Accounts", "privilege-escalation"},
	"T1078.001": {"Default Accounts", "initial-access"},
	"T1098":     {"Account Manipulation", "persistence"},
	"T1098.006": {"Additional Container Cluster Roles", "privilege-escalation"},
	"T1136":     {"Create Account", "persistence"},
	"T1525":     {"Implant Internal Image", "persistence"},
	"T1528":     {"Steal Application Access Token", "credential-access"},
	"T1546":     {"Event Triggered Execution", "persistence"},
	"T1552":     {"Unsecured Credentials", "credential-access"},
	"T1552.007": {"Container API", "credential-access"},
	"T1556":     {"Modify Authentication Process", "persistence"},
	"T1557":     {"Adversary-in-the-Middle", "collection"},
	"T1562":     {"Impair Defenses", "defense-evasion"},
	"T1567":     {"Exfiltration Over Web Service", "exfiltration"},
	"T1572":     {"Protocol Tunneling", "command-and-control"},
	"T1609":     {"Container Administration Command", "execution"},
	"T1610":     {"Deploy Container", "execution"},
	"T1611":     {"Escape to Host", "privilege-escalation"},
	"T1649":     {"Steal or Forge Authentication Certificates", "credential-access"},
	// runtime catalog
	"T1040":     {"Network Sniffing", "credential-access"},
	"T1046":     {"Network Service Discovery", "discovery"},
	"T1048":     {"Exfiltration Over Alternative Protocol", "exfiltration"},
	"T1053.003": {"Cron", "persistence"},
	"T1055":     {"Process Injection", "privilege-escalation"},
	"T1055.008": {"Ptrace System Calls", "privilege-escalation"},
	"T1069":     {"Permission Groups Discovery", "discovery"},
	"T1098.004": {"SSH Authorized Keys", "persistence"},
	"T1496":     {"Resource Hijacking", "impact"},
	"T1543":     {"Create or Modify System Process", "persistence"},
	"T1543.002": {"Systemd Service", "persistence"},
	"T1547":     {"Boot or Logon Autostart Execution", "persistence"},
	"T1547.006": {"Kernel Modules and Extensions", "persistence"},
	"T1552.001": {"Credentials In Files", "credential-access"},
}

// mapping is the ATT&CK content of a rule's tags.
type mapping struct {
	Tactics    []string // tactic keys
	Techniques []string // technique ids (with sub-techniques)
}

func fromTags(tags []string) mapping {
	var m mapping
	seenT, seenK := map[string]bool{}, map[string]bool{}
	for _, t := range tags {
		v := strings.TrimPrefix(t, "attack.")
		if v == t {
			continue
		}
		if _, ok := tactics[v]; ok && !seenK[v] {
			seenK[v] = true
			m.Tactics = append(m.Tactics, v)
			continue
		}
		id := strings.ToUpper(v)
		if _, ok := techniques[id]; ok && !seenT[id] {
			seenT[id] = true
			m.Techniques = append(m.Techniques, id)
			if k := techniques[id].Tactic; !seenK[k] {
				seenK[k] = true
				m.Tactics = append(m.Tactics, k)
			}
		}
	}
	return m
}

func parentTechnique(id string) string {
	if i := strings.Index(id, "."); i > 0 {
		return id[:i]
	}
	return id
}
