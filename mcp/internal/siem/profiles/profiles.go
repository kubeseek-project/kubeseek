// Package profiles holds the SIEM field profiles.
package profiles

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
)

// Profile maps Sigma fields of one telemetry to one SIEM's schema.
type Profile struct {
	SIEM     string
	Name     string
	Verified bool
	// Telemetry is fields.Audit (default when empty) or fields.Runtime.
	Telemetry string
	// Source describes where the data lives (index, sourcetype, table...).
	Source map[string]string
	// ExcludedVerbs are verbs the data source never contains (AKSAuditAdmin drops get/list).
	ExcludedVerbs []string
	// Field returns the target expression for a Sigma field.
	Field func(f fields.Field) string
	// Note explains what still needs site-specific confirmation.
	Note string
}

func splunkField(f fields.Field) string {
	// JSON arrays are addressed with {} in Splunk spath-style field names.
	p := strings.ReplaceAll(f.Path, "[]", "{}")
	if f.Type == fields.StringArray {
		p += "{}"
	}
	return p
}

func elasticField(f fields.Field) string {
	return "kubernetes.audit." + strings.ReplaceAll(f.Path, "[]", "")
}

var sentinelColumns = map[string]string{
	"verb": "Verb", "stage": "Stage", "requestURI": "RequestUri", "userAgent": "UserAgent",
	"sourceIPs": "SourceIps", "objectRef": "ObjectRef", "user": "User",
	"impersonatedUser": "ImpersonatedUser", "responseStatus": "ResponseStatus",
	"requestObject": "RequestObject",
}

func sentinelField(f fields.Field) string {
	p := strings.ReplaceAll(f.Path, "[]", "")
	parts := strings.Split(p, ".")
	col, ok := sentinelColumns[parts[0]]
	if !ok {
		col = strings.ToUpper(parts[0][:1]) + parts[0][1:]
	}
	expr := col
	if len(parts) > 1 {
		expr += "." + strings.Join(parts[1:], ".")
	}
	if len(parts) == 1 {
		return expr // top-level string columns
	}
	switch f.Type {
	case fields.Int:
		return "toint(" + expr + ")"
	case fields.Bool:
		return "tobool(" + expr + ")"
	case fields.StringArray:
		return expr
	}
	return "tostring(" + expr + ")"
}

func sentinelLegacyField(f fields.Field) string {
	// AzureDiagnostics keeps the raw audit event as JSON text in log_s.
	p := strings.ReplaceAll(f.Path, "[]", "")
	expr := "parse_json(log_s)." + p
	switch f.Type {
	case fields.Int:
		return "toint(" + expr + ")"
	case fields.Bool:
		return "tobool(" + expr + ")"
	case fields.StringArray:
		return expr
	}
	return "tostring(" + expr + ")"
}

var builtins = []*Profile{
	{SIEM: "splunk", Name: "splunk-json", Verified: false,
		Source: map[string]string{"index": "kube_audit", "sourcetype": "kube:apiserver:audit"},
		Field:  splunkField,
		Note:   "sourcetype differs by collector (kube:apiserver:audit, kube:apiserver-audit, _json); override per site"},
	{SIEM: "elastic", Name: "elastic-k8s-integration", Verified: false,
		Source: map[string]string{"index": "logs-kubernetes.audit_logs-*"},
		Field:  elasticField,
		Note:   "objectRef.*, impersonatedUser.*, requestObject.* confirmed in the Elastic field list; user.username, sourceIPs, userAgent to be confirmed (spec 8.2)"},
	{SIEM: "sentinel", Name: "aks-resource-specific", Verified: true,
		Source: map[string]string{"table": "AKSAudit"},
		Field:  sentinelField},
	{SIEM: "sentinel", Name: "aks-admin-only", Verified: true,
		Source:        map[string]string{"table": "AKSAuditAdmin"},
		ExcludedVerbs: []string{"get", "list"},
		Field:         sentinelField,
		Note:          "AKSAuditAdmin excludes get and list events"},
	{SIEM: "sentinel", Name: "azure-diagnostics-legacy", Verified: false,
		Source: map[string]string{"table": "AzureDiagnostics", "filter": "Category == \"kube-audit\""},
		Field:  sentinelLegacyField},
	{SIEM: "sentinel", Name: "eks-custom", Verified: false,
		Source: map[string]string{"table": "EKSAudit_CL"},
		Field:  sentinelField,
		Note:   "custom table name and column layout depend on the connector; adjust"},
}

// Runtime profiles read Falco alerts forwarded to the SIEM (falcosidekick or
// Falco's http_output). Falco puts every field a rule prints under
// output_fields, keyed by the Falco field name; KubeSeek's Falco rules print
// every field their condition uses, so these queries see the same values.
var runtimeBuiltins = []*Profile{
	{SIEM: "splunk", Name: "splunk-falco", Telemetry: fields.Runtime,
		Source: map[string]string{"index": "falco", "sourcetype": "falco"},
		Field:  func(f fields.Field) string { return "output_fields." + f.Name },
		Note:   "index and sourcetype depend on the HEC token that receives Falco alerts; override per site"},
	{SIEM: "elastic", Name: "elastic-falcosidekick", Telemetry: fields.Runtime,
		Source: map[string]string{"index": "falco*"},
		Field:  func(f fields.Field) string { return "output_fields." + f.Name },
		Note:   "falcosidekick's Elasticsearch output writes to falco-YYYY.MM.DD by default; checked in CI against kubeseek-ci-falco"},
	{SIEM: "sentinel", Name: "sentinel-falco-custom", Telemetry: fields.Runtime,
		Source: map[string]string{"table": "Falco_CL"},
		Field:  sentinelRuntimeField,
		Note:   "table and column names depend on the ingestion path (Event Hubs, Data Collection Rule); adjust"},
}

func sentinelRuntimeField(f fields.Field) string {
	expr := "output_fields[" + strconv.Quote(f.Name) + "]"
	switch f.Type {
	case fields.Int:
		return "toint(" + expr + ")"
	case fields.Bool:
		return "tobool(" + expr + ")"
	}
	return "tostring(" + expr + ")"
}

func init() {
	builtins = append(builtins, runtimeBuiltins...)
}

// Tel returns the profile's telemetry.
func (p *Profile) Tel() string {
	if p.Telemetry == "" {
		return fields.Audit
	}
	return p.Telemetry
}

// Default profile names per SIEM (audit telemetry).
var Default = map[string]string{
	"splunk":   "splunk-json",
	"elastic":  "elastic-k8s-integration",
	"sentinel": "aks-resource-specific",
}

// DefaultRuntime profile names per SIEM.
var DefaultRuntime = map[string]string{
	"splunk":   "splunk-falco",
	"elastic":  "elastic-falcosidekick",
	"sentinel": "sentinel-falco-custom",
}

// Get returns an audit profile by SIEM and name ("" = default).
func Get(siem, name string) (*Profile, error) { return GetFor(siem, name, fields.Audit) }

// GetFor returns a profile of one telemetry by SIEM and name ("" = default).
func GetFor(siem, name, telemetry string) (*Profile, error) {
	if name == "" {
		name = Default[siem]
		if telemetry == fields.Runtime {
			name = DefaultRuntime[siem]
		}
	}
	for _, p := range builtins {
		if p.SIEM == siem && p.Name == name {
			if p.Tel() != telemetry {
				return nil, fmt.Errorf("profile %s/%s reads %s data, but the rule is a %s rule", siem, name, p.Tel(), telemetry)
			}
			return p, nil
		}
	}
	return nil, fmt.Errorf("unknown profile %s/%s", siem, name)
}

// List returns all profiles sorted.
func List() []*Profile {
	out := append([]*Profile(nil), builtins...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].SIEM != out[j].SIEM {
			return out[i].SIEM < out[j].SIEM
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// WithSource returns a copy with source overrides applied.
func (p *Profile) WithSource(over map[string]string) *Profile {
	c := *p
	c.Source = map[string]string{}
	for k, v := range p.Source {
		c.Source[k] = v
	}
	for k, v := range over {
		c.Source[k] = v
	}
	return &c
}
