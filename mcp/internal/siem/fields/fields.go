// Package fields is the whitelist of fields that KubeSeek rules may reference
// (E-FLD-001): Kubernetes audit fields, and runtime (syscall) fields
// named as Falco names them. Anything not listed here is treated as a
// hallucinated field. A rule may only use the fields of its own telemetry.
package fields

import (
	"sort"
	"strings"
)

// Type is the value type of a field.
type Type string

const (
	String      Type = "string"
	Int         Type = "int"
	Bool        Type = "bool"
	StringArray Type = "string_array"
)

// Case says how string comparisons should be compiled.
type Case string

const (
	Exact       Case = "exact"
	Insensitive Case = "insensitive"
)

// Telemetry values.
const (
	Audit   = "audit"   // Kubernetes API server audit log
	Runtime = "runtime" // container/node runtime events (Falco field names)
)

// Field describes one audit or runtime field.
type Field struct {
	Name string // Sigma field name (dotted, no array markers)
	// Path is the JSON path with "[]" after segments that are arrays of
	// objects, e.g. requestObject.spec.containers[].securityContext.privileged.
	Path       string
	Type       Type
	Case       Case
	AuditLevel string // minimum audit level that records the field
	Filterable bool   // may be used in add_filter tuning ops
	// Telemetry is Audit (the default when empty) or Runtime.
	Telemetry string
	// CIDRExpr, when set, is the Falco field that matches this address
	// against CIDR networks (fd.sip -> fd.snet).
	CIDRExpr string
}

// Tel returns the field's telemetry.
func (f Field) Tel() string {
	if f.Telemetry == "" {
		return Audit
	}
	return f.Telemetry
}

// runtimeRegistry holds the runtime fields, named as Falco names them. Every
// path is its name: runtime events are nested by these dotted names, and no
// name is a prefix of another (fd.sip.name is left out for that reason: it
// would clash with fd.sip in Elasticsearch object mappings).
var runtimeRegistry = []Field{
	{Name: "evt.type", Type: String},
	{Name: "evt.dir", Type: String},
	{Name: "evt.is_open_read", Type: Bool},
	{Name: "evt.is_open_write", Type: Bool},
	{Name: "evt.arg.request", Type: String},
	{Name: "evt.arg.domain", Type: String},
	{Name: "proc.name", Type: String, Filterable: true},
	{Name: "proc.exepath", Type: String, Filterable: true},
	{Name: "proc.cmdline", Type: String},
	{Name: "proc.pname", Type: String, Filterable: true},
	{Name: "fd.name", Type: String},
	{Name: "fd.sip", Type: String, CIDRExpr: "fd.snet"},
	{Name: "fd.sport", Type: Int},
	{Name: "fd.l4proto", Type: String},
	{Name: "container.id", Type: String},
	{Name: "container.image.repository", Type: String, Filterable: true},
	{Name: "k8s.ns.name", Type: String, Filterable: true},
	{Name: "k8s.pod.name", Type: String, Filterable: true},
	{Name: "user.name", Type: String, Filterable: true},
	{Name: "user.uid", Type: Int},
}

func init() {
	for _, f := range runtimeRegistry {
		f.Path, f.Case, f.Telemetry = f.Name, Exact, Runtime
		registry = append(registry, f)
	}
}

var registry = []Field{
	{Name: "verb", Path: "verb", Type: String, Case: Exact, AuditLevel: "Metadata"},
	{Name: "stage", Path: "stage", Type: String, Case: Exact, AuditLevel: "Metadata"},
	{Name: "requestURI", Path: "requestURI", Type: String, Case: Exact, AuditLevel: "Metadata"},
	{Name: "objectRef.resource", Path: "objectRef.resource", Type: String, Case: Exact, AuditLevel: "Metadata"},
	{Name: "objectRef.subresource", Path: "objectRef.subresource", Type: String, Case: Exact, AuditLevel: "Metadata"},
	{Name: "objectRef.namespace", Path: "objectRef.namespace", Type: String, Case: Exact, AuditLevel: "Metadata", Filterable: true},
	{Name: "objectRef.name", Path: "objectRef.name", Type: String, Case: Exact, AuditLevel: "Metadata", Filterable: true},
	{Name: "objectRef.apiGroup", Path: "objectRef.apiGroup", Type: String, Case: Exact, AuditLevel: "Metadata"},
	{Name: "user.username", Path: "user.username", Type: String, Case: Insensitive, AuditLevel: "Metadata", Filterable: true},
	{Name: "user.groups", Path: "user.groups", Type: StringArray, Case: Exact, AuditLevel: "Metadata", Filterable: true},
	{Name: "impersonatedUser.username", Path: "impersonatedUser.username", Type: String, Case: Insensitive, AuditLevel: "Metadata"},
	{Name: "sourceIPs", Path: "sourceIPs", Type: StringArray, Case: Exact, AuditLevel: "Metadata", Filterable: true},
	{Name: "userAgent", Path: "userAgent", Type: String, Case: Insensitive, AuditLevel: "Metadata", Filterable: true},
	{Name: "responseStatus.code", Path: "responseStatus.code", Type: Int, Case: Exact, AuditLevel: "Metadata"},
	{Name: "requestObject.roleRef.name", Path: "requestObject.roleRef.name", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.roleRef.kind", Path: "requestObject.roleRef.kind", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.subjects.name", Path: "requestObject.subjects[].name", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.subjects.kind", Path: "requestObject.subjects[].kind", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.rules.verbs", Path: "requestObject.rules[].verbs", Type: StringArray, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.rules.resources", Path: "requestObject.rules[].resources", Type: StringArray, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.rules.apiGroups", Path: "requestObject.rules[].apiGroups", Type: StringArray, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.hostPID", Path: "requestObject.spec.hostPID", Type: Bool, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.hostNetwork", Path: "requestObject.spec.hostNetwork", Type: Bool, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.hostIPC", Path: "requestObject.spec.hostIPC", Type: Bool, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.serviceAccountName", Path: "requestObject.spec.serviceAccountName", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.containers.securityContext.privileged", Path: "requestObject.spec.containers[].securityContext.privileged", Type: Bool, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.initContainers.securityContext.privileged", Path: "requestObject.spec.initContainers[].securityContext.privileged", Type: Bool, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.containers.securityContext.capabilities.add", Path: "requestObject.spec.containers[].securityContext.capabilities.add", Type: StringArray, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.containers.image", Path: "requestObject.spec.containers[].image", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.volumes.hostPath.path", Path: "requestObject.spec.volumes[].hostPath.path", Type: String, Case: Exact, AuditLevel: "Request"},
	{Name: "requestObject.spec.hostPath.path", Path: "requestObject.spec.hostPath.path", Type: String, Case: Exact, AuditLevel: "Request"}, // PersistentVolume
}

var byName map[string]Field

func init() {
	byName = map[string]Field{}
	for _, f := range registry {
		if _, dup := byName[f.Name]; dup {
			panic("fields: duplicate field " + f.Name)
		}
		byName[f.Name] = f
	}
}

// Lookup returns the field definition.
func Lookup(name string) (Field, bool) {
	f, ok := byName[name]
	return f, ok
}

// All returns the audit fields sorted by name.
func All() []Field { return AllFor(Audit) }

// AllFor returns one telemetry's fields sorted by name.
func AllFor(telemetry string) []Field {
	var out []Field
	for _, f := range registry {
		if f.Tel() == telemetry {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Suggest returns the closest known audit field name by edit distance.
func Suggest(name string) string { return SuggestFor(name, Audit) }

// SuggestFor returns the closest field name of one telemetry.
func SuggestFor(name, telemetry string) string {
	best, bestD := "", 1<<30
	for _, f := range registry {
		if f.Tel() != telemetry {
			continue
		}
		d := levenshtein(strings.ToLower(name), strings.ToLower(f.Name))
		if d < bestD {
			best, bestD = f.Name, d
		}
	}
	if bestD > len(name)/2+2 {
		return ""
	}
	return best
}

// HasArrayOfObjects reports whether the path crosses an array of objects.
func (f Field) HasArrayOfObjects() bool { return strings.Contains(f.Path, "[]") }

// LevelRank orders audit levels.
func LevelRank(l string) int {
	switch l {
	case "Metadata":
		return 1
	case "Request":
		return 2
	case "RequestResponse":
		return 3
	}
	return 0
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			c := 1
			if a[i-1] == b[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// RuntimeCategories are the logsource categories of runtime rules.
var RuntimeCategories = []string{"process_creation", "file_access", "network_connection", "syscall"}

// LogsourceTelemetry maps a rule's logsource to its telemetry.
func LogsourceTelemetry(category, product, service string) (string, bool) {
	switch {
	case product == "kubernetes" && service == "audit" && (category == "" || category == "application"):
		return Audit, true
	case product == "linux" && service == "falco":
		for _, c := range RuntimeCategories {
			if category == c {
				return Runtime, true
			}
		}
	}
	return Audit, false
}

// ProfileName names a telemetry's field profile in messages.
func ProfileName(telemetry string) string {
	if telemetry == Runtime {
		return "runtime (Falco fields)"
	}
	return "kubernetes_audit"
}
