package observation

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// ControllerCatalogFormat identifies a controller behavior catalog: what given controller versions do with the
// references of the custom resources they process. The engine assumes no
// controller behavior; KubeSeek-070/071 decide a delegated read from a
// matching entry and otherwise infer only up to UNKNOWN.
const ControllerCatalogFormat = "kubeseek.controller-behavior-catalog.v1"

// Delivery branches of a catalog entry.
const (
	DeliverySendToAddress     = "SEND_TO_ADDRESS"
	DeliveryWriteBack         = "WRITE_BACK"
	DeliveryActWithCredential = "ACT_WITH_CREDENTIAL"
)

// ControllerCatalog is a loaded catalog.
type ControllerCatalog struct {
	SHA256  string
	Entries []CatalogEntry
}

// CatalogEntry is one controller behavior.
type CatalogEntry struct {
	ID              string
	ImageRepository string
	Versions        []VersionRange
	ImageDigests    []string
	Group, Kind     string
	CRDVersions     []string
	References      []CatalogReference
	Delivery        []CatalogDelivery
	Source          map[string]any
	// Behavior is DEFECT (a bug, fixed or to be fixed in a release) or
	// BY_DESIGN (documented behavior no release changes); empty when the
	// entry does not say. It changes the remediation operand only.
	Behavior string
}

// Catalog entry behaviors.
const (
	BehaviorDefect   = "DEFECT"
	BehaviorByDesign = "BY_DESIGN"
)

// String renders a range as constraints (=v, >=a, <b).
func (r VersionRange) String() string {
	if r.Equals != "" {
		return "=" + r.Equals
	}
	var p []string
	if r.MinInclusive != "" {
		p = append(p, ">="+r.MinInclusive)
	}
	if r.MaxExclusive != "" {
		p = append(p, "<"+r.MaxExclusive)
	}
	return strings.Join(p, " ")
}

// VersionRange is equals, or min_inclusive .. max_exclusive (either may be
// open).
type VersionRange struct {
	Equals, MinInclusive, MaxExclusive string
}

// CatalogReference is one reference field of the custom resource.
type CatalogReference struct {
	Field, NameField, NamespaceField string
	TargetGroup, TargetKind          string
	BoundaryChecked                  bool
	ControllerVerbs                  []string
}

// CatalogDelivery is where the controller sends what it read.
type CatalogDelivery struct {
	Branch       string
	AddressField string // SEND_TO_ADDRESS
	Location     string // WRITE_BACK: CR_STATUS, SECRET, CONFIGMAP
	NameField    string // WRITE_BACK
	// ExternalPreconditions names what must succeed outside the cluster
	// before the controller delivers (an external API call, an account or
	// service there). A snapshot cannot show them, so a delivery that needs
	// them is never decided True.
	ExternalPreconditions []string
}

// LoadControllerCatalog reads and validates a catalog file.
func LoadControllerCatalog(path string) (*ControllerCatalog, error) {
	v, raw, err := wire.ReadFile(path, wire.Limits{})
	if err != nil {
		return nil, inputErr("controller_catalog_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, inputErr("controller_catalog_invalid: document is not an object")
	}
	c, err := ParseControllerCatalog(doc)
	if err != nil {
		return nil, err
	}
	c.SHA256 = wire.SHA256Hex(raw)
	return c, nil
}

// ParseControllerCatalogBytes reads and validates catalog bytes (the
// built-in catalog).
func ParseControllerCatalogBytes(raw []byte) (*ControllerCatalog, error) {
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		return nil, inputErr("controller_catalog_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, inputErr("controller_catalog_invalid: document is not an object")
	}
	c, err := ParseControllerCatalog(doc)
	if err != nil {
		return nil, err
	}
	c.SHA256 = wire.SHA256Hex(raw)
	return c, nil
}

// MergeControllerCatalogs lays a catalog file over the built-in catalog: an
// entry of the file replaces the built-in entry with the same id in place,
// the file's other entries follow in file order. It returns the replaced
// ids. Either catalog may be nil; the merged digest covers both digests.
func MergeControllerCatalogs(builtin, file *ControllerCatalog) (*ControllerCatalog, []string) {
	switch {
	case builtin == nil:
		return file, nil
	case file == nil:
		return builtin, nil
	}
	byID := map[string]int{}
	for i, e := range file.Entries {
		byID[e.ID] = i
	}
	out := &ControllerCatalog{SHA256: wire.MustDigest(map[string]any{"builtin": builtin.SHA256, "file": file.SHA256})}
	used := map[string]bool{}
	var replaced []string
	for _, e := range builtin.Entries {
		if i, ok := byID[e.ID]; ok {
			out.Entries = append(out.Entries, file.Entries[i])
			used[e.ID] = true
			replaced = append(replaced, e.ID)
			continue
		}
		out.Entries = append(out.Entries, e)
	}
	for _, e := range file.Entries {
		if !used[e.ID] {
			out.Entries = append(out.Entries, e)
		}
	}
	return out, replaced
}

// ParseControllerCatalog validates a catalog document; one invalid entry
// rejects the whole document.
func ParseControllerCatalog(doc map[string]any) (*ControllerCatalog, error) {
	if doc["format"] != ControllerCatalogFormat {
		return nil, inputErr("controller_catalog_invalid: format must be %s", ControllerCatalogFormat)
	}
	list, ok := doc["entries"].([]any)
	if !ok {
		return nil, inputErr("controller_catalog_invalid: entries must be a list")
	}
	out := &ControllerCatalog{}
	ids := map[string]bool{}
	for i, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, inputErr("controller_catalog_invalid: entry %d is not an object", i)
		}
		e, err := parseCatalogEntry(m)
		if err != nil {
			return nil, inputErr("controller_catalog_invalid: entry %d: %v", i, err)
		}
		if ids[e.ID] {
			return nil, inputErr("controller_catalog_invalid: duplicate id %q", e.ID)
		}
		ids[e.ID] = true
		out.Entries = append(out.Entries, e)
	}
	return out, nil
}

type catalogErr string

func (e catalogErr) Error() string { return string(e) }

func parseCatalogEntry(m map[string]any) (CatalogEntry, error) {
	s := func(o map[string]any, k string) string { x, _ := o[k].(string); return x }
	obj := func(o map[string]any, k string) map[string]any { x, _ := o[k].(map[string]any); return x }
	strs := func(v any) ([]string, bool) {
		if v == nil {
			return nil, true
		}
		l, ok := v.([]any)
		if !ok {
			return nil, false
		}
		var out []string
		for _, x := range l {
			sx, ok := x.(string)
			if !ok || sx == "" {
				return nil, false
			}
			out = append(out, sx)
		}
		return out, true
	}
	e := CatalogEntry{ID: s(m, "id"), Source: obj(m, "source"), Behavior: s(m, "behavior")}
	if e.ID == "" {
		return e, catalogErr("id missing")
	}
	if _, present := m["behavior"]; present && e.Behavior != BehaviorDefect && e.Behavior != BehaviorByDesign {
		return e, catalogErr("behavior must be DEFECT or BY_DESIGN")
	}
	ctl := obj(m, "controller")
	e.ImageRepository = s(ctl, "image_repository")
	if e.ImageRepository == "" || strings.ContainsAny(e.ImageRepository, "@") || repoHasTag(e.ImageRepository) {
		return e, catalogErr("controller.image_repository must be a repository without tag or digest")
	}
	vers, _ := ctl["versions"].([]any)
	for _, v := range vers {
		vm, _ := v.(map[string]any)
		r := VersionRange{Equals: s(vm, "equals"), MinInclusive: s(vm, "min_inclusive"), MaxExclusive: s(vm, "max_exclusive")}
		for _, x := range []string{r.Equals, r.MinInclusive, r.MaxExclusive} {
			if _, ok := ParseSemver(x); x != "" && !ok {
				return e, catalogErr("controller.versions: not a semantic version: " + x)
			}
		}
		if r.Equals == "" && r.MinInclusive == "" && r.MaxExclusive == "" || r.Equals != "" && (r.MinInclusive != "" || r.MaxExclusive != "") {
			return e, catalogErr("controller.versions: a range is equals, or min_inclusive and/or max_exclusive")
		}
		e.Versions = append(e.Versions, r)
	}
	var ok bool
	if e.ImageDigests, ok = strs(ctl["image_digests"]); !ok {
		return e, catalogErr("controller.image_digests must be a list of strings")
	}
	if len(e.Versions) == 0 && len(e.ImageDigests) == 0 {
		return e, catalogErr("controller needs versions or image_digests")
	}
	cr := obj(m, "custom_resource")
	e.Group, e.Kind = s(cr, "group"), s(cr, "kind")
	if e.Group == "" || e.Kind == "" {
		return e, catalogErr("custom_resource needs group and kind")
	}
	if e.CRDVersions, ok = strs(cr["versions"]); !ok {
		return e, catalogErr("custom_resource.versions must be a list of strings")
	}
	refs, _ := m["references"].([]any)
	if len(refs) == 0 {
		return e, catalogErr("references must be a non-empty list")
	}
	for _, r := range refs {
		rm, _ := r.(map[string]any)
		ref := CatalogReference{Field: s(rm, "field"), NameField: s(rm, "name_field"), NamespaceField: s(rm, "namespace_field")}
		tgt := obj(rm, "target")
		ref.TargetGroup, ref.TargetKind = s(tgt, "group"), s(tgt, "kind")
		checked, isBool := rm["namespace_boundary_checked"].(bool)
		ref.BoundaryChecked = checked
		if ref.ControllerVerbs, ok = strs(rm["controller_verbs"]); !ok || len(ref.ControllerVerbs) == 0 {
			return e, catalogErr("references: controller_verbs must be a non-empty list")
		}
		if !strings.HasPrefix(ref.Field, "spec.") || ref.NameField == "" || ref.NamespaceField == "" || ref.TargetKind == "" || !isBool {
			return e, catalogErr("references: field (under spec), name_field, namespace_field, target.kind and namespace_boundary_checked are required")
		}
		e.References = append(e.References, ref)
	}
	dl, isList := m["delivery"].([]any)
	if !isList {
		return e, catalogErr("delivery must be a list")
	}
	for _, d := range dl {
		dm, _ := d.(map[string]any)
		del := CatalogDelivery{Branch: s(dm, "branch"), AddressField: s(dm, "address_field"), Location: s(dm, "location"), NameField: s(dm, "name_field")}
		if del.ExternalPreconditions, ok = strs(dm["external_preconditions"]); !ok {
			return e, catalogErr("delivery external_preconditions must be a list of non-empty strings")
		}
		switch del.Branch {
		case DeliverySendToAddress:
			if !strings.HasPrefix(del.AddressField, "spec.") {
				return e, catalogErr("delivery SEND_TO_ADDRESS needs address_field under spec")
			}
		case DeliveryWriteBack:
			switch del.Location {
			case "CR_STATUS":
			case "SECRET", "CONFIGMAP":
				if del.NameField == "" {
					return e, catalogErr("delivery WRITE_BACK to a SECRET or CONFIGMAP needs name_field")
				}
			default:
				return e, catalogErr("delivery WRITE_BACK location must be CR_STATUS, SECRET or CONFIGMAP")
			}
		case DeliveryActWithCredential:
		default:
			return e, catalogErr("delivery branch must be SEND_TO_ADDRESS, WRITE_BACK or ACT_WITH_CREDENTIAL")
		}
		e.Delivery = append(e.Delivery, del)
	}
	src := e.Source
	switch s(src, "kind") {
	case "ADVISORY", "VENDOR_DOC", "REPRODUCTION":
	default:
		return e, catalogErr("source.kind must be ADVISORY, VENDOR_DOC or REPRODUCTION")
	}
	if s(src, "reference") == "" {
		return e, catalogErr("source.reference missing")
	}
	return e, nil
}

// repoHasTag: a ':' after the last '/' is a tag (a ':' before it is a
// registry port).
func repoHasTag(repo string) bool {
	return strings.Contains(repo[strings.LastIndex(repo, "/")+1:], ":")
}

// NormalizeImageRepository applies the container image reference defaults:
// a first component without '.' or ':' that is not localhost is a Docker Hub
// path (docker.io/), a single Docker Hub path component is an official image
// (docker.io/library/), and index.docker.io is docker.io. So nginx,
// library/nginx and docker.io/library/nginx are one repository.
func NormalizeImageRepository(repo string) string {
	i := strings.Index(repo, "/")
	if i < 0 {
		return "docker.io/library/" + repo
	}
	first := repo[:i]
	switch {
	case first == "index.docker.io":
		repo = "docker.io" + repo[i:]
	case first != "docker.io" && first != "localhost" && !strings.ContainsAny(first, ".:"):
		repo = "docker.io/" + repo
	}
	if rest := strings.TrimPrefix(repo, "docker.io/"); rest != repo && !strings.Contains(rest, "/") {
		repo = "docker.io/library/" + rest
	}
	return repo
}

// AttachControllerCatalog binds a catalog to the context; it becomes part of
// the context digest.
func (c *Context) AttachControllerCatalog(cat *ControllerCatalog) {
	c.ControllerCatalog = cat
	c.ContextSHA = wire.MustDigest(map[string]any{"context": c.ContextSHA, "controller_catalog": cat.SHA256})
}

// UseBuiltinControllerCatalog binds the built-in catalog alone. It is part
// of the engine (pinned by the source lock, like the definitions), not an
// input, so the context digest stays as it is and the other paths' rows are
// unchanged.
func (c *Context) UseBuiltinControllerCatalog(cat *ControllerCatalog) {
	c.ControllerCatalog = cat
}

// Semver is a parsed major.minor.patch version (pre-release and build parts
// are kept for ordering only as "lower than the release").
type Semver struct {
	Major, Minor, Patch int
	Pre                 string
}

// ParseSemver reads "1.2.3", "v1.2.3" or "1.2.3-rc.1"; "1.2" is 1.2.0.
func ParseSemver(s string) (Semver, bool) {
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v Semver
	if i := strings.IndexByte(s, '-'); i >= 0 {
		v.Pre, s = s[i+1:], s[:i]
		if v.Pre == "" {
			return v, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return v, false
	}
	nums := []*int{&v.Major, &v.Minor, &v.Patch}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" {
			return v, false
		}
		*nums[i] = n
	}
	return v, true
}

// Compare orders versions; a pre-release is below its release, pre-releases
// compare as strings.
func (a Semver) Compare(b Semver) int {
	for _, d := range []int{a.Major - b.Major, a.Minor - b.Minor, a.Patch - b.Patch} {
		if d != 0 {
			if d < 0 {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Pre == b.Pre:
		return 0
	case a.Pre == "":
		return 1
	case b.Pre == "":
		return -1
	case a.Pre < b.Pre:
		return -1
	}
	return 1
}

// Contains reports whether the version is in the range.
func (r VersionRange) Contains(v Semver) bool {
	if r.Equals != "" {
		e, _ := ParseSemver(r.Equals)
		return v.Compare(e) == 0
	}
	if r.MinInclusive != "" {
		lo, _ := ParseSemver(r.MinInclusive)
		if v.Compare(lo) < 0 {
			return false
		}
	}
	if r.MaxExclusive != "" {
		hi, _ := ParseSemver(r.MaxExclusive)
		if v.Compare(hi) >= 0 {
			return false
		}
	}
	return true
}
