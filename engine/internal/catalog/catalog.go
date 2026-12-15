// Package catalog registers built-in and user scenario definitions,
// validates them against the versioned schemas and reference rules, and
// resolves path selections.
package catalog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// PathDecl is one declared path alternative.
type PathDecl struct {
	ID    string
	Index int
	Doc   map[string]any
	// SourceUse: how the path uses its start (identity-chain-design.md
	// 16.3): SourceIdentity, SourcePosition or "" when the path has no
	// start object
	SourceUse string
	// CredentialStep is the step that reads a credential inside the start
	// execution for the API calls after it ("" when none does)
	CredentialStep string
}

// How a path uses its start.
const (
	// SourceIdentity: the start's credential calls the API (an operator
	// start, or a token the start execution reads)
	SourceIdentity = "IDENTITY"
	// SourcePosition: a step acts from inside the start execution (host
	// file, host control, traffic) or from its network position
	SourcePosition = "POSITION"
)

// The states a scenario's effect gives the attacker
// (info.final_effect_state, identity-chain-design.md 16.1).
const (
	EffectStateAdmin            = "ADMIN"
	EffectStateWorkloadPosition = "WORKLOAD_POSITION"
	EffectStateNodeRoot         = "NODE_ROOT"
	EffectStateCredential       = "CREDENTIAL"
)

var effectStates = map[string]bool{EffectStateAdmin: true, EffectStateWorkloadPosition: true,
	EffectStateNodeRoot: true, EffectStateCredential: true}

// Definition is a registered scenario definition.
type Definition struct {
	Ref           string // builtin:KubeSeek-001, user:KubeSeek-900:user
	Namespace     string // builtin, user, user2 ...
	Profile       string // builtin or user
	ID            string
	ScenarioNo    string
	Name          string
	SchemaVersion string
	File          string
	FileSHA256    string
	SHA256        string
	Doc           map[string]any
	Paths         []PathDecl
	pathIndex     map[string]int
	// EffectState is info.final_effect_state ("" when the effect gives no
	// attacker state); EffectStateActions names the actions whose effect
	// targets also give that state (info.final_effect_state_actions)
	EffectState        string
	EffectStateActions []string
}

// Path returns a declared path by id.
func (d *Definition) Path(id string) (PathDecl, bool) {
	i, ok := d.pathIndex[id]
	if !ok {
		return PathDecl{}, false
	}
	return d.Paths[i], true
}

// Diagnostic is one registration problem of a user definition.
type Diagnostic struct {
	Namespace string `json:"namespace"`
	File      string `json:"file"`
	Reason    string `json:"reason"`
	Status    string `json:"status"`
}

// Wire renders the diagnostic.
func (d Diagnostic) Wire() map[string]any {
	return map[string]any{"namespace": d.Namespace, "file": d.File, "reason": d.Reason, "status": d.Status}
}

// Catalog holds the registered definitions in registration order.
type Catalog struct {
	Definitions  []*Definition
	ByRef        map[string]*Definition
	Diagnostics  []Diagnostic
	Default      []Key            // DEFAULT_382 in scope.json order
	CloudDefault []CloudPathEntry // cloud-scope.json entries appended per scan
	cloudPathSet map[Key]bool
	// ControllerCatalog: the built-in controller behavior catalog bytes,
	// checked against the source lock
	ControllerCatalog []byte
}

// DefaultMode names the default selection: every path scope.json selects
// (372 reused paths and the 10 built-in paths of KubeSeek-064..071).
const DefaultMode = "DEFAULT_382"

// Key identifies one selected path.
type Key struct {
	DefinitionRef string
	PathID        string
}

func (k Key) String() string { return k.DefinitionRef + "/" + k.PathID }

// Wire renders the key as in selection documents.
func (k Key) Wire() map[string]any {
	return map[string]any{"definition_ref": k.DefinitionRef, "path_id": k.PathID}
}

// Load registers the built-in definitions, once the source lock matches the
// embedded files, and every user directory, in order.
func Load(userDirs []string) (*Catalog, error) {
	c := &Catalog{ByRef: map[string]*Definition{}}
	builtins, err := contract.Definitions()
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, name := range LockFiles {
		b, err := contract.Policy(name)
		if err != nil {
			return nil, fmt.Errorf("builtin_file_missing: %s", name)
		}
		files[name] = b
	}
	for _, b := range builtins {
		files["definitions/"+b.Name] = b.Bytes
	}
	// the posture check catalog and mappings share the lock
	// (engine/internal/checks reads them; pinned here so that one lock
	// covers every built-in file)
	checks, err := contract.CheckFiles()
	if err != nil {
		return nil, fmt.Errorf("builtin_file_missing: %v", err)
	}
	for name, b := range checks {
		files[name] = b
	}
	lock, err := contract.Policy("source-lock.json")
	if err != nil {
		return nil, errors.New("builtin_file_missing: source-lock.json")
	}
	if err := VerifySourceLock(lock, files); err != nil {
		return nil, err
	}
	c.ControllerCatalog = files[ControllerCatalogFile]
	for _, b := range builtins {
		d, err := compile(b.Bytes, "builtin", "builtin", "definitions/"+b.Name)
		if err != nil {
			return nil, fmt.Errorf("builtin_definition_invalid: %s: %w", b.Name, err)
		}
		if err := c.add(d); err != nil {
			return nil, err
		}
	}
	if err := c.loadDefault(); err != nil {
		return nil, err
	}
	if err := c.loadCloudDefault(); err != nil {
		return nil, err
	}
	for i, dir := range userDirs {
		ns := "user"
		if i > 0 {
			ns = fmt.Sprintf("user%d", i+1)
		}
		if err := c.loadUserDir(dir, ns); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Catalog) add(d *Definition) error {
	if _, dup := c.ByRef[d.Ref]; dup {
		return fmt.Errorf("duplicate_definition_ref: %s", d.Ref)
	}
	c.Definitions = append(c.Definitions, d)
	c.ByRef[d.Ref] = d
	return nil
}

func (c *Catalog) loadUserDir(dir, ns string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("scenario_directory_unavailable: %s: %w", dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("scenario_directory_unavailable: %s is not a directory", dir)
	}
	var files []string
	for _, pat := range []string{"*.yaml", "*.yml"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		files = append(files, m...)
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("scenario_read_failed: %s: %w", f, err)
		}
		name := filepath.Base(f)
		d, err := compile(raw, ns, "user", name)
		if err != nil {
			c.Diagnostics = append(c.Diagnostics, Diagnostic{Namespace: ns, File: name, Reason: err.Error(), Status: "INPUT_INVALID"})
			continue
		}
		if _, dup := c.ByRef[d.Ref]; dup {
			c.Diagnostics = append(c.Diagnostics, Diagnostic{Namespace: ns, File: name, Reason: "duplicate_definition_ref:" + d.Ref, Status: "INPUT_INVALID"})
			continue
		}
		_ = c.add(d)
	}
	return nil
}

// ValidateDefinition compiles a user definition without registering it.
func ValidateDefinition(raw []byte) error {
	_, err := compile(raw, "user", "user", "template.yaml")
	return err
}

// ErrDefinition marks definition compile failures.
var ErrDefinition = errors.New("definition_invalid")

func compile(raw []byte, ns, profile, file string) (*Definition, error) {
	v, err := DecodeYAML(raw)
	if err != nil {
		return nil, err
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: document is not a mapping", ErrDefinition)
	}
	sv, _ := doc["schema_version"].(string)
	schema := contract.SchemaScenarioPrefix + sv + ".json"
	if sv == "" || !contract.HasSchema(schema) {
		return nil, fmt.Errorf("%w: unsupported schema_version %q", ErrDefinition, sv)
	}
	if err := contract.Validate(schema, doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDefinition, err)
	}
	d := &Definition{
		Namespace: ns, Profile: profile, SchemaVersion: sv, File: file, Doc: doc,
		FileSHA256: wire.SHA256Hex(raw), SHA256: wire.MustDigest(doc), pathIndex: map[string]int{},
	}
	d.ID, _ = doc["id"].(string)
	d.ScenarioNo, _ = doc["scenario_no"].(string)
	if info, ok := doc["info"].(map[string]any); ok {
		d.Name, _ = info["name"].(string)
		if err := effectState(d, info); err != nil {
			return nil, err
		}
	}
	if d.ID == "" {
		return nil, fmt.Errorf("%w: id missing", ErrDefinition)
	}
	if ns == "builtin" {
		d.Ref = ns + ":" + d.ID
	} else {
		d.Ref = ns + ":" + d.ID + ":" + profile
	}
	paths, _ := doc["paths"].(map[string]any)
	alts, _ := paths["alternatives"].([]any)
	for i, a := range alts {
		m, ok := a.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: paths.alternatives[%d] is not a mapping", ErrDefinition, i)
		}
		id, _ := m["id"].(string)
		if id == "" {
			return nil, fmt.Errorf("%w: paths.alternatives[%d].id missing", ErrDefinition, i)
		}
		if _, dup := d.pathIndex[id]; dup {
			return nil, fmt.Errorf("%w: duplicate path id %s", ErrDefinition, id)
		}
		d.pathIndex[id] = len(d.Paths)
		use, cred := sourceUse(doc, m)
		d.Paths = append(d.Paths, PathDecl{ID: id, Index: i, Doc: m, SourceUse: use, CredentialStep: cred})
	}
	if err := checkReferences(d); err != nil {
		return nil, err
	}
	actions, _ := doc["actions"].(map[string]any)
	for _, a := range d.EffectStateActions {
		if _, ok := actions[a]; !ok {
			return nil, fmt.Errorf("%w: info.final_effect_state_actions names an undeclared action %s", ErrDefinition, a)
		}
	}
	return d, nil
}

// effectState reads info.final_effect_state and
// info.final_effect_state_actions.
func effectState(d *Definition, info map[string]any) error {
	raw, ok := info["final_effect_state"]
	if !ok {
		if _, has := info["final_effect_state_actions"]; has {
			return fmt.Errorf("%w: info.final_effect_state_actions without info.final_effect_state", ErrDefinition)
		}
		return nil
	}
	s, _ := raw.(string)
	if !effectStates[s] {
		return fmt.Errorf("%w: unknown info.final_effect_state %v", ErrDefinition, raw)
	}
	d.EffectState = s
	if raw, has := info["final_effect_state_actions"]; has {
		list, ok := raw.([]any)
		if !ok || len(list) == 0 {
			return fmt.Errorf("%w: info.final_effect_state_actions is not a list of action names", ErrDefinition)
		}
		for _, a := range list {
			name, _ := a.(string)
			if name == "" {
				return fmt.Errorf("%w: info.final_effect_state_actions is not a list of action names", ErrDefinition)
			}
			d.EffectStateActions = append(d.EffectStateActions, name)
		}
	}
	return nil
}

// sourceUse decides from a path's steps how it uses its start
// (identity-chain-design.md 16.3): a step that takes the start execution
// itself acts from inside it (POSITION) unless its action only reads a
// credential there, which the later steps then use (IDENTITY); an operator
// start is an identity; a start that is only a network source acts from
// that position; a path with neither (a controlled webhook, a runtime) has
// no start object. cred is the step that reads the credential.
func sourceUse(doc, path map[string]any) (use, cred string) {
	actions, _ := doc["actions"].(map[string]any)
	steps, _ := path["steps"].([]any)
	for _, s := range steps {
		step, _ := s.(map[string]any)
		with, _ := step["with"].(map[string]any)
		fromEntry := false
		for _, v := range with {
			if v == "$entry.execution" {
				fromEntry = true
			}
		}
		if !fromEntry {
			continue
		}
		use, _ := step["use"].(string)
		act, _ := actions[use].(map[string]any)
		outputs, _ := act["outputs"].(map[string]any)
		if _, ok := outputs["credential"]; ok {
			if cred == "" {
				cred, _ = step["id"].(string)
			}
			continue
		}
		return SourcePosition, ""
	}
	entry := map[string]bool{}
	ins, _ := path["entry_inputs"].([]any)
	for _, v := range ins {
		if s, ok := v.(string); ok {
			entry[s] = true
		}
	}
	switch {
	case cred != "" || entry["operator"]:
		return SourceIdentity, cred
	case entry["source"]:
		return SourcePosition, ""
	}
	return "", ""
}

// checkReferences validates the static references the planner relies on:
// step actions, goal path references and condition ids.
func checkReferences(d *Definition) error {
	actions, _ := d.Doc["actions"].(map[string]any)
	conds := map[string]bool{}
	if cs, ok := d.Doc["conditions"].([]any); ok {
		for _, c := range cs {
			if m, ok := c.(map[string]any); ok {
				if id, _ := m["id"].(string); id != "" {
					conds[id] = true
				}
			}
		}
	}
	for _, p := range d.Paths {
		steps, _ := p.Doc["steps"].([]any)
		seen := map[string]bool{}
		for i, s := range steps {
			m, ok := s.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: %s step %d is not a mapping", ErrDefinition, p.ID, i)
			}
			sid, _ := m["id"].(string)
			if sid == "" || seen[sid] {
				return fmt.Errorf("%w: %s step %d has a missing or duplicate id", ErrDefinition, p.ID, i)
			}
			seen[sid] = true
			use, _ := m["use"].(string)
			if actions != nil {
				if _, ok := actions[use]; !ok {
					return fmt.Errorf("%w: %s/%s uses unknown action %q", ErrDefinition, p.ID, sid, use)
				}
			}
		}
	}
	var walkErr error
	walk(d.Doc["goal"], func(m map[string]any) {
		if pr, ok := m["path_result"].(string); ok && walkErr == nil {
			if _, ok := d.pathIndex[pr]; !ok {
				walkErr = fmt.Errorf("%w: goal references unknown path %q", ErrDefinition, pr)
			}
		}
	})
	if walkErr != nil {
		return walkErr
	}
	// condition references only occur in expression positions; arguments
	// inside `with` are data and may legitimately be named "condition".
	for _, name := range wire.SortedKeys(actions) {
		a, _ := actions[name].(map[string]any)
		for _, field := range []string{"requires", "confirmation_requires", "confirmation_correlation", "entry_permission_requirement"} {
			walkExpr(a[field], func(m map[string]any) {
				if c, ok := m["condition"].(string); ok && walkErr == nil && !conds[c] {
					walkErr = fmt.Errorf("%w: action %s references unknown condition %q", ErrDefinition, name, c)
				}
			})
		}
	}
	return walkErr
}

// walkExpr visits the expression nodes of a DSL expression, without
// descending into `with` arguments of checks.
func walkExpr(v any, fn func(map[string]any)) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	fn(m)
	for _, k := range []string{"all", "any"} {
		if list, ok := m[k].([]any); ok {
			for _, e := range list {
				walkExpr(e, fn)
			}
		}
	}
	walkExpr(m["not"], fn)
	if ba, ok := m["by_action"].(map[string]any); ok {
		for _, k := range wire.SortedKeys(ba) {
			walkExpr(ba[k], fn)
		}
	}
}

func walk(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x)
		for _, k := range wire.SortedKeys(x) {
			walk(x[k], fn)
		}
	case []any:
		for _, e := range x {
			walk(e, fn)
		}
	}
}

func (c *Catalog) loadDefault() error {
	raw, err := contract.Policy("scope.json")
	if err != nil {
		return err
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		return err
	}
	paths, _ := v.(map[string]any)["paths"].([]any)
	seen := map[Key]bool{}
	for _, p := range paths {
		m := p.(map[string]any)
		id, _ := m["id"].(string)
		pid, _ := m["path_id"].(string)
		k := Key{DefinitionRef: "builtin:" + id, PathID: pid}
		d := c.ByRef[k.DefinitionRef]
		if d == nil {
			return fmt.Errorf("default_selection_invalid: unknown definition %s", k.DefinitionRef)
		}
		if _, ok := d.Path(pid); !ok {
			return fmt.Errorf("default_selection_invalid: unknown path %s", k)
		}
		if seen[k] {
			return fmt.Errorf("default_selection_invalid: duplicate key %s", k)
		}
		seen[k] = true
		c.Default = append(c.Default, k)
	}
	return nil
}

// LockFiles are the policy files the built-in source lock pins besides the
// definitions (controller-catalog.json: the built-in controller behavior
// catalog).
var LockFiles = []string{"scope.json", "model-plan.json", ControllerCatalogFile, CloudScopeFile}

// ControllerCatalogFile is the built-in controller behavior catalog.
const ControllerCatalogFile = "controller-catalog.json"

// VerifySourceLock checks that the source lock names exactly the given files
// (path -> bytes) with their SHA-256 digests.
func VerifySourceLock(lock []byte, files map[string][]byte) error {
	v, err := wire.Decode(lock, wire.Limits{})
	if err != nil {
		return fmt.Errorf("source_lock_invalid: %v", err)
	}
	doc, _ := v.(map[string]any)
	if doc["format"] != "kubeseek.builtin-source-lock.v1" {
		return errors.New("source_lock_invalid: format")
	}
	pinned, _ := doc["files"].(map[string]any)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		want, _ := pinned[name].(string)
		if got := wire.SHA256Hex(files[name]); want != got {
			return fmt.Errorf("source_lock_mismatch: %s has sha256 %s, the lock pins %q", name, got, want)
		}
	}
	for _, name := range wire.SortedKeys(pinned) {
		if _, ok := files[name]; !ok {
			return fmt.Errorf("source_lock_mismatch: %s is pinned but not embedded", name)
		}
	}
	return nil
}

// DeclaredPaths counts declared paths over all built-in definitions.
func (c *Catalog) DeclaredPaths(namespace string) int {
	n := 0
	for _, d := range c.Definitions {
		if d.Namespace == namespace {
			n += len(d.Paths)
		}
	}
	return n
}

// Selection is a resolved, ordered selection of paths.
type Selection struct {
	Mode string
	Keys []Key
	Doc  map[string]any // canonical selection document recorded in reports
}

// Selected returns the selected path ids per definition, in definition order.
func (s *Selection) Selected(c *Catalog) []*SelectedDefinition {
	idx := map[string]*SelectedDefinition{}
	for _, k := range s.Keys {
		sd := idx[k.DefinitionRef]
		if sd == nil {
			sd = &SelectedDefinition{Definition: c.ByRef[k.DefinitionRef]}
			idx[k.DefinitionRef] = sd
		}
		sd.PathIDs = append(sd.PathIDs, k.PathID)
	}
	var out []*SelectedDefinition
	for _, d := range c.Definitions {
		if sd := idx[d.Ref]; sd != nil {
			// keep declared path order inside a definition
			sort.SliceStable(sd.PathIDs, func(i, j int) bool {
				a, _ := d.Path(sd.PathIDs[i])
				b, _ := d.Path(sd.PathIDs[j])
				return a.Index < b.Index
			})
			out = append(out, sd)
		}
	}
	return out
}

// SelectedDefinition groups the selected paths of one definition.
type SelectedDefinition struct {
	Definition *Definition
	PathIDs    []string
}

// Complete reports whether every declared path of the definition is selected.
func (s *SelectedDefinition) Complete() bool { return len(s.PathIDs) == len(s.Definition.Paths) }

// ResolveSelection reads an optional selection file. Without a file the
// default is DEFAULT_382 when no user definitions exist and AUTO_CONFIGURED
// otherwise.
func (c *Catalog) ResolveSelection(path string) (*Selection, error) {
	if path == "" {
		hasUser := false
		for _, d := range c.Definitions {
			if d.Namespace != "builtin" {
				hasUser = true
			}
		}
		if hasUser {
			return c.selectMode("AUTO_CONFIGURED", nil)
		}
		return c.selectMode(DefaultMode, nil)
	}
	v, _, err := wire.ReadFile(path, wire.Limits{})
	if err != nil {
		return nil, fmt.Errorf("selection_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("selection_invalid: document is not an object")
	}
	for k := range doc {
		if k != "mode" && k != "keys" {
			return nil, fmt.Errorf("selection_invalid: unknown field %q", k)
		}
	}
	mode, _ := doc["mode"].(string)
	var keys []any
	if mode == "KEYS" {
		keys, ok = doc["keys"].([]any)
		if !ok {
			return nil, errors.New("selection_invalid: KEYS requires a keys array")
		}
	} else if _, has := doc["keys"]; has {
		return nil, fmt.Errorf("selection_invalid: keys are only valid with mode KEYS")
	}
	return c.selectMode(mode, keys)
}

func (c *Catalog) selectMode(mode string, rawKeys []any) (*Selection, error) {
	s := &Selection{Mode: mode}
	switch mode {
	case DefaultMode:
		s.Keys = append(s.Keys, c.Default...)
		s.Doc = map[string]any{"mode": mode}
	case "AUTO_CONFIGURED":
		// built-in DEFAULT_382, then every path of the user definitions
		s.Keys = append(s.Keys, c.Default...)
		for _, d := range c.Definitions {
			if d.Namespace == "builtin" {
				continue
			}
			for _, p := range d.Paths {
				s.Keys = append(s.Keys, Key{DefinitionRef: d.Ref, PathID: p.ID})
			}
		}
		s.Doc = map[string]any{"mode": mode}
	case "KEYS":
		seen := map[Key]bool{}
		var list []any
		for i, rk := range rawKeys {
			m, ok := rk.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("selection_invalid: keys[%d] is not an object", i)
			}
			for f := range m {
				if f != "definition_ref" && f != "path_id" {
					return nil, fmt.Errorf("selection_invalid: keys[%d] has unknown field %q", i, f)
				}
			}
			ref, _ := m["definition_ref"].(string)
			pid, _ := m["path_id"].(string)
			k := Key{DefinitionRef: ref, PathID: pid}
			d := c.ByRef[ref]
			if d == nil {
				return nil, fmt.Errorf("selection_invalid: unknown definition_ref %q", ref)
			}
			if _, ok := d.Path(pid); !ok {
				return nil, fmt.Errorf("selection_invalid: unknown path %s", k)
			}
			if seen[k] {
				continue
			}
			seen[k] = true
			s.Keys = append(s.Keys, k)
			list = append(list, k.Wire())
		}
		if list == nil {
			list = []any{}
		}
		s.Doc = map[string]any{"mode": mode, "keys": list}
	default:
		return nil, fmt.Errorf("selection_invalid: unknown mode %q", mode)
	}
	return s, nil
}

// Wire renders the catalog for the catalog command.
func (c *Catalog) Wire() map[string]any {
	defs := []any{}
	for _, d := range c.Definitions {
		ids := []any{}
		for _, p := range d.Paths {
			ids = append(ids, p.ID)
		}
		defs = append(defs, map[string]any{
			"definition_ref": d.Ref, "namespace": d.Namespace, "definition_profile": d.Profile,
			"id": d.ID, "scenario_no": d.ScenarioNo, "name": d.Name, "schema_version": d.SchemaVersion,
			"scenario_file_sha256": d.FileSHA256, "scenario_sha256": d.SHA256, "path_ids": ids,
		})
	}
	diags := []any{}
	for _, dg := range c.Diagnostics {
		diags = append(diags, dg.Wire())
	}
	def := []any{}
	for _, k := range c.Default {
		def = append(def, k.Wire())
	}
	cloudDef := []any{}
	for _, e := range c.CloudDefault {
		cloudDef = append(cloudDef, e.Key.Wire())
	}
	counts := map[string]any{
		"builtin_definitions": countNS(c, "builtin"), "builtin_declared_paths": c.DeclaredPaths("builtin"),
		"default_selected_paths": len(c.Default), "cloud_selected_paths": len(c.CloudDefault),
	}
	out := map[string]any{
		"format": "kubeseek.scenario-catalog.v1", "definitions": defs, "registration": diags,
		"default_selection": map[string]any{"mode": DefaultMode, "keys": def},
		"cloud_selection":   map[string]any{"keys": cloudDef},
		"counts":            counts,
	}
	return out
}

func countNS(c *Catalog, ns string) int {
	n := 0
	for _, d := range c.Definitions {
		if d.Namespace == ns {
			n++
		}
	}
	return n
}

// IsUserNamespace reports whether a namespace denotes a user directory.
func IsUserNamespace(ns string) bool { return strings.HasPrefix(ns, "user") }
