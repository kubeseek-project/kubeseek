package catalog

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

var refRE = regexp.MustCompile(`^\$bindings\.([A-Za-z0-9_]+)((?:\.[A-Za-z0-9_]+)*)$`)

// TestUsageCatalog writes a source/field/operation usage catalog derived
// from the built-in YAML to $USAGE_OUT. Analysis aid only.
func TestUsageCatalog(t *testing.T) {
	out := os.Getenv("USAGE_OUT")
	if out == "" {
		t.Skip("USAGE_OUT not set")
	}
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	type srcInfo struct {
		Decls       int
		States      map[string]int
		Where       map[string]int
		FieldsUsed  map[string]int
		Checks      map[string]int
		ActionNames map[string]int
		Extra       map[string]int
	}
	srcs := map[string]*srcInfo{}
	get := func(s string) *srcInfo {
		if srcs[s] == nil {
			srcs[s] = &srcInfo{States: map[string]int{}, Where: map[string]int{}, FieldsUsed: map[string]int{}, Checks: map[string]int{}, ActionNames: map[string]int{}, Extra: map[string]int{}}
		}
		return srcs[s]
	}
	opArgs := map[string]map[string]int{}
	selected := map[string]map[string]bool{} // def -> actions used by default paths
	for _, k := range c.Default {
		d := c.ByRef[k.DefinitionRef]
		p, _ := d.Path(k.PathID)
		if selected[d.Ref] == nil {
			selected[d.Ref] = map[string]bool{}
		}
		for _, s := range p.Doc["steps"].([]any) {
			selected[d.Ref][s.(map[string]any)["use"].(string)] = true
		}
	}
	for _, d := range c.Definitions {
		actions, _ := d.Doc["actions"].(map[string]any)
		for aname, av := range actions {
			if !selected[d.Ref][aname] {
				continue
			}
			a := av.(map[string]any)
			bsrc := map[string]string{}
			b, _ := a["bindings"].(map[string]any)
			for bname, bv := range b {
				bm, _ := bv.(map[string]any)
				from, _ := bm["from"].(string)
				if from == "" {
					continue
				}
				bsrc[bname] = from
				si := get(from)
				si.Decls++
				si.ActionNames[strings.TrimSuffix(aname, "")]++
				if st, ok := bm["state"].(string); ok {
					si.States[st]++
				}
				for k := range bm {
					if k != "from" && k != "state" && k != "select" && k != "where" {
						si.Extra[k]++
					}
				}
				if ws, ok := bm["where"].([]any); ok {
					for _, w := range ws {
						wm, _ := w.(map[string]any)
						f, _ := wm["field"].(string)
						var ops []string
						for k, v := range wm {
							if k == "field" {
								continue
							}
							val := ""
							if s, ok := v.(string); ok && strings.HasPrefix(s, "$") {
								val = s
							} else {
								val = string(wire.MustCanonical(v))
							}
							ops = append(ops, k+"="+val)
						}
						sort.Strings(ops)
						si.Where[f+" "+strings.Join(ops, ",")]++
					}
				}
			}
			// field usage of bindings anywhere in the action
			var walk func(v any, ctx string)
			walk = func(v any, ctx string) {
				switch x := v.(type) {
				case string:
					if m := refRE.FindStringSubmatch(x); m != nil {
						if from, ok := bsrc[m[1]]; ok {
							get(from).FieldsUsed[strings.TrimPrefix(m[2], ".")+" @"+ctx]++
						}
					}
				case map[string]any:
					for k, e := range x {
						walk(e, ctx)
						_ = k
					}
				case []any:
					for _, e := range x {
						walk(e, ctx)
					}
				}
			}
			walk(a["requests"], "requests")
			walk(a["outputs"], "outputs")
			walk(a["states"], "states")
			walk(a["bindings"], "bindings")
			checks, _ := a["checks"].(map[string]any)
			for _, cv := range checks {
				cm := cv.(map[string]any)
				op, _ := cm["check"].(string)
				with, _ := cm["with"].(map[string]any)
				if opArgs[op] == nil {
					opArgs[op] = map[string]int{}
				}
				for arg, v := range with {
					desc := arg
					if s, ok := v.(string); ok && strings.HasPrefix(s, "$") {
						parts := strings.SplitN(strings.TrimPrefix(s, "$"), ".", 3)
						desc += "=" + "$" + parts[0]
						if parts[0] == "bindings" && len(parts) > 1 {
							desc += "(" + bsrc[parts[1]] + ")"
						}
					} else {
						desc += "=literal:" + wire.TypeName(v)
					}
					opArgs[op][desc]++
					if s, ok := v.(string); ok {
						if m := refRE.FindStringSubmatch(s); m != nil {
							if from, ok := bsrc[m[1]]; ok {
								get(from).Checks[op+"."+arg]++
							}
						}
					}
				}
				walk(with, "check:"+op)
			}
		}
	}
	doc := map[string]any{}
	for k, v := range srcs {
		doc[k] = map[string]any{"decls": v.Decls, "states": toAny(v.States), "where": toAny(v.Where), "fields_used": toAny(v.FieldsUsed),
			"checks": toAny(v.Checks), "extra_keys": toAny(v.Extra), "actions": len(v.ActionNames)}
	}
	ops := map[string]any{}
	for k, v := range opArgs {
		ops[k] = toAny(v)
	}
	b, _ := wire.Indented(map[string]any{"sources": doc, "operations": ops})
	_ = os.WriteFile(out, b, 0o600)
}

func toAny(m map[string]int) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}
