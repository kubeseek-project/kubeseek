package engine

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// applyJSONPatch applies an RFC 6902 patch (add, remove, replace, test) to
// a copy of doc, the way the API server applies an admission webhook's
// JSONPatch response to the request object. Any failing operation fails the
// whole patch (the API server then rejects the request).
func applyJSONPatch(doc any, patch any) (any, error) {
	ops, ok := patch.([]any)
	if !ok {
		return nil, fmt.Errorf("patch_not_a_list")
	}
	out := wire.Clone(toWire(doc))
	for i, o := range ops {
		om, ok := o.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("operation_%d_invalid", i)
		}
		path, _ := om["path"].(string)
		toks, err := pointer(path)
		if err != nil {
			return nil, fmt.Errorf("operation_%d_%v", i, err)
		}
		op, _ := om["op"].(string)
		switch op {
		case "add", "replace":
			v, has := om["value"]
			if !has {
				return nil, fmt.Errorf("operation_%d_value_missing", i)
			}
			out, err = setAt(out, toks, wire.Clone(toWire(v)), op == "add")
		case "remove":
			out, err = removeAt(out, toks)
		case "test":
			cur, e := getAt(out, toks)
			if e != nil {
				err = e
			} else if !wire.Equal(toWire(cur), toWire(om["value"])) {
				err = fmt.Errorf("test_failed")
			}
		default:
			err = fmt.Errorf("op_not_supported:%s", op)
		}
		if err != nil {
			return nil, fmt.Errorf("operation_%d_%v", i, err)
		}
	}
	return out, nil
}

func pointer(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("path_invalid")
	}
	parts := strings.Split(p[1:], "/")
	for i, s := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	return parts, nil
}

func arrayIndex(tok string, n int, allowEnd bool) (int, error) {
	if allowEnd && tok == "-" {
		return n, nil
	}
	i, err := strconv.Atoi(tok)
	if err != nil || i < 0 || (tok != "0" && strings.HasPrefix(tok, "0")) {
		return 0, fmt.Errorf("index_invalid")
	}
	if i > n || (!allowEnd && i == n) {
		return 0, fmt.Errorf("index_out_of_range")
	}
	return i, nil
}

func getAt(doc any, toks []string) (any, error) {
	cur := doc
	for _, t := range toks {
		switch c := cur.(type) {
		case map[string]any:
			v, ok := c[t]
			if !ok {
				return nil, fmt.Errorf("path_not_found")
			}
			cur = v
		case []any:
			i, err := arrayIndex(t, len(c), false)
			if err != nil {
				return nil, err
			}
			cur = c[i]
		default:
			return nil, fmt.Errorf("path_not_found")
		}
	}
	return cur, nil
}

// setAt adds (insert) or replaces the value at toks; the parent must exist.
func setAt(doc any, toks []string, v any, insert bool) (any, error) {
	if len(toks) == 0 {
		return v, nil
	}
	parent, err := getAt(doc, toks[:len(toks)-1])
	if err != nil {
		return nil, err
	}
	last := toks[len(toks)-1]
	switch p := parent.(type) {
	case map[string]any:
		if _, ok := p[last]; !ok && !insert {
			return nil, fmt.Errorf("path_not_found")
		}
		p[last] = v
		return doc, nil
	case []any:
		i, err := arrayIndex(last, len(p), insert)
		if err != nil {
			return nil, err
		}
		var np []any
		if insert {
			np = append(append(append([]any{}, p[:i]...), v), p[i:]...)
		} else {
			np = append([]any{}, p...)
			np[i] = v
		}
		return setAt(doc, toks[:len(toks)-1], np, false)
	}
	return nil, fmt.Errorf("path_not_found")
}

func removeAt(doc any, toks []string) (any, error) {
	if len(toks) == 0 {
		return nil, fmt.Errorf("remove_root")
	}
	parent, err := getAt(doc, toks[:len(toks)-1])
	if err != nil {
		return nil, err
	}
	last := toks[len(toks)-1]
	switch p := parent.(type) {
	case map[string]any:
		if _, ok := p[last]; !ok {
			return nil, fmt.Errorf("path_not_found")
		}
		delete(p, last)
		return doc, nil
	case []any:
		i, err := arrayIndex(last, len(p), false)
		if err != nil {
			return nil, err
		}
		np := append(append([]any{}, p[:i]...), p[i+1:]...)
		return setAt(doc, toks[:len(toks)-1], np, false)
	}
	return nil, fmt.Errorf("path_not_found")
}
