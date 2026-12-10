package collect

import (
	"fmt"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Field allow-lists. A projection keeps only the listed paths of an API
// object; everything else is dropped. Path syntax (the notation of
// docs/input-contract.md):
//
//   - segments are joined with "."; a key that is not an identifier is
//     written ["kubernetes.io/config.mirror"]
//   - list elements are not marked: "spec.containers.name" is the name of
//     every container
//   - {a,b} is a choice of one segment
//   - the last segment keeps the whole value below it
//   - a trailing "@" keeps only the presence of an object ({})
type node struct {
	children map[string]*node
	whole    bool // keep the value as it is
	presence bool // keep {} when the value is an object
}

func newTree(paths ...string) *node {
	root := &node{children: map[string]*node{}}
	for _, p := range paths {
		for _, segs := range expand(splitPath(p)) {
			root.add(segs)
		}
	}
	return root
}

func (n *node) add(segs []string) {
	cur := n
	for i, s := range segs {
		presence := false
		if i == len(segs)-1 && strings.HasSuffix(s, "@") {
			s, presence = strings.TrimSuffix(s, "@"), true
		}
		next := cur.children[s]
		if next == nil {
			next = &node{children: map[string]*node{}}
			cur.children[s] = next
		}
		if i == len(segs)-1 {
			if presence {
				next.presence = !next.whole
			} else {
				next.whole, next.presence = true, false
			}
		}
		cur = next
	}
}

// splitPath splits on dots outside ["..."] keys.
func splitPath(p string) []string {
	var out []string
	for p != "" {
		if strings.HasPrefix(p, "[\"") {
			end := strings.Index(p, "\"]")
			if end < 0 {
				panic(fmt.Sprintf("collect: unterminated key in path %q", p))
			}
			out = append(out, p[2:end])
			p = strings.TrimPrefix(p[end+2:], ".")
			continue
		}
		i := strings.IndexAny(p, ".[")
		if i < 0 {
			out = append(out, p)
			break
		}
		// a brace group may hold dots
		if j := strings.IndexByte(p, '{'); j >= 0 && j < i {
			k := strings.IndexByte(p, '}')
			rest := p[k+1:]
			out = append(out, p[:k+1])
			p = strings.TrimPrefix(rest, ".")
			continue
		}
		out = append(out, p[:i])
		p = p[i:]
		p = strings.TrimPrefix(p, ".")
	}
	return out
}

// expand resolves {a,b} choices into every combination.
func expand(segs []string) [][]string {
	out := [][]string{nil}
	for _, s := range segs {
		alts := []string{s}
		if strings.HasPrefix(s, "{") && strings.Contains(s, "}") {
			end := strings.IndexByte(s, '}')
			suffix := s[end+1:]
			alts = nil
			for _, a := range strings.Split(s[1:end], ",") {
				alts = append(alts, a+suffix)
			}
		}
		var next [][]string
		for _, prefix := range out {
			for _, a := range alts {
				next = append(next, append(append([]string(nil), prefix...), a))
			}
		}
		out = next
	}
	return out
}

// keep returns the projection of v under the tree (ok false: nothing kept).
func (n *node) keep(v any) (any, bool) {
	switch {
	case n.whole:
		return wire.Clone(v), true
	case n.presence:
		if _, isMap := v.(map[string]any); isMap {
			return map[string]any{}, true
		}
		return nil, false
	}
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, child := range n.children {
			cv, present := x[k]
			if !present {
				continue
			}
			if kept, ok := child.keep(cv); ok {
				out[k] = kept
			}
		}
		return out, true
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if kept, ok := n.keep(e); ok {
				out = append(out, kept)
			}
		}
		return out, true
	}
	return nil, false // a scalar where the list expects an object
}

// prefixed joins prefix to every path.
func prefixed(prefix string, paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = prefix + p
	}
	return out
}
