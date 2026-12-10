package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// DecodeYAML parses exactly one YAML document into wire values. Integers
// and floats stay distinct, duplicate keys and multiple documents are errors.
func DecodeYAML(raw []byte) (any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("yaml_invalid: %w", err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return nil, errors.New("yaml_invalid: multiple documents")
	case !errors.Is(err, io.EOF):
		return nil, fmt.Errorf("yaml_invalid: trailing content: %w", err)
	}
	c := &yconv{visits: 0}
	return c.node(&root, 0)
}

type yconv struct{ visits int }

func (c *yconv) node(n *yaml.Node, depth int) (any, error) {
	c.visits++
	if c.visits > wire.DefaultMaxVisits {
		return nil, errors.New("yaml_invalid: document too complex")
	}
	if depth > 4*wire.DefaultMaxDepth {
		return nil, errors.New("yaml_invalid: document too deep")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, errors.New("yaml_invalid: empty document")
		}
		return c.node(n.Content[0], depth)
	case yaml.AliasNode:
		return c.node(n.Alias, depth+1)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, e := range n.Content {
			v, err := c.node(e, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			kn, vn := n.Content[i], n.Content[i+1]
			if kn.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("yaml_invalid: line %d: non-scalar key", kn.Line)
			}
			if kn.Tag == "!!merge" {
				return nil, fmt.Errorf("yaml_invalid: line %d: merge keys are not supported", kn.Line)
			}
			k := kn.Value
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("yaml_invalid: line %d: duplicate key %q", kn.Line, k)
			}
			v, err := c.node(vn, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case yaml.ScalarNode:
		return scalar(n)
	}
	return nil, fmt.Errorf("yaml_invalid: line %d: unsupported node", n.Line)
}

func scalar(n *yaml.Node) (any, error) {
	switch n.ShortTag() {
	case "!!null":
		return nil, nil
	case "!!bool":
		var b bool
		if err := n.Decode(&b); err != nil {
			return nil, fmt.Errorf("yaml_invalid: line %d: %w", n.Line, err)
		}
		return b, nil
	case "!!int":
		s := strings.ReplaceAll(n.Value, "_", "")
		neg := strings.HasPrefix(s, "-")
		s = strings.TrimLeft(s, "+-")
		base := 10
		switch {
		case strings.HasPrefix(s, "0x"):
			base, s = 16, s[2:]
		case strings.HasPrefix(s, "0o"):
			base, s = 8, s[2:]
		case strings.HasPrefix(s, "0b"):
			base, s = 2, s[2:]
		}
		v, ok := new(big.Int).SetString(s, base)
		if !ok {
			return nil, fmt.Errorf("yaml_invalid: line %d: integer %q", n.Line, n.Value)
		}
		if neg {
			v.Neg(v)
		}
		lit := v.String()
		return wire.ParseNumber(lit)
	case "!!float":
		f, err := strconv.ParseFloat(strings.ReplaceAll(n.Value, "_", ""), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, fmt.Errorf("yaml_invalid: line %d: unsupported float %q", n.Line, n.Value)
		}
		return wire.Float(f), nil
	case "!!str", "!!timestamp", "!!binary":
		return n.Value, nil
	}
	return nil, fmt.Errorf("yaml_invalid: line %d: unsupported tag %s", n.Line, n.Tag)
}
