package ingest

import (
	"sort"
	"strconv"
	"strings"
)

// Command line parsing with Kubernetes (spf13/pflag) syntax.

type flagKind int

const (
	kString flagKind = iota
	kBool
	kInt
	kList  // comma-separated slice; repeating the flag appends
	kArray // repeatable string; one value stays a string
	kMap   // key=bool pairs (feature gates); repeating merges
)

// Flag is one parsed command line flag: every raw value it was given, in
// order (a bool flag without a value has "true").
type Flag struct {
	Name   string
	Values []string
}

// SplitCmdline splits a sensed command line (/proc/<pid>/cmdline joined with
// spaces) into the executable and its arguments. Arguments that contained
// spaces cannot be recovered from the joined form.
func SplitCmdline(cmd string) (string, []string) {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return "", nil
	}
	return f[0], f[1:]
}

// ParseFlags reads long flags ("--name=value", "--name value", "--name").
// boolFlags lists the flags that never take a separate value token. other is
// true when the arguments hold anything that is not a long flag of known
// shape (short flags, positional arguments, bare flags of unknown kind).
func ParseFlags(args []string, boolFlags map[string]bool) (map[string]*Flag, bool) {
	out := map[string]*Flag{}
	other := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") || a == "--" {
			other = true
			continue
		}
		name, val, hasVal := strings.Cut(a[2:], "=")
		if !hasVal {
			switch {
			case boolFlags[name]:
				val = "true"
			case i+1 < len(args) && !strings.HasPrefix(args[i+1], "-"):
				i++
				val = args[i]
			default:
				// a bare flag of unknown kind (a bool flag the table does
				// not list): recorded as given
				val = "true"
			}
		}
		f := out[name]
		if f == nil {
			f = &Flag{Name: name}
			out[name] = f
		}
		f.Values = append(f.Values, val)
	}
	return out, other
}

// normalize renders a flag's values in the
// kubernetes-pflag-normalized-static-v2 shape; ok is false when a value does
// not parse as its kind.
func normalize(kind flagKind, f *Flag) (any, bool) {
	last := f.Values[len(f.Values)-1]
	switch kind {
	case kBool:
		b, err := strconv.ParseBool(last)
		return b, err == nil
	case kInt:
		n, err := strconv.ParseInt(last, 10, 64)
		return n, err == nil
	case kList:
		var out []any
		for _, v := range f.Values {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
		}
		return out, true
	case kArray:
		if len(f.Values) == 1 {
			return last, true
		}
		out := make([]any, len(f.Values))
		for i, v := range f.Values {
			out[i] = v
		}
		return out, true
	case kMap:
		out := map[string]any{}
		for _, v := range f.Values {
			for _, kv := range strings.Split(v, ",") {
				k, b, ok := strings.Cut(strings.TrimSpace(kv), "=")
				if !ok {
					return nil, false
				}
				bv, err := strconv.ParseBool(strings.TrimSpace(b))
				if err != nil {
					return nil, false
				}
				out[strings.TrimSpace(k)] = bv
			}
		}
		return out, true
	}
	return last, true
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
