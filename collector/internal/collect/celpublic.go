package collect

import (
	"strings"
	"unicode/utf8"
)

// Public CEL (profile vap-public-cel-v1, on by default): an admission policy expression is published when every string
// literal in it is in the public vocabulary below and it has no bytes
// literal. Field paths, operators, numbers, booleans and null are structure,
// not values. Anything the scanner cannot read with certainty — comments,
// raw, triple-quoted or bytes strings, escapes other than the simple ones,
// characters outside the operator set — withholds the expression. The
// published text is re-emitted from the tokens, so comments and layout never
// leave the cluster.

// publicCELLiterals is the public vocabulary: Kubernetes names every cluster
// shares.
var publicCELLiterals = func() map[string]bool {
	m := map[string]bool{"": true}
	for _, s := range strings.Fields(`
	true false CREATE UPDATE DELETE CONNECT Pod Namespace ServiceAccount ConfigMap Secret Role ClusterRole
	RoleBinding ClusterRoleBinding Deployment DaemonSet StatefulSet ReplicaSet Job CronJob
	v1 apps/v1 batch/v1 rbac.authorization.k8s.io/v1 RuntimeDefault Localhost Unconfined linux windows
	Always Never IfNotPresent OnFailure ClusterFirst Default ClusterFirstWithHostNet None TCP UDP SCTP
	system:authenticated system:unauthenticated system:serviceaccounts pods secrets serviceaccounts namespaces
	get list watch create update patch delete deletecollection bind escalate impersonate
	cpu memory ephemeral-storage requests.cpu requests.memory File FallbackToLogsOnError PreemptLowerPriority
	default-scheduler pod-template-hash TokenRequest authentication.k8s.io/v1
	authentication.kubernetes.io/credential-id authentication.kubernetes.io/pod-name
	authentication.kubernetes.io/pod-uid authentication.kubernetes.io/node-name authentication.kubernetes.io/node-uid
	`) {
		m[s] = true
	}
	return m
}()

const maxPublicCEL = 8192

// publicCEL returns the canonical text of src when it may be published.
func publicCEL(src string) (string, bool) {
	if len(src) > maxPublicCEL || !utf8.ValidString(src) || strings.TrimSpace(src) == "" {
		return "", false
	}
	type tok struct {
		word bool
		text string
	}
	var toks []tok
	isLetter := func(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"' || c == '\'':
			if strings.HasPrefix(src[i:], strings.Repeat(string(c), 3)) {
				return "", false // triple-quoted
			}
			var sb strings.Builder
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				switch src[j] {
				case '\n', '\r':
					return "", false
				case '\\':
					if j+1 >= len(src) {
						return "", false
					}
					j++
					switch src[j] {
					case '\\', '\'', '"':
						sb.WriteByte(src[j])
					default:
						return "", false // \n, \x.., \u.. and the rest: never a public word
					}
				default:
					sb.WriteByte(src[j])
				}
			}
			if j >= len(src) || !publicCELLiterals[sb.String()] {
				return "", false
			}
			toks = append(toks, tok{true, `"` + sb.String() + `"`})
			i = j + 1
		case isLetter(c):
			j := i
			for j < len(src) && (isLetter(src[j]) || isDigit(src[j])) {
				j++
			}
			if j < len(src) && (src[j] == '"' || src[j] == '\'') {
				return "", false // r"..", b"..": raw or bytes string
			}
			toks = append(toks, tok{true, src[i:j]})
			i = j
		case isDigit(c):
			j := i + 1
			if c == '0' && j < len(src) && (src[j] == 'x' || src[j] == 'X') {
				j++
				for j < len(src) && (isDigit(src[j]) || strings.IndexByte("abcdefABCDEF", src[j]) >= 0) {
					j++
				}
			} else {
				for j < len(src) && isDigit(src[j]) {
					j++
				}
				if j+1 < len(src) && src[j] == '.' && isDigit(src[j+1]) {
					j++
					for j < len(src) && isDigit(src[j]) {
						j++
					}
				}
				if j < len(src) && (src[j] == 'e' || src[j] == 'E') {
					k := j + 1
					if k < len(src) && (src[k] == '+' || src[k] == '-') {
						k++
					}
					if k >= len(src) || !isDigit(src[k]) {
						return "", false
					}
					for j = k; j < len(src) && isDigit(src[j]); j++ {
					}
				}
			}
			if j < len(src) && (src[j] == 'u' || src[j] == 'U') {
				j++
			}
			if j < len(src) && (isLetter(src[j]) || isDigit(src[j]) || src[j] == '"' || src[j] == '\'') {
				return "", false
			}
			toks = append(toks, tok{true, src[i:j]})
			i = j
		default:
			if strings.HasPrefix(src[i:], "//") {
				return "", false // comment
			}
			if i+1 < len(src) {
				switch two := src[i : i+2]; two {
				case "&&", "||", "==", "!=", "<=", ">=":
					toks = append(toks, tok{false, two})
					i += 2
					continue
				}
			}
			if strings.IndexByte("!<>+-*/%.()[]{},?:", c) < 0 {
				return "", false
			}
			toks = append(toks, tok{false, string(c)})
			i++
		}
	}
	var sb strings.Builder
	for k, t := range toks {
		if k > 0 && t.word && toks[k-1].word {
			sb.WriteByte(' ')
		}
		sb.WriteString(t.text)
	}
	return sb.String(), true
}
