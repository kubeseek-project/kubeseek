package collect

import "testing"

func TestPublicCEL(t *testing.T) {
	published := map[string]string{
		"object.spec.replicas <= 5":                                            "object.spec.replicas<=5",
		"has(object.spec.hostNetwork) && !object.spec.hostNetwork":             "has(object.spec.hostNetwork)&&!object.spec.hostNetwork",
		"request.operation in ['CREATE', \"UPDATE\"]":                          `request.operation in["CREATE","UPDATE"]`,
		"object.spec.containers.all(c, c.securityContext.privileged == false)": "object.spec.containers.all(c,c.securityContext.privileged==false)",
		"size(object.spec.volumes) < 0x10 && 1.5e3 > 2u":                       "size(object.spec.volumes)<0x10&&1.5e3>2u",
		"object.kind == 'Pod' ? true : null":                                   `object.kind=="Pod"?true:null`,
		"x == ''":                                                              `x==""`,
		"'it\\'s' == x":                                                        "", // literal not public
	}
	for src, want := range published {
		got, ok := publicCEL(src)
		if want == "" {
			if ok {
				t.Errorf("%q published as %q", src, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("%q = %q, %v; want %q", src, got, ok, want)
		}
	}
	for _, src := range []string{
		"object.metadata.labels['team'] == 'payments'", // private literal
		"object.spec.replicas <= 5 // max five",        // comment
		"object.spec.x == r'Pod'",                      // raw string
		"object.spec.x == b'Pod'",                      // bytes
		"object.spec.x == '''Pod'''",                   // triple quoted
		"object.spec.x == 'P\\x6fd'",                   // hex escape
		"object.spec.x == 'Pod\n'",                     // newline in literal
		"object.`spec-x` == 1",                         // quoted field
		"object.spec.x == 'Pod",                        // unterminated
		"object.spec.x == 1e",                          // bad number
		"object.spec.x == 12abc",                       // bad number
		"object.spec.x # 1",                            // unknown character
		"",                                             // empty
	} {
		if got, ok := publicCEL(src); ok {
			t.Errorf("%q published as %q", src, got)
		}
	}
}
