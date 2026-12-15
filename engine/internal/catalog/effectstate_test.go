package catalog

import (
	"slices"
	"strings"
	"testing"
)

// The built-in scenarios declare the attacker state their effect gives
// (identity-chain-design.md 16.2); the rest declare none.
func TestBuiltinEffectStates(t *testing.T) {
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range c.Definitions {
		if d.EffectState != "" {
			got[d.EffectState] = append(got[d.EffectState], strings.TrimPrefix(d.ID, "KubeSeek-"))
		}
	}
	want := map[string]string{
		EffectStateAdmin:            "001 075",
		EffectStateWorkloadPosition: "002 006 008 010 013 016 020 034 035 036 046 062 066 068",
		EffectStateNodeRoot:         "019 044 045 064",
		EffectStateCredential:       "004 005 009 011 012 014 015 028 038 039 041 047 048 049 050 051 052 061 067 071",
	}
	for st, ids := range want {
		if g := strings.Join(got[st], " "); g != ids {
			t.Errorf("%s: %s", st, g)
		}
	}
	// the steps that obtain a ServiceAccount's token on the way (the paths
	// then read Secrets with it)
	for id, want := range map[string][]string{
		"builtin:KubeSeek-011": {"issue_sa_token"},
		"builtin:KubeSeek-028": {"issue_sa_token", "read_issued_token_secret", "mount_issued_token_secret"},
	} {
		if a := c.ByRef[id].EffectStateActions; !slices.Equal(a, want) {
			t.Errorf("%s actions %v", id, a)
		}
	}
}

// A path takes its start as an identity unless a step acts from inside the
// start execution; reading a token there only hands the API calls a
// credential (047-051 read a host file from a Pod an earlier step made).
func TestBuiltinSourceUse(t *testing.T) {
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"001/p001": SourceIdentity, // operator start
		"014/p001": SourceIdentity, // a new pod reads the file
		"014/p004": SourcePosition, // the start pod reads the file
		"049/p001": SourceIdentity, // token read, exec, token read, exec, file read in that pod
		"064/p001": SourcePosition, // escape from the start
		"044/p001": SourcePosition, // host file write from the start
		"027/p001": SourcePosition, // traffic seen from the start
		"036/p001": "",             // a controlled webhook: no start object
	} {
		ref, pid, _ := strings.Cut(key, "/")
		p, ok := c.ByRef["builtin:KubeSeek-"+ref].Path(pid)
		if !ok {
			t.Fatalf("%s missing", key)
		}
		if p.SourceUse != want {
			t.Errorf("%s: %q, want %q", key, p.SourceUse, want)
		}
	}
	// the credential step: the first step that reads a credential in the
	// start (none for an operator start or a position)
	for key, want := range map[string]bool{"049/p001": true, "001/p001": false, "014/p004": false, "064/p001": false} {
		ref, pid, _ := strings.Cut(key, "/")
		p, _ := c.ByRef["builtin:KubeSeek-"+ref].Path(pid)
		if (p.CredentialStep != "") != want {
			t.Errorf("%s: credential step %q", key, p.CredentialStep)
		}
	}
	if p, _ := c.ByRef["builtin:KubeSeek-049"].Path("p001"); p.CredentialStep != "" {
		steps, _ := p.Doc["steps"].([]any)
		first, _ := steps[0].(map[string]any)
		if first["id"] != p.CredentialStep {
			t.Errorf("049/p001: credential step %s, first step %v", p.CredentialStep, first["id"])
		}
	}
	// every anonymous path (a network source, no operator) acts from that position
	d := c.ByRef["builtin:KubeSeek-016"]
	n := 0
	for _, p := range d.Paths {
		ins, _ := p.Doc["entry_inputs"].([]any)
		if len(ins) == 1 && ins[0] == "source" {
			n++
			if p.SourceUse != SourcePosition {
				t.Errorf("016/%s: %q", p.ID, p.SourceUse)
			}
		}
	}
	if n == 0 {
		t.Fatal("no anonymous 016 path")
	}
}

// A declaration names a known state and declared actions.
func TestEffectStateDeclarations(t *testing.T) {
	raw := string(sampleCase(t))
	at := strings.Index(raw, "\n  name:")
	if at < 0 {
		t.Fatal("sample has no info.name")
	}
	with := func(lines string) string { return raw[:at] + "\n" + lines + raw[at:] }
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{
		"credential":       {with("  final_effect_state: CREDENTIAL"), true},
		"unknown state":    {with("  final_effect_state: ROOT"), false},
		"actions only":     {with("  final_effect_state_actions:\n  - nothing"), false},
		"undeclared":       {with("  final_effect_state: CREDENTIAL\n  final_effect_state_actions:\n  - nothing"), false},
		"actions not list": {with("  final_effect_state: CREDENTIAL\n  final_effect_state_actions: x"), false},
	} {
		err := ValidateDefinition([]byte(c.body))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
