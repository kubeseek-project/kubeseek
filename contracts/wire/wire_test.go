package wire

import (
	"os"
	"strings"
	"testing"
)

func TestCanonicalVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := Decode(raw, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range v.([]any) {
		m := e.(map[string]any)
		text := m["canonical_utf8"].(string)
		want := m["sha256"].(string)
		if got := SHA256Hex([]byte(text)); got != want {
			t.Fatalf("vector bytes %q: sha %s want %s", text, got, want)
		}
		parsed, err := Decode([]byte(text), Limits{})
		if err != nil {
			t.Fatalf("decode %q: %v", text, err)
		}
		c, err := Canonical(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if string(c) != text {
			t.Fatalf("canonical %q != %q", c, text)
		}
	}
}

func TestFloatRepr(t *testing.T) {
	cases := map[float64]string{
		1: "1.0", 0.5: "0.5", 1e16: "1e+16", 1e15: "1000000000000000.0",
		0.0001: "0.0001", 0.00001: "1e-05", 123.456: "123.456", -2.5e-7: "-2.5e-07",
		1.5e300: "1.5e+300",
	}
	x, y := 0.1, 0.2
	cases[x+y] = "0.30000000000000004" // runtime addition, not constant folded
	for f, want := range cases {
		got, err := FormatFloat(f)
		if err != nil || got != want {
			t.Errorf("FormatFloat(%v)=%q,%v want %q", f, got, err, want)
		}
	}
}

func TestNumbersStayDistinct(t *testing.T) {
	a, _ := Decode([]byte(`{"x":1}`), Limits{})
	b, _ := Decode([]byte(`{"x":1.0}`), Limits{})
	if Equal(a, b) {
		t.Fatal("1 and 1.0 must differ")
	}
	big, err := Decode([]byte(`123456789012345678901234567890`), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := Canonical(big); string(c) != "123456789012345678901234567890" {
		t.Fatalf("big int lost precision: %s", c)
	}
	n, _ := Decode([]byte(`-0`), Limits{})
	if c, _ := Canonical(n); string(c) != "0" {
		t.Fatalf("-0 integer should canonicalize to 0, got %s", c)
	}
}

func TestDecodeLimits(t *testing.T) {
	if _, err := Decode([]byte(`{"a":1,"a":2}`), Limits{}); err == nil {
		t.Fatal("duplicate keys accepted")
	}
	deep := strings.Repeat("[", 130) + strings.Repeat("]", 130)
	if _, err := Decode([]byte(deep), Limits{}); err == nil {
		t.Fatal("depth limit not enforced")
	}
	if _, err := Decode([]byte(`[1,2,3]`), Limits{MaxVisits: 3}); err == nil {
		t.Fatal("visit limit not enforced")
	}
	if _, err := Decode([]byte(`{} {}`), Limits{}); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestSeal(t *testing.T) {
	doc := map[string]any{"b": []any{}, "a": nil}
	if _, err := Seal(doc); err != nil {
		t.Fatal(err)
	}
	if err := VerifySeal(doc); err != nil {
		t.Fatal(err)
	}
	doc["a"] = false
	if err := VerifySeal(doc); err == nil {
		t.Fatal("tampered document verified")
	}
}

func TestIndented(t *testing.T) {
	v := map[string]any{"b": []any{NewInt(1), map[string]any{}}, "a": []any{}}
	got, _ := Indented(v)
	want := "{\n  \"a\": [],\n  \"b\": [\n    1,\n    {}\n  ]\n}\n"
	if string(got) != want {
		t.Fatalf("got %q", got)
	}
}
