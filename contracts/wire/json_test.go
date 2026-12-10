package wire

import (
	"encoding/json"
	"testing"
)

// A decoded integer written with encoding/json is the same JSON number,
// however large; a struct with no exported fields would encode as {}.
func TestIntMarshalJSON(t *testing.T) {
	v, err := Decode([]byte(`{"n":3,"big":123456789012345678901234567890,"neg":-7,"list":[0,1]}`), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"big":123456789012345678901234567890,"list":[0,1],"n":3,"neg":-7}`; string(b) != want {
		t.Errorf("json.Marshal %s, want %s", b, want)
	}
	if b, _ := json.Marshal(Int{}); string(b) != "0" {
		t.Errorf("zero Int %s", b)
	}
}
