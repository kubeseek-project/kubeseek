package rank

import (
	"reflect"
	"testing"
)

func TestTiersKeepTiesAndDirections(t *testing.T) {
	spec := []Metric{{Name: "a", Dir: Higher}, {Name: "b", Dir: Lower}}
	v := map[string]Vector{
		"x": {2, 5}, "y": {2, 5}, "z": {2, 1}, "w": {1, 0},
	}
	got := Tiers(spec, v)
	want := [][]string{{"z"}, {"x", "y"}, {"w"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tiers = %v, want %v", got, want)
	}
	r := SelectionReason(spec, v, got)
	if r.Status != UniqueTop || r.DecidingMetric != "b" {
		t.Fatalf("reason = %+v", r)
	}
}

func TestSelectionReasonStatuses(t *testing.T) {
	spec := []Metric{{Name: "a", Dir: Higher}}
	if r := SelectionReason(spec, nil, nil); r.Status != Unknown {
		t.Fatalf("empty: %+v", r)
	}
	one := map[string]Vector{"x": {1}}
	if r := SelectionReason(spec, one, Tiers(spec, one)); r.Status != OnlyRanked {
		t.Fatalf("one: %+v", r)
	}
	tied := map[string]Vector{"x": {1}, "y": {1}}
	if r := SelectionReason(spec, tied, Tiers(spec, tied)); r.Status != TiedTop || r.DecidingMetric != "" {
		t.Fatalf("tied: %+v", r)
	}
}

func TestScoreSharesTiers(t *testing.T) {
	s := Score([][]string{{"a", "b"}, {"c"}, {"d"}})
	want := map[string]float64{"a": 1, "b": 1, "c": 0.5, "d": 0}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("score = %v", s)
	}
	if s := Score([][]string{{"a"}}); s["a"] != 1 {
		t.Fatalf("single tier = %v", s)
	}
}
