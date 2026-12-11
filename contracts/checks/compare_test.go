package checks

import (
	"fmt"
	"strings"
	"testing"
)

func mustExample(t *testing.T) *Results {
	t.Helper()
	r, err := Parse(readExample(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func findCheck(r *Results, id string) *Check {
	for i := range r.Checks {
		if r.Checks[i].ID == id {
			return &r.Checks[i]
		}
	}
	return nil
}

func setResult(c *Check, name, result string) {
	for i := range c.Objects {
		if c.Objects[i].Name == name {
			c.Objects[i].Result = result
		}
	}
}

func dropObject(c *Check, name string) {
	var keep []Object
	for _, o := range c.Objects {
		if o.Name != name {
			keep = append(keep, o)
		}
	}
	c.Objects = keep
}

func render(g []Change) string {
	var out []string
	for _, c := range g {
		out = append(out, fmt.Sprintf("%s %s/%s/%s %s>%s", c.Check, c.Kind, c.Namespace, c.Name, c.Old, c.New))
	}
	return strings.Join(out, "; ")
}

func TestCompare(t *testing.T) {
	older, newer := mustExample(t), mustExample(t)
	if c := Compare(older, newer); len(c.NewlyFailing)+len(c.Resolved)+len(c.Decided)+len(c.BecameUnknown)+len(c.Gone) != 0 || c.CatalogChanged {
		t.Fatalf("same file: %+v", c)
	}

	// the older file knew run-as-non-root by the ID that is now its alias,
	// and its objects had other uids (made again): no change
	old := findCheck(older, "pod.run-as-non-root")
	old.ID, old.Aliases = "pod.run-as-nonroot", nil
	for i := range old.Objects {
		old.Objects[i].UID = "made-again-" + old.Objects[i].UID
	}
	older.CatalogSHA256 = "other"

	p := findCheck(newer, "pod.privileged")
	setResult(p, "api", Pass) // failing → passing
	setResult(p, "web", Fail) // passing → failing
	dropObject(p, "cleanup")  // failing → absent
	p.Objects = append(p.Objects, Object{UID: "n1", Kind: "Deployment", Namespace: p.Objects[0].Namespace, Name: "new-fail", Result: Fail})
	p.Objects = append(p.Objects, Object{UID: "n2", Kind: "Deployment", Namespace: p.Objects[0].Namespace, Name: "new-pass", Result: Pass})
	setResult(findCheck(newer, "pod.host-ports"), "api", Pass)        // unknown → passing
	setResult(findCheck(newer, "image.unpinned-tag"), "web", Unknown) // passing → unknown
	dropObject(findCheck(newer, "ns.no-network-policy"), "batch")     // passing → absent
	dropObject(findCheck(newer, "pod.host-ports"), "web")             // unknown → absent

	c := Compare(older, newer)
	if !c.CatalogChanged {
		t.Fatal("catalog change not seen")
	}
	for name, got := range map[string][2]string{
		"newly failing":  {render(c.NewlyFailing), "pod.privileged Deployment/shop/new-fail >FAIL; pod.privileged Deployment/shop/web PASS>FAIL"},
		"resolved":       {render(c.Resolved), "pod.privileged CronJob/batch/cleanup FAIL>; pod.privileged Deployment/shop/api FAIL>PASS"},
		"decided":        {render(c.Decided), "pod.host-ports Deployment/shop/api UNKNOWN>PASS"},
		"became unknown": {render(c.BecameUnknown), "image.unpinned-tag Deployment/shop/web PASS>UNKNOWN"},
		"gone":           {render(c.Gone), "ns.no-network-policy Namespace//batch PASS>; pod.host-ports Deployment/shop/web UNKNOWN>"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s:\n got %s\nwant %s", name, got[0], got[1])
		}
	}
}
