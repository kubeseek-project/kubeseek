package checks

import (
	"fmt"
	"sort"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
)

// Links are the paths that hold (TRUE) in a linked scenario report, by
// the uid of every object their witnesses or fix points name
// (docs/posture-checks-design.md 5.3). A failing check object lists the
// paths that name it or one of its Pods. The links are a reference only:
// they change no check result and no path result.
type Links struct {
	// SHA256 is the digest of the report file bytes (report_sha256)
	SHA256 string
	byUID  map[string][]string
}

// LinkError is a report that cannot be linked (an input error).
type LinkError struct{ Msg string }

func (e *LinkError) Error() string { return "report_link: " + e.Msg }

// ParseLinks reads the paths of a stored scenario report. The report must
// have been computed from the same snapshot and supplement (supplement ""
// when the check run has none).
func ParseLinks(doc map[string]any, fileSHA, snapshotSHA, supplementSHA string) (*Links, error) {
	if s, _ := doc["snapshot_sha256"].(string); s != snapshotSHA {
		return nil, &LinkError{fmt.Sprintf("the report is for snapshot %q, the checks read %q", s, snapshotSHA)}
	}
	sup, _ := doc["supplement_sha256"].(string)
	if sup != supplementSHA {
		return nil, &LinkError{fmt.Sprintf("the report is for supplement %q, the checks read %q", sup, supplementSHA)}
	}
	l := &Links{SHA256: fileSHA, byUID: map[string][]string{}}
	results, _ := doc["results"].([]any)
	for _, rv := range results {
		r, _ := rv.(map[string]any)
		sid, _ := r["id"].(string)
		paths, _ := r["paths"].([]any)
		for _, pv := range paths {
			p, _ := pv.(map[string]any)
			pid, _ := p["id"].(string)
			if sid == "" || pid == "" || !isTrue(p["result"]) {
				continue
			}
			id := sid + "/" + pid
			uids := map[string]bool{}
			cands, _ := p["candidates"].([]any)
			for _, cv := range cands {
				if c, _ := cv.(map[string]any); c != nil && isTrue(c["result"]) {
					collectUIDs(c, uids)
				}
			}
			wc, _ := p["witness_coverage"].(map[string]any)
			collectUIDs(wc["fix_points"], uids)
			for uid := range uids {
				l.byUID[uid] = append(l.byUID[uid], id)
			}
		}
	}
	for uid, ids := range l.byUID {
		sort.Strings(ids)
		l.byUID[uid] = dedup(ids)
	}
	return l, nil
}

func isTrue(v any) bool {
	m, _ := v.(map[string]any)
	b, _ := m["value"].(bool)
	return b
}

// collectUIDs gathers every "uid" value in a report subtree.
func collectUIDs(v any, into map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if s, ok := e.(string); ok && k == "uid" && s != "" {
				into[s] = true
			}
			collectUIDs(e, into)
		}
	case []any:
		for _, e := range x {
			collectUIDs(e, into)
		}
	}
}

func dedup(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// link sets the paths of a failing object from the uids of the object and
// its Pods. Without links it returns the object as it is.
func (l *Links) link(o ch.Object, uids []string) ch.Object {
	if l == nil || o.Result != ch.Fail {
		return o
	}
	var ids []string
	for _, uid := range uids {
		ids = append(ids, l.byUID[uid]...)
	}
	sort.Strings(ids)
	o.Paths = append([]string{}, dedup(ids)...)
	return o
}
