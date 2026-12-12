package htmlreport

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
)

// The "설정 점검" chapter (cli/docs/cli-design.md 3-12, 4): the posture
// check results of the same snapshot, after the attack paths. The page only
// shows what checks.json says; it counts, sorts and words, never judges.

// maxObjects bounds the objects a check's detail lists per result.
const maxObjects = 20

// maxEvidence bounds the evidence lines per object.
const maxEvidence = 4

type checksView struct {
	PSS        string
	CheckRate  rateLine
	ObjectRate rateLine
	NFail      int
	NUnknown   int
	Groups     []groupBar
	Checks     []*checkView
	// LinkNote says why failing objects show no paths (empty: they show
	// the paths stored)
	LinkNote   string
	Frameworks []frameworkView
}

type rateLine struct {
	Pass, Fail, Unknown, NA int
	Rate, Coverage          string
}

type groupBar struct {
	Label                    string
	Fail, Unknown, Pass, NA  int
	FailPct, UnknownPct, Pct int
}

type checkView struct {
	ID, Title, Description, Remediation string
	Group, Level, Severity              string
	Result, ResultLabel, Reason         string
	Basis                               []string
	NFail, NTotal                       int
	HasPaths                            bool
	Failing, Unknown                    []objectView
	MoreFailing, MoreUnknown            int
	UnknownReasons                      []string
	NPass                               int
	Mappings                            []string
}

type objectView struct {
	Label, Pods, Infra string
	Evidence           []string
	MoreEvidence       int
	Paths              []pathLink
}

type pathLink struct {
	Key    string
	Anchor string // empty when the page does not show the path
}

type frameworkView struct {
	Title, Version string
	Summary        ch.FrameworkTally
	Controls       []controlView
	NNotAssessed   int
}

type controlView struct {
	ID, Title, Result, ResultLabel string
	Checks                         []string
}

var resultLabels = map[string]string{
	ch.Pass: "통과", ch.Fail: "실패", ch.Unknown: "판단 불가", ch.NotApplicable: "해당 없음", ch.NotAssessed: "판정하지 않음",
}

var resultOrder = map[string]int{ch.Fail: 0, ch.Unknown: 1, ch.Pass: 2, ch.NotApplicable: 3}

var severityOrder = map[string]int{"HIGH": 0, "MEDIUM": 1, "LOW": 2}

var basisSources = map[string]string{"pss": "PSS", "nsa-cisa": "NSA/CISA", "custom": "사용자 정의"}

var infraLabels = map[string]string{
	"daemonset_host_access": "노드 인프라 (호스트 접근 DaemonSet)",
	"control_plane":         "노드 인프라 (컨트롤 플레인)",
}

// rate is floor(n*100/d) with a percent sign, or a dash for d = 0: a
// failure never rounds up to 100%.
func rate(n, d int) string {
	if d == 0 {
		return "—"
	}
	return fmt.Sprintf("%d%% (%d/%d)", n*100/d, n, d)
}

func newRate(pass, fail, unknown, na int) rateLine {
	return rateLine{Pass: pass, Fail: fail, Unknown: unknown, NA: na,
		Rate: rate(pass, pass+fail), Coverage: rate(pass+fail, pass+fail+unknown)}
}

func reasonText(labels ch.Labels, code *string) string {
	if code == nil {
		return ""
	}
	if t, ok := labels.Reasons[*code]; ok {
		if s := t.Pick("ko"); s != "" {
			return s
		}
	}
	return "이유: " + *code
}

func evidenceText(e ch.Evidence) string {
	var v string
	switch e.ValueState {
	case ch.Absent:
		v = "설정 없음"
	case ch.Withheld:
		v = "가림"
	case ch.NotCollected:
		v = "수집하지 않음"
	default:
		b, err := json.Marshal(e.Observed)
		if err != nil {
			b = []byte(fmt.Sprint(e.Observed))
		}
		v = string(b)
	}
	s := e.Field + " = " + v
	if e.Container != nil && *e.Container != "" {
		s = *e.Container + "  " + s
	}
	return s
}

func objectLabel(o ch.Object) string {
	if o.Namespace != nil && *o.Namespace != "" {
		return o.Kind + " " + *o.Namespace + "/" + o.Name
	}
	return o.Kind + " " + o.Name
}

func newObjectView(o ch.Object, links bool, shown map[string]bool) objectView {
	v := objectView{Label: objectLabel(o)}
	switch {
	case o.Pods != nil:
		v.Pods = fmt.Sprintf("Pod %d개 중 %d개", o.Pods.Total, o.Pods.Fail)
	case o.FromTemplate:
		v.Pods = "템플릿 기준 (Pod 없음)"
	}
	if o.Infrastructure != nil {
		v.Infra = infraLabels[*o.Infrastructure]
		if v.Infra == "" {
			v.Infra = "노드 인프라 (" + *o.Infrastructure + ")"
		}
	}
	for i, e := range o.Evidence {
		if i == maxEvidence {
			v.MoreEvidence = len(o.Evidence) - i
			break
		}
		v.Evidence = append(v.Evidence, evidenceText(e))
	}
	if links {
		for _, p := range o.Paths {
			l := pathLink{Key: p}
			if shown[p] {
				l.Anchor = pathAnchor(p)
			}
			v.Paths = append(v.Paths, l)
		}
	}
	return v
}

// pathAnchor is the element id of a path's section. A scenario id and a
// path id hold no dot, so the slash becomes one (a slash would be
// percent-encoded in the link).
func pathAnchor(key string) string { return "path-" + strings.ReplaceAll(key, "/", ".") }

// buildChecks is the chapter's view. links is false when the checks were
// linked to another report (or to none): then no paths are shown.
func buildChecks(r *ch.Results, links bool, linkNote string, shown map[string]bool) *checksView {
	v := &checksView{LinkNote: linkNote}
	if r.PSSVersion != nil {
		v.PSS = *r.PSSVersion
	}
	s := r.Summary
	v.CheckRate = newRate(s.Checks.Pass, s.Checks.Fail, s.Checks.Unknown, s.Checks.NotApplicable)
	v.ObjectRate = newRate(s.Objects.Pass, s.Objects.Fail, s.Objects.Unknown, 0)
	v.NFail, v.NUnknown = s.Checks.Fail, s.Checks.Unknown

	groups := map[string]*groupBar{}
	var groupIDs []string
	for i := range r.Checks {
		c := &r.Checks[i]
		cv := &checkView{ID: c.ID, Title: c.Title.Pick("ko"), Description: c.Description.Pick("ko"),
			Remediation: c.Remediation.Pick("ko"), Severity: c.Severity, Result: c.Result,
			ResultLabel: resultLabels[c.Result], Reason: reasonText(r.Labels, c.Reason)}
		if t, ok := r.Labels.Groups[c.Group]; ok {
			cv.Group = t.Pick("ko")
		}
		if cv.Group == "" {
			cv.Group = c.Group
		}
		if c.Level != nil {
			cv.Level = "PSS " + *c.Level
		}
		for _, b := range c.Basis {
			src := basisSources[b.Source]
			if src == "" {
				src = b.Source
			}
			ref := strings.TrimSpace(strings.Join([]string{b.Control, b.Section}, " "))
			cv.Basis = append(cv.Basis, strings.TrimSpace(src+" "+quote(ref)))
		}
		fw := make([]string, 0, len(c.Mappings))
		for f := range c.Mappings {
			fw = append(fw, f)
		}
		sort.Strings(fw)
		for _, f := range fw {
			cv.Mappings = append(cv.Mappings, frameworkName(r, f)+" "+strings.Join(c.Mappings[f], ", "))
		}
		reasons := map[string]int{}
		// normal objects first and node infrastructure after them (3a); then
		// objects with paths, then by failing Pods
		objs := append([]ch.Object(nil), c.Objects...)
		sort.SliceStable(objs, func(i, j int) bool {
			a, b := objs[i], objs[j]
			if (a.Infrastructure != nil) != (b.Infrastructure != nil) {
				return b.Infrastructure != nil
			}
			if pa, pb := links && len(a.Paths) > 0, links && len(b.Paths) > 0; pa != pb {
				return pa
			}
			return failingPods(a) > failingPods(b)
		})
		for _, o := range objs {
			cv.NTotal++
			switch o.Result {
			case ch.Fail:
				cv.NFail++
				if links && len(o.Paths) > 0 {
					cv.HasPaths = true
				}
				if len(cv.Failing) < maxObjects {
					cv.Failing = append(cv.Failing, newObjectView(o, links, shown))
				} else {
					cv.MoreFailing++
				}
			case ch.Unknown:
				reasons[reasonText(r.Labels, o.Reason)]++
				if len(cv.Unknown) < maxObjects {
					cv.Unknown = append(cv.Unknown, newObjectView(o, false, nil))
				} else {
					cv.MoreUnknown++
				}
			case ch.Pass:
				cv.NPass++
			}
		}
		for t, n := range reasons {
			cv.UnknownReasons = append(cv.UnknownReasons, fmt.Sprintf("%s %d개", t, n))
		}
		sort.Strings(cv.UnknownReasons)
		v.Checks = append(v.Checks, cv)

		g := groups[c.Group]
		if g == nil {
			g = &groupBar{Label: cv.Group}
			groups[c.Group] = g
			groupIDs = append(groupIDs, c.Group)
		}
		switch c.Result {
		case ch.Fail:
			g.Fail++
		case ch.Unknown:
			g.Unknown++
		case ch.Pass:
			g.Pass++
		default:
			g.NA++
		}
	}
	// the order of the summary: failing checks with paths first, then by
	// severity, failing objects and id; then unknown, passing, not applicable
	sort.SliceStable(v.Checks, func(i, j int) bool {
		a, b := v.Checks[i], v.Checks[j]
		if resultOrder[a.Result] != resultOrder[b.Result] {
			return resultOrder[a.Result] < resultOrder[b.Result]
		}
		if a.HasPaths != b.HasPaths {
			return a.HasPaths
		}
		if severityOrder[a.Severity] != severityOrder[b.Severity] {
			return severityOrder[a.Severity] < severityOrder[b.Severity]
		}
		if a.NFail != b.NFail {
			return a.NFail > b.NFail
		}
		return a.ID < b.ID
	})
	sort.Strings(groupIDs)
	for _, id := range groupIDs {
		g := groups[id]
		if n := g.Fail + g.Unknown + g.Pass + g.NA; n > 0 {
			g.FailPct, g.UnknownPct, g.Pct = g.Fail*100/n, g.Unknown*100/n, g.Pass*100/n
		}
		v.Groups = append(v.Groups, *g)
	}
	for _, f := range r.Frameworks {
		fv := frameworkView{Title: f.Title.Pick("ko"), Version: f.Version, Summary: f.Summary}
		for _, c := range f.Controls {
			if c.Result == ch.NotAssessed {
				fv.NNotAssessed++
				continue
			}
			fv.Controls = append(fv.Controls, controlView{ID: c.ID, Title: c.Title.Pick("ko"), Result: c.Result,
				ResultLabel: resultLabels[c.Result], Checks: c.Checks})
		}
		v.Frameworks = append(v.Frameworks, fv)
	}
	return v
}

func failingPods(o ch.Object) int {
	if o.Pods == nil {
		return 0
	}
	return o.Pods.Fail
}

func quote(s string) string {
	if s == "" {
		return ""
	}
	return "“" + s + "”"
}

func frameworkName(r *ch.Results, id string) string {
	for _, f := range r.Frameworks {
		if f.ID == id {
			if t := f.Title.Pick("ko"); t != "" {
				return t
			}
		}
	}
	switch id {
	case "isms-p":
		return "ISMS-P"
	case "nist-800-53":
		return "NIST 800-53"
	}
	return id
}
