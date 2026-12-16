package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// digestDoc is `scenario-engine digest`: the paths of a report with what
// the summary shows of them.
type digestDoc struct {
	ClusterID   string `json:"cluster_id"`
	CollectedAt string `json:"collected_at"`
	ObjectNames bool   `json:"object_names"`
	Mismatch    bool   `json:"snapshot_mismatch"`
	Names       map[string]struct {
		Kind, Namespace, Name string
	} `json:"names"`
	// Self is the identity KubeSeek itself ran as in the cluster, when the
	// snapshot names it (collector.self)
	Self          *digestSelf          `json:"self"`
	CloudPaths    *digestCloudPaths    `json:"cloud_paths"`
	AWSSupplement *digestAWSSupplement `json:"aws_supplement"`
	Paths         []digestPath         `json:"paths"`
	raw           []byte               // the digest as the engine wrote it
}

type digestAWSSupplement struct {
	Source                   string `json:"source"`
	ClusterName              string `json:"cluster_name"`
	Region                   string `json:"region"`
	Unverified               bool   `json:"unverified_on_live_eks"`
	AccessEntriesCount       int    `json:"access_entries_count"`
	IAMRolesCount            int    `json:"iam_roles_count"`
	PodIdentityCount         int    `json:"pod_identity_associations_count"`
	EC2InstancesCount        int    `json:"ec2_instances_count"`
	IAMInstanceProfilesCount int    `json:"iam_instance_profiles_count"`
	Collections              map[string]struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	} `json:"collections"`
}

type digestCloudPaths struct {
	Status     string `json:"status"`
	Mode       string `json:"mode"`
	Reason     string `json:"reason"`
	Provider   string `json:"provider"`
	PathsAdded int    `json:"paths_added"`
	Unverified bool   `json:"unverified_on_live_eks"`
}

type digestSelf struct {
	Namespace      string           `json:"namespace"`
	ServiceAccount string           `json:"service_account"`
	Handling       string           `json:"handling"` // marked | excluded
	Connections    int              `json:"connections"`
	Excluded       map[string]int64 `json:"excluded"`
}

type digestPath struct {
	Scenario    string       `json:"scenario"`
	Name        string       `json:"name"`
	Path        string       `json:"path"`
	Value       string       `json:"value"`
	Effect      string       `json:"effect"`
	Connections []digestConn `json:"connections"`
	Reasons     []string     `json:"reasons"`
	// Retention: whether Connections stand for every witness (risk acceptance)
	Retention *exceptions.Retention `json:"witness_retention"`
	// Ref is the scenario definition the path comes from; FixPoints the
	// stored witness_coverage.fix_points of a path that holds, read only by
	// the path detail (pathdetail.go), so a shape it does not know leaves
	// the summary alone
	Ref       string          `json:"definition_ref"`
	FixPoints json.RawMessage `json:"fix_points"`
	// Relations: the stored witness_coverage.relations, read only by the
	// path detail like FixPoints
	Relations json.RawMessage `json:"relations"`
}

type digestConn struct {
	Effect string         `json:"effect"`
	Source map[string]any `json:"source"`
	Via    []string       `json:"via"`
	Target map[string]any `json:"target"`
	Self   bool           `json:"self"` // starts from KubeSeek's own identity
}

func (a *app) digest(reportPath, snapshotPath string, dirs []string) (*digestDoc, error) {
	args := []string{"digest", "--report", reportPath}
	if snapshotPath != "" && exists(snapshotPath) {
		args = append(args, "--snapshot", snapshotPath)
	}
	out, err := a.engine(append(args, scenarioArgs(dirs)...)...)
	if err != nil {
		return nil, toolFailed(err, engineRun)
	}
	var d digestDoc
	if err := json.Unmarshal(out, &d); err != nil {
		return nil, runtimeErr(fmt.Errorf("%s digest: %v", engineTool, err))
	}
	d.raw = out
	return &d, nil
}

// summaryIn is what the terminal summary is made from.
type summaryIn struct {
	report, snapshot string
	dirs, only       []string
	filter           pathFilter
	shown            string // the results directory as the user named it
	html             string // report.html written by this run, if any
	color            bool
	rec              recIn  // the action recommendation, if any
	exc              *excIn // the risk acceptance file, if any
	chk              chkIn  // the posture checks (empty: no block, no note)
	// short: the short summary (writeShort) instead of the whole one
	short bool
}

// summary prints the terminal summary of a stored report and returns the
// number of paths that hold and no exception accepts:
//
//	KubeSeek 공격 경로
//	클러스터 k8s:… · 수집 2026-12-06 17:05
//
//	  판정한 경로  382
//	  성립          44  ███░░░░░░░░░░░░░░░░░░░░░░░░░░░  12%
//	  ...
//
//	성립한 공격 경로  시나리오 15개 · 경로 44개
//	  KubeSeek-015  Secret 값 접근                     경로 4개
//	    Pod demo/agent (operator) → Secret demo/db   Secret 읽기
//
//	조치 추천  성립 경로 44개 · 기준별 1순위       (recSection)
//
//	판단 불가 경로  경로 19개 · 판정에 모자랐던 것
//	  네트워크 정책 확장을 수집하지 못함 (ClusterNetworkPolicy)   경로 12개
//	    KubeSeek-016 KubeSeek-023 … 외 3개
//
// Every value is read back from the report (scenario-engine digest).
func (a *app) summary(w io.Writer, in summaryIn) (int, error) {
	d, err := a.digest(in.report, in.snapshot, in.dirs)
	if err != nil {
		return 0, err
	}
	a.lastDigest, a.lastDigestOf = d, in.report
	return a.writeSummary(w, d, in)
}

// writeSummary prints the summary of a digest.
func (a *app) writeSummary(w io.Writer, d *digestDoc, in summaryIn) (int, error) {
	c := func(code, s string) string { return paint(in.color, code, s) }

	type scen = holdScen
	type why struct {
		label string
		paths int
		ids   []string
		seen  map[string]bool
	}
	// holding: the paths that hold; infraHolding: those from node
	// infrastructure with --include-infra, infraHidden without it
	var holding, infraHolding []*scen
	var infraHidden []*recPath
	byInfra := map[string]*scen{}
	// selfLines holds the different lines tagged [KubeSeek itself]. The
	// notes count these, not digest self.connections: the engine counts
	// every connection of every path, the same one many times.
	selfLines := map[string]bool{}
	byScen := map[string]*scen{}
	whys := map[string]*why{}
	nTrue, nUnknown, nFalse := 0, 0, 0
	var rels relTally // the starts and targets of the paths that hold
	firstTrue := ""   // the riskiest path that holds, for the next steps
	exc := a.applyExceptions(in.exc, d)
	nAcc, nPart, partConns, partWitness := 0, 0, 0, 0
	// With an action recommendation the paths that hold go riskiest first:
	// scenarios by their highest path score, and in a scenario the
	// connections of its riskiest path first. Without one, by scenario id.
	rd := recQuiet(in.rec.file)
	risks := rd.pathRisks()
	infra := rd.infraPaths()
	riskOf := func(p digestPath) int {
		if s, ok := risks[p.Scenario+"/"+p.Path]; ok {
			return s
		}
		return -1
	}
	graded := false
	for _, s := range risks {
		graded = graded || s >= 0
	}
	paths := d.Paths
	if graded {
		paths = append([]digestPath(nil), d.Paths...)
		sort.SliceStable(paths, func(i, j int) bool { return riskOf(paths[i]) > riskOf(paths[j]) })
	}
	pf := in.filter.withOnly(in.only)
	if pf.namespace != "" && !d.ObjectNames {
		where := in.shown
		if in.report != "" {
			where = filepath.Dir(in.report)
		}
		return 0, runtimeErr(errors.New(a.tf("e_no_snapshot", where)))
	}
	var keptIDs map[string]bool
	if pf.extra() {
		keptIDs = map[string]bool{}
	}
	for _, p := range paths {
		id := p.Scenario + "/" + p.Path
		sev := ""
		if rp := rd.pathResultOrNil(id); rp != nil && rp.Impact != nil {
			sev = rp.Impact.Severity
		}
		if !pf.matches(d, p, sev) {
			continue
		}
		if keptIDs != nil {
			keptIDs[id] = true
		}
		switch p.Value {
		case "TRUE":
			nTrue++
			rels.add(p)
			acc, part := false, false
			if exc != nil {
				switch pr := exc.Path(p.Scenario, p.Path); {
				case pr == nil:
				case pr.State == exceptions.Accepted:
					acc = true
					nAcc++
				case pr.State == exceptions.PartiallyAccepted:
					part = true
					nPart++
					if pr.Why == exceptions.WhyWitnessesIncomplete {
						partWitness++
					} else {
						partConns++
					}
				}
			}
			group, list := byScen, &holding
			if infra[id] {
				if !in.rec.infra {
					infraHidden = append(infraHidden, rd.pathResultOrNil(id))
					continue
				}
				group, list = byInfra, &infraHolding
			} else if firstTrue == "" {
				firstTrue = id
			}
			s := group[p.Scenario]
			if s == nil {
				s = &scen{id: p.Scenario, name: p.Name, risk: -1, seen: map[string]bool{}}
				group[p.Scenario] = s
				*list = append(*list, s)
			}
			s.paths++
			s.risk = max(s.risk, riskOf(p))
			if acc {
				s.acc++
			}
			if part {
				s.part++
			}
			if infra[id] {
				s.recs = append(s.recs, rd.pathResultOrNil(id))
			}
			for _, cn := range p.Connections {
				line := a.connLine(d, cn.Source, cn.Via, cn.Target, c)
				if s.seen[line] {
					continue
				}
				s.seen[line] = true
				eff := a.effectLabel(cn.Effect)
				if cn.Self {
					selfLines[line] = true
					s.selfConns = append(s.selfConns, line+"   "+c(cDim, eff+"  "+a.t("sum_self_tag")))
				} else {
					s.conns = append(s.conns, line+"   "+c(cDim, eff))
				}
			}
		case "FALSE":
			nFalse++
		default:
			nUnknown++
			reasons := p.Reasons
			if len(reasons) == 0 {
				reasons = []string{"incomplete_any"}
			}
			for _, r := range reasons {
				label := a.whyLabel(r)
				x := whys[label]
				if x == nil {
					x = &why{label: label, seen: map[string]bool{}}
					whys[label] = x
				}
				x.paths++
				if !x.seen[p.Scenario] {
					x.seen[p.Scenario] = true
					x.ids = append(x.ids, p.Scenario)
				}
			}
		}
	}
	total := nTrue + nUnknown + nFalse
	if in.short {
		return a.writeShort(w, d, in, shortIn{nTrue: nTrue, nUnknown: nUnknown, nFalse: nFalse, nAcc: nAcc, nPart: nPart,
			nInfra: len(infraHidden), firstTrue: firstTrue, exc: exc, rd: rd, rels: rels}, c), nil
	}

	// header
	fmt.Fprintln(w, c(cBold, a.t("sum_title")))
	if d.ClusterID != "" {
		fmt.Fprintln(w, c(cDim, a.tf("sum_cluster", d.ClusterID, localTime(d.CollectedAt))))
	}
	if pf.extra() {
		fmt.Fprintln(w, c(cDim, a.tf("chk_filtered", pf.describe(a))))
	}
	if d.Mismatch {
		fmt.Fprintln(w, c(cYellow, a.t("sum_mismatch")))
	}
	fmt.Fprintln(w)
	counts := &table{right: map[int]bool{1: true, 3: true}}
	counts.add(a.t("sum_evaluated"), fmt.Sprint(total))
	for _, r := range []struct {
		key, code string
		n         int
	}{{"sum_true", cRed, nTrue}, {"sum_unknown", cYellow, nUnknown}, {"sum_false", cGreen, nFalse}} {
		filled, rest := bar(r.n, total, 30)
		pct := 0
		if total > 0 {
			pct = (r.n*100 + total/2) / total
		}
		counts.add(c(r.code, a.t(r.key)), fmt.Sprint(r.n), c(r.code, filled)+c(cDim, rest), fmt.Sprintf("%d%%", pct))
	}
	counts.print(w, "  ")
	if exc != nil {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  "+a.tf("sum_exc", nAcc, nPart, nTrue-nAcc-nPart, filepath.Base(in.exc.file)))
	}
	if l := a.relLine(rels); l != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  "+c(cDim, l))
	}

	// paths that hold, then those from node infrastructure
	switch {
	case len(holding) > 0:
		fmt.Fprintln(w)
		a.writeHolding(w, holding, a.t("sum_holding"), graded, exc != nil, c)
	case len(infraHidden) > 0 || len(infraHolding) > 0:
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cGreen, a.t("infra_none_workload")))
	case pf.extra() && total == 0:
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cDim, a.t("sum_filtered_none")))
	case pf.extra():
		// holding paths were excluded by a filter (e.g. --value unknown):
		// do not claim "No attack path holds."
	default:
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cGreen, a.t("sum_none")))
	}
	if len(infraHidden) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  "+c(cYellow, a.tf("infra_hidden", len(infraHidden), infraGrades(infraHidden))))
		fmt.Fprintln(w, "  "+a.t("infra_show")+" "+c(cCyan, "kubeseek report "+in.shown+" --include-infra"))
	}
	if len(infraHolding) > 0 {
		var recs []*recPath
		for _, s := range infraHolding {
			recs = append(recs, s.recs...)
		}
		fmt.Fprintln(w)
		a.writeHolding(w, infraHolding, a.t("infra_title")+infraGrades(recs), graded, exc != nil, c)
		fmt.Fprintln(w, "  "+c(cDim, a.t("infra_why")))
		if observedOnly(recs) {
			fmt.Fprintln(w, "  "+c(cDim, a.t("infra_observed")))
		}
	}

	// what to fix first, per path that holds
	if nTrue > 0 {
		rec := in.rec
		rec.keep = keptIDs
		if err := a.recSection(w, rec, pf.scenarios, c); err != nil {
			return 0, err
		}
	}

	// undetermined paths, by what was missing
	if nUnknown > 0 {
		list := make([]*why, 0, len(whys))
		for _, x := range whys {
			list = append(list, x)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].paths != list[j].paths {
				return list[i].paths > list[j].paths
			}
			return list[i].label < list[j].label
		})
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.t("sum_undet"))+"  "+c(cDim, a.tf("sum_undet_why", nUnknown)))
		heads := &table{}
		for _, x := range list {
			heads.add(c(cYellow, x.label), c(cDim, a.tf("sum_paths", x.paths)))
		}
		lines := heads.lines()
		const shownWhy, shownIDs = 6, 4
		for i, x := range list {
			if i == shownWhy {
				fmt.Fprintln(w, "  "+c(cDim, a.tf("sum_more_why", len(list)-shownWhy)))
				break
			}
			sort.Strings(x.ids)
			ids := x.ids
			more := ""
			if len(ids) > shownIDs {
				more = " " + a.tf("sum_more_ids", len(ids)-shownIDs)
				ids = ids[:shownIDs]
			}
			fmt.Fprintln(w, "  "+lines[i])
			fmt.Fprintln(w, "    "+c(cDim, strings.Join(ids, " ")+more))
		}
	}

	// the posture checks, after the paths: those are what this tool is for
	if in.chk.view != nil {
		a.accept(in.chk.view, in.exc, d.ClusterID)
		a.writeChecksBlock(w, in.chk, c)
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("sum_notes")))
	fmt.Fprintln(w, "  "+a.t("sum_config"))
	if cp := d.CloudPaths; cp != nil {
		switch cp.Status {
		case "APPLIED":
			if cp.Unverified {
				fmt.Fprintln(w, "  "+a.tf("sum_cloud_paths_applied_unverified", cp.PathsAdded))
			} else {
				fmt.Fprintln(w, "  "+a.tf("sum_cloud_paths_applied", cp.PathsAdded))
			}
		case "NOT_APPLICABLE":
			switch cp.Reason {
			case "no_cloud_evidence":
				fmt.Fprintln(w, "  "+a.t("sum_cloud_paths_no_evidence"))
			case "adapter_not_implemented":
				if cp.Provider != "" {
					fmt.Fprintln(w, "  "+a.tf("sum_cloud_paths_no_adapter", cp.Provider))
				} else {
					fmt.Fprintln(w, "  "+a.t("sum_cloud_paths_no_adapter_generic"))
				}
			case "forced_off":
				fmt.Fprintln(w, "  "+a.t("sum_cloud_paths_forced_off"))
			}
		}
	}
	if aw := d.AWSSupplement; aw != nil {
		var gaps []string
		for k, st := range aw.Collections {
			if st.Status != "" && st.Status != "COMPLETE" {
				gaps = append(gaps, k+"="+st.Status)
			}
		}
		sort.Strings(gaps)
		name := aw.ClusterName
		if name == "" {
			name = "-"
		}
		hasExtra := aw.PodIdentityCount > 0 || aw.EC2InstancesCount > 0 || aw.IAMInstanceProfilesCount > 0
		switch {
		case len(gaps) > 0 && hasExtra:
			fmt.Fprintln(w, "  "+a.tf("sum_aws_supplement_ext_gaps", name, aw.AccessEntriesCount, aw.IAMRolesCount, aw.PodIdentityCount, aw.EC2InstancesCount, aw.IAMInstanceProfilesCount, strings.Join(gaps, ", ")))
		case len(gaps) > 0:
			fmt.Fprintln(w, "  "+a.tf("sum_aws_supplement_gaps", name, aw.AccessEntriesCount, aw.IAMRolesCount, strings.Join(gaps, ", ")))
		case hasExtra:
			fmt.Fprintln(w, "  "+a.tf("sum_aws_supplement_ext", name, aw.AccessEntriesCount, aw.IAMRolesCount, aw.PodIdentityCount, aw.EC2InstancesCount, aw.IAMInstanceProfilesCount))
		default:
			fmt.Fprintln(w, "  "+a.tf("sum_aws_supplement", name, aw.AccessEntriesCount, aw.IAMRolesCount))
		}
		for _, st := range aw.Collections {
			if st.Reason == "cluster_endpoint_unverified" {
				fmt.Fprintln(w, "  "+c(cYellow, a.t("warning")+":")+" "+a.t("sum_aws_endpoint_unverified"))
				break
			}
		}
	}
	if in.chk.note != "" {
		fmt.Fprintln(w, "  "+in.chk.note)
	}
	if in.chk.view != nil && !in.chk.view.paths && in.chk.view.res.ReportSHA256 != nil {
		fmt.Fprintln(w, "  "+a.t("chk_paths_untrusted"))
	}
	for _, n := range a.excNotes(in.chk.view) {
		fmt.Fprintln(w, "  "+n)
	}
	if s := d.Self; s != nil {
		who := s.Namespace + "/" + s.ServiceAccount
		switch {
		case s.Handling == "excluded":
			kinds := make([]string, 0, len(s.Excluded))
			for k, n := range s.Excluded {
				kinds = append(kinds, fmt.Sprintf("%s %d", k, n))
			}
			sort.Strings(kinds)
			left := strings.Join(kinds, ", ")
			if left == "" {
				left = "-"
			}
			fmt.Fprintln(w, "  "+a.tf("sum_self_excluded", who, left))
		case len(selfLines) > 0:
			fmt.Fprintln(w, "  "+a.tf("sum_self_marked", len(selfLines), who))
		case s.Connections == 0:
			fmt.Fprintln(w, "  "+a.tf("sum_self_none", who))
		}
		// with self connections none of which is shown (--only), nothing
	}
	if nUnknown > 0 {
		fmt.Fprintln(w, "  "+a.t("sum_undet_note"))
	}
	if exc != nil {
		for _, n := range []struct {
			key string
			n   int
			ids []string
		}{{key: "sum_exc_conns", n: partConns}, {key: "sum_exc_witness", n: partWitness},
			{key: "sum_exc_other", ids: exc.OtherCluster}, {key: "sum_exc_unused", ids: exc.Unused}} {
			switch {
			case n.n > 0:
				fmt.Fprintln(w, "  "+a.tf(n.key, n.n))
			case len(n.ids) > 0:
				fmt.Fprintln(w, "  "+a.tf(n.key, strings.Join(n.ids, ", ")))
			}
		}
	}
	fmt.Fprintln(w, "  "+a.t("sum_share"))

	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("sum_next")))
	next := &table{}
	if in.html != "" {
		next.add(c(cCyan, in.html), a.t("sum_next_open"))
	} else {
		next.add(c(cCyan, "kubeseek report "+in.shown+" --format html"), a.t("sum_next_html"))
	}
	if firstTrue != "" {
		next.add(c(cCyan, "kubeseek report "+in.shown+" --path "+firstTrue), a.t("sum_next_path"))
	}
	if in.chk.view != nil {
		next.add(c(cCyan, "kubeseek checks "+in.shown), a.t("sum_next_checks"))
	}
	next.add(c(cCyan, "kubeseek report "+in.shown+" --format json"), a.t("sum_next_json"))
	next.print(w, "  ")
	return nTrue - nAcc, nil
}

// connLine is one connection: source → (ServiceAccounts) → target.
func (a *app) connLine(d *digestDoc, src map[string]any, via []string, dst map[string]any, c func(string, string) string) string {
	parts := []string{a.objText(d, src)}
	for _, sa := range via {
		parts = append(parts, c(cDim, a.t("sum_via"))+" "+a.tf("obj_sa", a.objName(d, sa)))
	}
	if dst != nil {
		parts = append(parts, c(cBold, a.objText(d, dst)))
	}
	return strings.Join(parts, " → ")
}

// objName is ns/name (or name) of a uid from the snapshot, else a short
// uid.
func (a *app) objName(d *digestDoc, uid string) string {
	if x, ok := d.Names[uid]; ok {
		if x.Namespace == "" {
			return x.Name
		}
		return x.Namespace + "/" + x.Name
	}
	if len(uid) > 8 {
		uid = uid[:8]
	}
	return "uid:" + uid
}

func refStr(m map[string]any, k string) string {
	switch v := m[k].(type) {
	case string:
		return v
	case nil:
		return ""
	case float64:
		return fmt.Sprint(int64(v))
	case map[string]any, []any:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func refSub(m map[string]any, k string) map[string]any {
	x, _ := m[k].(map[string]any)
	return x
}

// objText names a connection end: a reference of the connection
// projection (kind, uid and per kind more).
func (a *app) objText(d *digestDoc, ref map[string]any) string {
	if ref == nil {
		return ""
	}
	kind, uid := refStr(ref, "kind"), refStr(ref, "uid")
	switch kind {
	case "ServiceAccount":
		return a.tf("obj_sa", a.objName(d, uid))
	case "Pod", "PodContainer":
		s := a.tf("obj_pod", a.objName(d, uid))
		if ct := refStr(ref, "container"); ct != "" {
			s += " (" + ct + ")"
		}
		return s
	case "Namespace":
		return a.tf("obj_ns", a.objName(d, uid))
	case "HostFile":
		p := refStr(ref, "path")
		if p == "" {
			p = a.t("obj_no_path")
		}
		return a.tf("obj_hostfile", p, a.objName(d, refStr(ref, "node_uid")))
	case "ServiceEndpoint":
		svc := "Service " + a.objName(d, refStr(refSub(ref, "service_ref"), "uid"))
		be := refSub(ref, "backend_ref")
		if u := refStr(be, "uid"); u != "" {
			return a.tf("obj_backend", svc, a.objName(d, u))
		}
		if addr := refStr(be, "address"); addr != "" {
			return a.tf("obj_backend", svc, addr)
		}
		return svc
	case "Receiver":
		s := refStr(ref, "name")
		if port := refStr(ref, "port"); port != "" {
			s += ":" + port
		}
		return a.tf("obj_receiver", s)
	case "CloudIdentity":
		return a.tf("obj_cloud_identity", refStr(ref, "id"))
	case "NodeClientStart":
		return a.tf("obj_node", a.objName(d, refStr(refSub(ref, "node_ref"), "uid")))
	case "Node":
		// a node reached by host takeover or a static Pod
		if uid != "" {
			return a.tf("obj_k8s_node", a.objName(d, uid))
		}
	case "ExternalNetworkStart":
		return a.t("obj_external")
	case "User":
		// a user start has no uid: it is named by its username
		// (system:anonymous, an IAM user)
		if u := refStr(ref, "username"); u != "" {
			return a.tf("obj_user", u)
		}
	}
	// a reference that names itself (fix point objects: kind, namespace,
	// name, uid) when the snapshot names do not have its uid
	if _, known := d.Names[uid]; !known {
		if name := refStr(ref, "name"); name != "" {
			if ns := refStr(ref, "namespace"); ns != "" {
				name = ns + "/" + name
			}
			return strings.TrimSpace(kind + " " + name)
		}
	}
	if uid == "" {
		return kind
	}
	return kind + " " + a.objName(d, uid)
}

// whyLabel is the text of an undetermined reason code ("code" or
// "code:detail"). A code the table does not have reads as a sentence of
// the kind of gap its name says (whyKind): the codes themselves are shown
// only at the end of a path's detail.
func (a *app) whyLabel(reason string) string {
	code, detail, _ := strings.Cut(reason, ":")
	label := a.t("why_" + code)
	if label == "why_"+code {
		return a.t(whyKind(code))
	}
	if d := a.whyDetail(detail); d != "" {
		label += " (" + d + ")"
	}
	return label
}

// whyKinds name the kinds of gap a reason code's name says, the first
// that matches.
var whyKinds = []struct{ key, words string }{
	{"why_cat_incomplete", "incomplete"},
	{"why_cat_collected", "not_collected|not_read"},
	{"why_cat_observed", "not_observed|unobserved|not_visible"},
	{"why_cat_unresolved", "unresolved|not_determined|not_known"},
	{"why_cat_unmodelled", "not_modelled|not_modeled|not_implemented|not_evaluated|not_cataloged|unsupported"},
	{"why_cat_unknown", "unknown|ambiguous"},
	{"why_cat_missing", "missing|not_found|not_provided"},
}

// whyKind is the label key of a reason code the table does not have.
func whyKind(code string) string {
	for _, k := range whyKinds {
		for _, w := range strings.Split(k.words, "|") {
			if strings.Contains(code, w) {
				return k.key
			}
		}
	}
	return "why_other"
}

// whyDetail is the shown part of a reason's detail: its own text when the
// table has one, an object kind ("group/Kind") as its kind, and nothing
// for an internal name (a step reference or another code).
func (a *app) whyDetail(detail string) string {
	if detail == "" {
		return ""
	}
	if l := a.t("whyd_" + detail); l != "whyd_"+detail {
		return l
	}
	// a detail that is itself a reason (host_file_access_assumed:<reason>)
	if l := a.t("why_" + detail); l != "why_"+detail {
		return l
	}
	// the first object kind in it ("group/Kind", or within another code:
	// collection_incomplete:Role:FORBIDDEN)
	for _, part := range strings.Split(detail, ":") {
		if i := strings.LastIndex(part, "/"); i >= 0 {
			part = part[i+1:]
		}
		if part != "" && part[0] >= 'A' && part[0] <= 'Z' && strings.ToUpper(part) != part {
			return part
		}
	}
	return ""
}

// localTime shows an RFC 3339 time as local minutes.
func localTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}

// holdScen is a scenario with paths that hold, in the summary.
type holdScen struct {
	id, name string
	paths    int
	risk     int // the highest score of its paths, -1: none graded
	// conns lists the connections that start elsewhere first, those
	// from KubeSeek's own identity (selfConns) after them
	conns, selfConns []string
	seen             map[string]bool
	acc, part        int        // paths accepted, partially accepted
	recs             []*recPath // its path results (node infrastructure group)
}

// writeHolding prints a group of scenarios with paths that hold, riskiest
// first, each with its first connections and, in the node infrastructure
// group, where they start.
func (a *app) writeHolding(w io.Writer, holding []*holdScen, title string, graded, withExc bool, c func(string, string) string) {
	{
		sort.SliceStable(holding, func(i, j int) bool {
			if holding[i].risk != holding[j].risk {
				return holding[i].risk > holding[j].risk
			}
			return holding[i].id < holding[j].id
		})
		nPaths := 0
		for _, s := range holding {
			nPaths += s.paths
		}
		head := a.tf("sum_counts", len(holding), nPaths)
		if graded {
			head += " · " + a.t("rec_by_risk")
		}
		fmt.Fprintln(w, c(cBold, title)+"  "+c(cDim, head))
		heads := &table{}
		for _, s := range holding {
			row := []string{c(cRed, s.id), s.name, c(cDim, a.tf("sum_paths", s.paths))}
			switch {
			case s.risk >= 0:
				row = append(row, c(cDim, a.tf("sum_risk_max", s.risk)))
			case graded:
				row = append(row, c(cDim, a.t("rec_risk_none")))
			}
			if withExc {
				var tags []string
				if s.acc > 0 {
					tags = append(tags, c(cGreen, a.tf("sum_exc_acc", s.acc)))
				}
				if s.part > 0 {
					tags = append(tags, c(cYellow, a.tf("sum_exc_part", s.part)))
				}
				row = append(row, strings.Join(tags, " "))
			}
			heads.add(row...)
		}
		lines := heads.lines()
		for i, s := range holding {
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  "+lines[i])
			if starts := a.infraStarts(s.recs); starts != "" {
				fmt.Fprintln(w, "    "+c(cYellow, a.tf("infra_starts", starts)))
			}
			const shown = 2
			conns := append(s.conns, s.selfConns...)
			for j, l := range conns {
				if j == shown {
					fmt.Fprintln(w, "    "+c(cDim, a.tf("sum_more_conns", len(conns)-shown)))
					break
				}
				fmt.Fprintln(w, "    "+l)
			}
			if len(conns) == 0 {
				fmt.Fprintln(w, "    "+c(cDim, a.t("sum_no_conn")))
			}
		}
	}
}
