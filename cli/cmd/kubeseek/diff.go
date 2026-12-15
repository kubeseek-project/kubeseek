package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/spf13/cobra"
)

// kubeseek diff [OLD NEW]: two results of one cluster compared as the
// dashboard's 재평가 비교 does (server
// internal/api/assets.go comparison): each path's verdict before and
// after, and the objects that changed between the two snapshots. Without
// arguments it compares the two newest results of one cluster under
// kubeseek-results. The rules here must stay those of the server, so the
// CLI and the dashboard call the same change the same.

func init() {
	for k, v := range diffMessages {
		messages[k] = v
	}
	ownArgs["f_format_diff"] = "text|json"
}

var diffMessages = map[string][2]string{
	"diff_short": {"Compare two results: paths cut, paths that newly hold, changed assets", "두 결과 비교: 끊긴 경로·새로 성립한 경로·바뀐 자산"},
	"diff_long": {"Compares two results directories of one cluster, OLD then NEW: each path's verdict before and after (cut, newly holds, still holds, decided, became undetermined) and the objects that changed between the two snapshots. Nothing is scanned again.\n\nWithout arguments: the two newest results of one cluster in " + resultsBase + ".\n\nAfter fixing something, scan again and compare: a path that held and no longer does is cut. Marking a fix as done is not proof of it; this is.",
		"같은 클러스터의 결과 폴더 두 개(OLD, NEW 순서)를 비교합니다. 경로마다 이전·최신 판정(끊김, 새로 성립, 계속 성립, 판정됨, 판단 불가가 됨)과 두 스냅샷 사이에 바뀐 객체를 보여 줍니다. 다시 스캔하지 않습니다.\n\n인자가 없으면 " + resultsBase + "에서 한 클러스터의 가장 최근 결과 두 개를 비교합니다.\n\n조치한 뒤 다시 스캔하고 비교하세요. 성립하던 경로가 더는 성립하지 않으면 '끊김'입니다. 조치 완료 표시만으로는 증명이 되지 않고, 이 비교가 증거입니다."},
	"ex_diff": {"  # the two newest results of one cluster\n  kubeseek diff\n\n  # two results directories, older first\n  kubeseek diff kubeseek-results/prod-20261208-030000 kubeseek-results/prod-20261209-030000\n\n  # every change as JSON\n  kubeseek diff OLD NEW --format json -o diff.json\n\n  # in CI: exit 1 when a path holds that did not before\n  kubeseek diff OLD NEW --fail-on-new",
		"  # 한 클러스터의 가장 최근 결과 두 개\n  kubeseek diff\n\n  # 결과 폴더 두 개, 이전 것 먼저\n  kubeseek diff kubeseek-results/prod-20261208-030000 kubeseek-results/prod-20261209-030000\n\n  # 모든 변화를 JSON으로\n  kubeseek diff OLD NEW --format json -o diff.json\n\n  # CI에서: 전에 없던 성립 경로가 생기면 exit 1\n  kubeseek diff OLD NEW --fail-on-new"},
	"f_format_diff":      {"output format: text or json (every path that changed)", "출력 형식: text 또는 json(바뀐 경로 전부)"},
	"f_output_diff":      {"output file (default: stdout)", "출력 파일(기본: stdout)"},
	"f_fail_on_new":      {"exit 1 when a path holds in NEW that did not hold in OLD", "OLD에서 성립하지 않던 경로가 NEW에서 성립하면 exit 1"},
	"e_diff_args":        {"give two results directories, OLD then NEW (or none)", "결과 폴더 두 개를 OLD, NEW 순서로 주세요(또는 인자 없이)"},
	"e_diff_auto":        {"no two results of one cluster in %s", "%s에 같은 클러스터의 결과가 두 개 이상 없습니다"},
	"e_diff_same":        {"OLD and NEW are the same result", "OLD와 NEW가 같은 결과입니다"},
	"e_diff_cluster":     {"the results are of different clusters: %s and %s", "두 결과의 클러스터가 다릅니다: %s, %s"},
	"e_snapshot":         {"snapshot %s: %v", "스냅샷 %s: %v"},
	"h_diff_two":         {"Compare two results:\tkubeseek diff OLD NEW", "결과 두 개 비교:\tkubeseek diff OLD NEW"},
	"w_diff_order":       {"OLD was collected after NEW (%s, %s): did you mean the other order?", "OLD가 NEW보다 나중에 수집됐습니다(%s, %s). 순서를 바꿔야 하지 않나요?"},
	"diff_title":         {"KubeSeek scan comparison", "KubeSeek 스캔 비교"},
	"diff_old":           {"OLD", "이전"},
	"diff_new":           {"NEW", "최신"},
	"diff_cluster":       {"cluster %s", "클러스터 %s"},
	"diff_collected":     {"collected %s", "수집 %s"},
	"diff_paths":         {"Path verdict changes", "경로 판정 변화"},
	"ch_NEW":             {"Newly holds", "새로 성립"},
	"ch_RESOLVED":        {"Cut", "끊김"},
	"ch_KEPT":            {"Still holds", "계속 성립"},
	"ch_DECIDED":         {"Decided", "판정됨"},
	"ch_BECAME_UNKNOWN":  {"Became undetermined", "판단 불가가 됨"},
	"ch_UNCHANGED":       {"Unchanged", "변화 없음"},
	"ch_OUT_OF_SCOPE":    {"In one result only", "한쪽에만 있음"},
	"chw_NEW":            {"did not hold → holds", "불성립 → 성립"},
	"chw_RESOLVED":       {"held → does not hold", "성립 → 불성립"},
	"chw_DECIDED":        {"undetermined → decided", "판단 불가 → 판정"},
	"chw_BECAME_UNKNOWN": {"decided → undetermined", "판정 → 판단 불가"},
	"chw_OUT_OF_SCOPE":   {"other scenarios chosen or defined", "고른 시나리오나 정의가 다름"},
	"diff_conn_changed":  {"connections changed %d", "연결 바뀜 %d"},
	"diff_kept_conn":     {"Still holds, connections changed", "계속 성립, 연결 바뀜"},
	"diff_count":         {"%d paths", "경로 %d개"},
	"diff_more":          {"… %d more (--format json lists all)", "… 외 %d개 (--format json에 전부)"},
	"diff_more_conns":    {"… %d more connections", "… 연결 %d개 더"},
	"diff_objects":       {"changed objects:", "바뀐 객체:"},
	"diff_no_change":     {"No path changed its verdict.", "판정이 바뀐 경로가 없습니다."},
	"diff_assets":        {"Asset changes", "자산 변화"},
	"diff_assets_counts": {"added %d · removed %d · changed %d · recreated %d", "추가 %d · 삭제 %d · 변경 %d · 재생성 %d"},
	"diff_assets_none":   {"No object changed.", "바뀐 객체가 없습니다."},
	"diff_assets_skip":   {"Assets not compared: %s has no %s.", "자산은 비교하지 않음: %s에 %s가 없음."},
	"as_ADDED":           {"added", "추가"},
	"as_REMOVED":         {"removed", "삭제"},
	"as_CHANGED":         {"changed", "변경"},
	"as_RECREATED":       {"recreated", "재생성"},
	"diff_incomplete":    {"The %s snapshot was not collected completely (%s): verdicts may have changed for that reason.", "%s 스냅샷은 다 수집되지 않았습니다(%s). 판정 변화가 그 때문일 수 있습니다."},
	"diff_note_proof":    {"A fix is confirmed by Cut here, not by marking it done.", "조치 확인은 완료 표시가 아니라 여기의 '끊김'으로 합니다."},
	"diff_checks":        {"Posture check changes", "설정 점검 변화"},
	"diff_checks_skip":   {"not compared: %s has no %s", "비교하지 않음: %s에 %s가 없습니다"},
	"diff_chk_new":       {"Newly failing", "새로 취약"},
	"diff_chk_resolved":  {"Resolved", "해결됨"},
	"diff_chk_decided":   {"Decided", "판정됨"},
	"diff_chk_unknown":   {"Became undetermined", "판단 불가가 됨"},
	"diff_chk_gone":      {"Gone", "사라짐"},
	"diff_chk_none":      {"No object's check result changed.", "점검 결과가 바뀐 객체가 없습니다."},
	"diff_chk_absent":    {"absent", "없음"},
	"diff_chk_catalog":   {"The check definitions differ between the two (catalog): a check change may come from a definition, not the cluster.", "두 결과의 점검 정의가 다릅니다. 점검 변화가 클러스터가 아니라 정의 때문일 수 있습니다."},
	"diff_note_objects":  {"Changed objects are the path's objects that changed between the two; they are shown with the change, not judged as its cause. status alone is not a change.", "바뀐 객체는 경로에 나오는 객체 중 두 결과 사이에 바뀐 것입니다. 원인을 판정한 것이 아니라 같은 객체의 변경을 함께 보여 줄 뿐이며, status만 바뀐 것은 변경으로 세지 않습니다."},
	"diff_next_json":     {"every change as JSON", "모든 변화를 JSON으로"},
}

// Path verdict changes.
const (
	changeResolved      = "RESOLVED"       // T → F
	changeNew           = "NEW"            // F → T
	changeKept          = "KEPT"           // T → T
	changeDecided       = "DECIDED"        // U → T, U → F
	changeBecameUnknown = "BECAME_UNKNOWN" // T → U, F → U
	changeUnchanged     = "UNCHANGED"      // F → F, U → U
	changeOutOfScope    = "OUT_OF_SCOPE"   // in one result only
)

var changeOrder = []string{changeResolved, changeNew, changeKept, changeDecided, changeBecameUnknown, changeUnchanged, changeOutOfScope}

func classify(base, head string) string {
	switch {
	case base == head && base == "TRUE":
		return changeKept
	case base == head:
		return changeUnchanged
	case base == "TRUE" && head == "FALSE":
		return changeResolved
	case base == "FALSE" && head == "TRUE":
		return changeNew
	case base == "UNKNOWN":
		return changeDecided
	default:
		return changeBecameUnknown
	}
}

// Asset changes between the two snapshots.
const (
	assetAdded     = "ADDED"
	assetRemoved   = "REMOVED"
	assetChanged   = "CHANGED"
	assetRecreated = "RECREATED" // same type, namespace and name, another uid
)

var assetOrder = []string{assetAdded, assetRemoved, assetChanged, assetRecreated}

type assetChange struct {
	Change    string   `json:"change"`
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace,omitempty"`
	Name      string   `json:"name"`
	UID       string   `json:"uid"`
	BaseUID   string   `json:"base_uid,omitempty"`
	Fields    []string `json:"fields,omitempty"`
}

type pathChange struct {
	Key                string        `json:"key"`
	Scenario           string        `json:"scenario"`
	Path               string        `json:"path"`
	Name               string        `json:"name,omitempty"`
	Base               *string       `json:"base"`
	Head               *string       `json:"head"`
	Change             string        `json:"change"`
	ConnectionsChanged bool          `json:"connections_changed,omitempty"`
	ChangedObjects     []assetChange `json:"changed_objects,omitempty"`
}

type diffSide struct {
	Dir         string `json:"dir"`
	ClusterID   string `json:"cluster_id,omitempty"`
	CollectedAt string `json:"collected_at,omitempty"`
}

type diffAssets struct {
	Counts  map[string]int `json:"counts"`
	Changes []assetChange  `json:"changes"`
}

// diffDoc is the comparison as `--format json` writes it: the server's
// GET /api/v1/comparisons with results directories for evaluation ids.
type diffDoc struct {
	Base   diffSide       `json:"base"`
	Head   diffSide       `json:"head"`
	Counts map[string]int `json:"counts"`
	Paths  []pathChange   `json:"paths"`
	Assets *diffAssets    `json:"assets"` // null: a side has no snapshot
	// Checks: the posture checks compared (null: a side has no checks.json)
	Checks   *checks.Comparison `json:"checks"`
	Warnings []string           `json:"warnings"`

	// for the text: the paths on each side, the incomplete kinds and the
	// side without a snapshot or checks.json
	sides      [2]*digestDoc
	incomplete [2][]string
	noSnapshot string
	noChecks   string
}

// compareChecks compares the checks.json of two results directories; a
// side without one (or with one that does not read) leaves it out.
func (a *app) compareChecks(doc *diffDoc, dirs [2]string) {
	var res [2]*checks.Results
	for i, dir := range dirs {
		v, err := a.loadChecks(dir)
		if err != nil {
			doc.noChecks = dir
			msg := "checks not compared: " + dir + " has no " + checksFile
			if !errors.Is(err, errNoChecks) {
				msg = "checks not compared: " + err.Error()
			}
			doc.Warnings = append(doc.Warnings, msg)
			return
		}
		res[i] = v.res
	}
	doc.Checks = checks.Compare(res[0], res[1])
}

// ---- snapshot: the objects, as the server reads them ----

type snapOwner struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller"`
}

type snapAsset struct {
	UID       string            `json:"uid"`
	Type      string            `json:"type"`
	Kind      string            `json:"kind"`
	Namespace *string           `json:"namespace"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels"`
	Owners    []snapOwner       `json:"owner_references"`
	Props     json.RawMessage   `json:"properties"`
}

func (a *snapAsset) ns() string {
	if a.Namespace == nil {
		return ""
	}
	return *a.Namespace
}

type snapDoc struct {
	ClusterID   string `json:"cluster_id"`
	CollectedAt string `json:"collected_at"`
	Inventory   struct {
		Collections map[string]struct {
			Status string `json:"status"`
		} `json:"collections"`
		Resources []*snapAsset `json:"resources"`
	} `json:"inventory"`
}

// readSnapshot reads the objects of a snapshot; Events stay out, as on the
// server (they change without anyone changing the cluster).
func readSnapshot(path string) (*snapDoc, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s snapDoc
	if err := json.NewDecoder(f).Decode(&s); err != nil {
		return nil, err
	}
	kept := s.Inventory.Resources[:0]
	for _, r := range s.Inventory.Resources {
		if r == nil || r.Type == "K8S::core::Event" || r.Type == "K8S::events.k8s.io::Event" {
			continue
		}
		if r.Labels == nil {
			r.Labels = map[string]string{}
		}
		if r.Owners == nil {
			r.Owners = []snapOwner{}
		}
		kept = append(kept, r)
	}
	s.Inventory.Resources = kept
	return &s, nil
}

func (s *snapDoc) incomplete() []string {
	var out []string
	for typ, c := range s.Inventory.Collections {
		if c.Status != "COMPLETE" {
			out = append(out, typ+"="+c.Status)
		}
	}
	sort.Strings(out)
	return out
}

func identity(a *snapAsset) string { return a.Type + "/" + a.ns() + "/" + a.Name }

// changedFields names the parts of two objects that differ, two levels
// deep, leaving out status (it changes without anyone changing the object).
func changedFields(a, b *snapAsset) []string {
	var out []string
	if !reflect.DeepEqual(a.Labels, b.Labels) {
		out = append(out, "labels")
	}
	if !reflect.DeepEqual(a.Owners, b.Owners) {
		out = append(out, "owners")
	}
	var pa, pb map[string]any
	_ = json.Unmarshal(a.Props, &pa)
	_ = json.Unmarshal(b.Props, &pb)
	keys := map[string]bool{}
	for k := range pa {
		keys[k] = true
	}
	for k := range pb {
		keys[k] = true
	}
	for k := range keys {
		if k == "status" {
			continue
		}
		ma, okA := pa[k].(map[string]any)
		mb, okB := pb[k].(map[string]any)
		if !okA || !okB {
			if !reflect.DeepEqual(pa[k], pb[k]) {
				out = append(out, k)
			}
			continue
		}
		sub := map[string]bool{}
		for x := range ma {
			sub[x] = true
		}
		for x := range mb {
			sub[x] = true
		}
		for x := range sub {
			if !reflect.DeepEqual(ma[x], mb[x]) {
				out = append(out, k+"."+x)
			}
		}
	}
	sort.Strings(out)
	return out
}

func compareAssets(base, head *snapDoc) []assetChange {
	baseByUID, headByUID := map[string]*snapAsset{}, map[string]*snapAsset{}
	for _, a := range base.Inventory.Resources {
		baseByUID[a.UID] = a
	}
	for _, a := range head.Inventory.Resources {
		headByUID[a.UID] = a
	}
	removedByID := map[string]*snapAsset{}
	for _, a := range base.Inventory.Resources {
		if headByUID[a.UID] == nil {
			removedByID[identity(a)] = a
		}
	}
	out := []assetChange{}
	for _, a := range head.Inventory.Resources {
		b := baseByUID[a.UID]
		switch {
		case b == nil && removedByID[identity(a)] != nil:
			old := removedByID[identity(a)]
			delete(removedByID, identity(a))
			out = append(out, assetChange{Change: assetRecreated, Kind: a.Kind, Namespace: a.ns(), Name: a.Name, UID: a.UID, BaseUID: old.UID})
		case b == nil:
			out = append(out, assetChange{Change: assetAdded, Kind: a.Kind, Namespace: a.ns(), Name: a.Name, UID: a.UID})
		default:
			if f := changedFields(b, a); len(f) > 0 {
				out = append(out, assetChange{Change: assetChanged, Kind: a.Kind, Namespace: a.ns(), Name: a.Name, UID: a.UID, Fields: f})
			}
		}
	}
	for _, a := range removedByID {
		out = append(out, assetChange{Change: assetRemoved, Kind: a.Kind, Namespace: a.ns(), Name: a.Name, UID: a.UID})
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Change != y.Change {
			return x.Change < y.Change
		}
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		if x.Namespace != y.Namespace {
			return x.Namespace < y.Namespace
		}
		return x.Name < y.Name
	})
	return out
}

// ---- paths ----

// diffName turns a uid into kind/namespace/name; a uid the snapshot did not
// name stays a uid ("이름 미확인").
func diffName(d *digestDoc, uid string) string {
	n, ok := d.Names[uid]
	if !ok {
		return "uid:" + uid
	}
	return n.Kind + "/" + n.Namespace + "/" + n.Name
}

// diffConnections is a path's connections by name, so the same connection
// to a recreated object compares equal.
func diffConnections(d *digestDoc, p *digestPath) []string {
	end := func(ref map[string]any) string {
		if refStr(ref, "kind") == "CloudIdentity" {
			if id := refStr(ref, "id"); id != "" {
				return "CloudIdentity/" + id
			}
		}
		return diffName(d, refStr(ref, "uid")) + "[" + refStr(ref, "container") + "]"
	}
	var out []string
	for _, c := range p.Connections {
		var b strings.Builder
		b.WriteString(c.Effect)
		if c.Source != nil {
			b.WriteString("|" + end(c.Source))
		}
		for _, v := range c.Via {
			b.WriteString(">" + diffName(d, v))
		}
		if c.Target != nil {
			b.WriteString("|" + end(c.Target))
		}
		out = append(out, b.String())
	}
	sort.Strings(out)
	return out
}

func diffUIDs(p *digestPath) []string {
	var out []string
	for _, c := range p.Connections {
		if c.Source != nil {
			out = append(out, refStr(c.Source, "uid"))
			if u := refStr(c.Source, "service_account_uid"); u != "" {
				out = append(out, u)
			}
		}
		out = append(out, c.Via...)
		if c.Target != nil {
			out = append(out, refStr(c.Target, "uid"))
			if u := refStr(c.Target, "service_account_uid"); u != "" {
				out = append(out, u)
			}
		}
	}
	return out
}

func pathsByKey(d *digestDoc) map[string]*digestPath {
	out := map[string]*digestPath{}
	for i := range d.Paths {
		p := &d.Paths[i]
		out[p.Scenario+"/"+p.Path] = p
	}
	return out
}

// compareResults compares two digests and, when both are given, their
// snapshots.
func compareResults(base, head *digestDoc, snaps [2]*snapDoc) *diffDoc {
	doc := &diffDoc{Counts: map[string]int{}, Paths: []pathChange{}, Warnings: []string{}, sides: [2]*digestDoc{base, head}}
	for _, c := range changeOrder {
		doc.Counts[c] = 0
	}
	byUID := map[string]assetChange{}
	if snaps[0] != nil && snaps[1] != nil {
		changes := compareAssets(snaps[0], snaps[1])
		doc.Assets = &diffAssets{Counts: map[string]int{}, Changes: changes}
		for _, c := range assetOrder {
			doc.Assets.Counts[c] = 0
		}
		for _, c := range changes {
			doc.Assets.Counts[c.Change]++
			byUID[c.UID] = c
			if c.BaseUID != "" {
				byUID[c.BaseUID] = c
			}
		}
		for i, label := range []string{"base", "head"} {
			if inc := snaps[i].incomplete(); len(inc) > 0 {
				doc.incomplete[i] = inc
				doc.Warnings = append(doc.Warnings, label+" snapshot has incomplete kinds: "+strings.Join(inc, ", "))
			}
		}
	}
	bp, hp := pathsByKey(base), pathsByKey(head)
	keys := map[string]bool{}
	for k := range bp {
		keys[k] = true
	}
	for k := range hp {
		keys[k] = true
	}
	for k := range keys {
		b, h := bp[k], hp[k]
		row := pathChange{Key: k}
		for _, p := range []*digestPath{h, b} {
			if p != nil {
				row.Scenario, row.Path, row.Name = p.Scenario, p.Path, p.Name
				break
			}
		}
		if b != nil {
			v := b.Value
			row.Base = &v
		}
		if h != nil {
			v := h.Value
			row.Head = &v
		}
		if b == nil || h == nil {
			row.Change = changeOutOfScope
		} else {
			row.Change = classify(b.Value, h.Value)
			if row.Change == changeKept {
				row.ConnectionsChanged = !reflect.DeepEqual(diffConnections(base, b), diffConnections(head, h))
			}
		}
		doc.Counts[row.Change]++
		if row.Change == changeUnchanged {
			continue
		}
		// objects of the path's connections that changed between the two
		// snapshots: shown with the change, not a cause
		seen := map[string]bool{}
		for _, p := range []*digestPath{b, h} {
			if p == nil {
				continue
			}
			for _, uid := range diffUIDs(p) {
				if c, ok := byUID[uid]; ok && !seen[c.UID] {
					seen[c.UID] = true
					row.ChangedObjects = append(row.ChangedObjects, c)
				}
			}
		}
		doc.Paths = append(doc.Paths, row)
	}
	sort.Slice(doc.Paths, func(i, j int) bool {
		if doc.Paths[i].Change != doc.Paths[j].Change {
			return doc.Paths[i].Change < doc.Paths[j].Change
		}
		return doc.Paths[i].Key < doc.Paths[j].Key
	})
	return doc
}

// ---- the command ----

// resultsOf is the results directory and report of an argument: a
// directory or its report.json, as report takes them.
func (a *app) resultsOf(arg string) (dir, report string, err error) {
	st, err := os.Stat(arg)
	switch {
	case err != nil:
		return "", "", withHints(runtimeErr(errors.New(a.tf("e_no_path", arg))), a.hint("h_results_dirs", resultsBase))
	case st.IsDir():
		report = filepath.Join(arg, reportFile)
		if !exists(report) {
			h := a.hint("h_scan")
			if exists(filepath.Join(arg, snapshotFile)) {
				h = a.hint("h_analyze", arg)
			}
			return "", "", withHints(runtimeErr(errors.New(a.tf("e_no_report", arg))), h)
		}
		return arg, report, nil
	default:
		return filepath.Dir(arg), arg, nil
	}
}

// resultsName is a directory scan made: <cluster>-<YYYYMMDD-HHMMSS>[-N].
var resultsName = regexp.MustCompile(`^(.+)-(\d{8}-\d{6})(?:-(\d+))?$`)

// latestPair is the two newest results of one cluster under resultsBase:
// the newest result, and the one before it with the same cluster part.
func latestPair() (string, string, bool) {
	all := savedResults()
	for i := 1; i < len(all); i++ {
		if all[i].cluster == all[0].cluster {
			return all[i].dir, all[0].dir, true
		}
	}
	return "", "", false
}

// latestResult is the newest result under resultsBase, of any cluster.
func latestResult() (string, bool) {
	if all := savedResults(); len(all) > 0 {
		return all[0].dir, true
	}
	return "", false
}

// savedResult is a results directory scan made under resultsBase.
type savedResult struct {
	dir, cluster, at string
	n                int
}

// savedResults are the results under resultsBase that have a report,
// newest first.
func savedResults() []savedResult {
	entries, err := os.ReadDir(resultsBase)
	if err != nil {
		return nil
	}
	var all []savedResult
	for _, e := range entries {
		m := resultsName.FindStringSubmatch(e.Name())
		if !e.IsDir() || m == nil || !exists(filepath.Join(resultsBase, e.Name(), reportFile)) {
			continue
		}
		n := 1
		if m[3] != "" {
			fmt.Sscan(m[3], &n)
		}
		all = append(all, savedResult{filepath.Join(resultsBase, e.Name()), m[1], m[2], n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].at != all[j].at {
			return all[i].at > all[j].at
		}
		return all[i].n > all[j].n
	})
	return all
}

func (a *app) diffCmd() *cobra.Command {
	format, output := "text", ""
	failOnNew := false
	var dirs []string
	c := &cobra.Command{
		Use:     "diff [OLD NEW]",
		Short:   a.t("diff_short"),
		Long:    a.t("diff_long"),
		Example: a.t("ex_diff"),
		Args: func(c *cobra.Command, args []string) error {
			if len(args) != 0 && len(args) != 2 {
				return withHints(usageErr(errors.New(a.t("e_diff_args"))), a.hint("h_diff_two"))
			}
			return nil
		},
		RunE: func(c *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return withHints(usageErr(errors.New(a.tf("e_format", format))), a.hint("h_values", "text, json"))
			}
			if len(args) == 0 {
				old, cur, ok := latestPair()
				if !ok {
					return withHints(usageErr(errors.New(a.tf("e_diff_auto", resultsBase))), a.hint("h_diff_two"), a.hint("h_scan"))
				}
				args = []string{old, cur}
			}
			doc, err := a.compareDirs([2]string{args[0], args[1]}, dirs)
			if err != nil {
				return err
			}

			toFile := output != "" && output != "-"
			var buf bytes.Buffer
			if format == "json" {
				b, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					return runtimeErr(err)
				}
				buf.Write(append(b, '\n'))
			} else {
				a.writeDiff(&buf, doc, a.color && !toFile)
			}
			if toFile {
				err = writeAtomic(output, buf.Bytes())
			} else {
				_, err = a.stdout.Write(buf.Bytes())
			}
			if err != nil {
				return runtimeErr(err)
			}
			if failOnNew && doc.Counts[changeNew] > 0 {
				return &exitError{code: exitPaths}
			}
			return nil
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "format", "", "f_format_diff", &format)
	a.own(fs, basic, "output", "o", "f_output_diff", &output)
	a.own(fs, basic, "fail-on-new", "", "f_fail_on_new", &failOnNew)
	a.own(fs, advanced, "scenarios-dir", "", "f_scenarios_dir", dirsVar{&dirs})
	return c
}

// compareDirs compares two results (directories or their report.json), the
// older first, as diff does.
func (a *app) compareDirs(args [2]string, dirs []string) (*diffDoc, error) {
	var shown, reports [2]string
	for i, arg := range args {
		dir, rep, err := a.resultsOf(arg)
		if err != nil {
			return nil, err
		}
		shown[i], reports[i] = dir, rep
	}
	if same(reports[0], reports[1]) {
		return nil, usageErr(errors.New(a.t("e_diff_same")))
	}
	// assets are compared only when both sides have their snapshot
	// (scan DIR -o writes a report alone)
	noSnap := ""
	for _, dir := range shown {
		if noSnap == "" && !exists(filepath.Join(dir, snapshotFile)) {
			noSnap = dir
		}
	}
	var digests [2]*digestDoc
	for i := range reports {
		d, err := a.digest(reports[i], filepath.Join(shown[i], snapshotFile), dirs)
		if err != nil {
			return nil, err
		}
		digests[i] = d
	}
	if x, y := digests[0].ClusterID, digests[1].ClusterID; x != "" && y != "" && x != y {
		return nil, usageErr(errors.New(a.tf("e_diff_cluster", x, y)))
	}
	var snaps [2]*snapDoc
	if noSnap == "" {
		for i, dir := range shown {
			sp := filepath.Join(dir, snapshotFile)
			s, err := readSnapshot(sp)
			if err != nil {
				return nil, runtimeErr(errors.New(a.tf("e_snapshot", sp, err)))
			}
			snaps[i] = s
		}
	}
	doc := compareResults(digests[0], digests[1], snaps)
	doc.noSnapshot = noSnap
	if noSnap != "" {
		doc.Warnings = append(doc.Warnings, "assets not compared: "+noSnap+" has no "+snapshotFile)
	}
	a.compareChecks(doc, shown)
	for i, d := range digests {
		s := diffSide{Dir: shown[i], ClusterID: d.ClusterID, CollectedAt: d.CollectedAt}
		if i == 0 {
			doc.Base = s
		} else {
			doc.Head = s
		}
	}
	if later(doc.Base.CollectedAt, doc.Head.CollectedAt) {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_diff_order", localTime(doc.Base.CollectedAt), localTime(doc.Head.CollectedAt)))
	}
	return doc, nil
}

// later reports whether RFC 3339 time x is after y (false when either is
// not a time).
func later(x, y string) bool {
	tx, err1 := time.Parse(time.RFC3339Nano, x)
	ty, err2 := time.Parse(time.RFC3339Nano, y)
	return err1 == nil && err2 == nil && tx.After(ty)
}

// ---- text ----

// writeDiff prints the comparison:
//
//	KubeSeek 스캔 비교
//	  이전  kubeseek-results/prod-20261208-030000  수집 2026-12-08 03:00
//	  최신  kubeseek-results/prod-20261209-030000  수집 2026-12-09 03:00
//
//	경로 판정 변화
//	  끊김           3   성립 → 불성립
//	  새로 성립      1   불성립 → 성립
//	  계속 성립     40   연결 바뀜 2
//	  ...
//
//	새로 성립  경로 1개
//	  KubeSeek-015  Secret 값 접근  KubeSeek-015/p003
//	    Pod demo/agent → Secret demo/db
//	    바뀐 객체: 변경 Pod demo/agent (spec.containers)
//
//	자산 변화  추가 3 · 삭제 1 · 변경 12 · 재생성 2
//	  ...
func (a *app) writeDiff(w io.Writer, doc *diffDoc, color bool) {
	c := func(code, s string) string { return paint(color, code, s) }
	fmt.Fprintln(w, c(cBold, a.t("diff_title")))
	sides := &table{}
	for _, s := range []struct {
		key  string
		side diffSide
	}{{"diff_old", doc.Base}, {"diff_new", doc.Head}} {
		row := []string{a.t(s.key), c(cCyan, s.side.Dir)}
		if s.side.CollectedAt != "" {
			row = append(row, c(cDim, a.tf("diff_collected", localTime(s.side.CollectedAt))))
		}
		sides.add(row...)
	}
	sides.print(w, "  ")
	if doc.Head.ClusterID != "" {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("diff_cluster", doc.Head.ClusterID)))
	}

	// counts
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("diff_paths")))
	counts := &table{right: map[int]bool{1: true}}
	connChanged := 0
	for _, p := range doc.Paths {
		if p.ConnectionsChanged {
			connChanged++
		}
	}
	for _, ch := range []string{changeResolved, changeNew, changeKept, changeDecided, changeBecameUnknown, changeUnchanged, changeOutOfScope} {
		n := doc.Counts[ch]
		label := a.t("ch_" + ch)
		switch {
		case ch == changeResolved && n > 0:
			label = c(cGreen, label)
		case ch == changeNew && n > 0, ch == changeKept && n > 0:
			label = c(cRed, label)
		case ch == changeBecameUnknown && n > 0:
			label = c(cYellow, label)
		}
		note := ""
		if k := "chw_" + ch; messages[k][0] != "" {
			note = a.t(k)
		}
		if ch == changeKept && connChanged > 0 {
			note = a.tf("diff_conn_changed", connChanged)
		}
		counts.add(label, fmt.Sprint(n), c(cDim, note))
	}
	counts.print(w, "  ")

	// the paths that changed, most telling first
	listed := false
	for _, sec := range []struct {
		change, title, code string
		only                func(pathChange) bool
	}{
		{changeNew, a.t("ch_NEW"), cRed, nil},
		{changeResolved, a.t("ch_RESOLVED"), cGreen, nil},
		{changeKept, a.t("diff_kept_conn"), cRed, func(p pathChange) bool { return p.ConnectionsChanged }},
		{changeBecameUnknown, a.t("ch_BECAME_UNKNOWN"), cYellow, nil},
		{changeDecided, a.t("ch_DECIDED"), "", nil},
		{changeOutOfScope, a.t("ch_OUT_OF_SCOPE"), cDim, nil},
	} {
		var rows []pathChange
		for _, p := range doc.Paths {
			if p.Change == sec.change && (sec.only == nil || sec.only(p)) {
				rows = append(rows, p)
			}
		}
		if len(rows) == 0 {
			continue
		}
		listed = true
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, sec.title)+"  "+c(cDim, a.tf("diff_count", len(rows))))
		const shown = 10
		for i, p := range rows {
			if i == shown {
				fmt.Fprintln(w, "  "+c(cDim, a.tf("diff_more", len(rows)-shown)))
				break
			}
			a.writeDiffPath(w, doc, p, sec.code, c)
		}
	}
	if !listed && doc.Counts[changeKept] == 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cGreen, a.t("diff_no_change")))
	}

	// assets
	fmt.Fprintln(w)
	if doc.Assets == nil {
		fmt.Fprintln(w, c(cBold, a.t("diff_assets"))+"  "+c(cDim, a.tf("diff_assets_skip", doc.noSnapshot, snapshotFile)))
	} else {
		n := doc.Assets.Counts
		fmt.Fprintln(w, c(cBold, a.t("diff_assets"))+"  "+c(cDim, a.tf("diff_assets_counts", n[assetAdded], n[assetRemoved], n[assetChanged], n[assetRecreated])))
		if len(doc.Assets.Changes) == 0 {
			fmt.Fprintln(w, "  "+a.t("diff_assets_none"))
		}
		t := &table{}
		const shownAssets = 15
		for i, ch := range doc.Assets.Changes {
			if i == shownAssets {
				break
			}
			t.add(a.t("as_"+ch.Change), assetText(ch), c(cDim, fieldsText(ch.Fields)))
		}
		t.print(w, "  ")
		if len(doc.Assets.Changes) > shownAssets {
			fmt.Fprintln(w, "  "+c(cDim, a.tf("diff_more", len(doc.Assets.Changes)-shownAssets)))
		}
	}

	a.writeDiffChecks(w, doc, c)

	// notes
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("sum_notes")))
	if doc.Checks != nil && doc.Checks.CatalogChanged {
		fmt.Fprintln(w, "  "+c(cYellow, a.t("diff_chk_catalog")))
	}
	for i, key := range []string{"diff_old", "diff_new"} {
		if inc := doc.incomplete[i]; len(inc) > 0 {
			fmt.Fprintln(w, "  "+c(cYellow, a.tf("diff_incomplete", a.t(key), strings.Join(inc, ", "))))
		}
	}
	fmt.Fprintln(w, "  "+a.t("diff_note_proof"))
	fmt.Fprintln(w, "  "+a.t("diff_note_objects"))

	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("sum_next")))
	next := &table{}
	next.add(c(cCyan, "kubeseek diff "+doc.Base.Dir+" "+doc.Head.Dir+" --format json"), a.t("diff_next_json"))
	next.print(w, "  ")
}

// writeDiffChecks is the posture check comparison:
//
//	설정 점검 변화  새로 실패 2 · 해결됨 3 · 판정됨 0 · 판단 불가가 됨 1 · 사라짐 0
//	  새로 실패  pod.privileged  Deployment shop/api  통과 → 실패
func (a *app) writeDiffChecks(w io.Writer, doc *diffDoc, c func(string, string) string) {
	fmt.Fprintln(w)
	cmp := doc.Checks
	if cmp == nil {
		fmt.Fprintln(w, c(cBold, a.t("diff_checks"))+"  "+c(cDim, a.tf("diff_checks_skip", doc.noChecks, checksFile)))
		return
	}
	groups := []struct {
		key, code string
		changes   []checks.Change
	}{
		{"diff_chk_new", cRed, cmp.NewlyFailing},
		{"diff_chk_resolved", cGreen, cmp.Resolved},
		{"diff_chk_decided", "", cmp.Decided},
		{"diff_chk_unknown", cYellow, cmp.BecameUnknown},
		{"diff_chk_gone", cDim, cmp.Gone},
	}
	var counts []string
	total := 0
	for _, g := range groups {
		counts = append(counts, a.t(g.key)+" "+fmt.Sprint(len(g.changes)))
		total += len(g.changes)
	}
	fmt.Fprintln(w, c(cBold, a.t("diff_checks"))+"  "+c(cDim, strings.Join(counts, " · ")))
	if total == 0 {
		fmt.Fprintln(w, "  "+a.t("diff_chk_none"))
		return
	}
	const shown = 10
	t := &table{} // one table, so the groups line up
	for _, g := range groups {
		for i, ch := range g.changes {
			if i == shown {
				t.add(c(cDim, a.tf("diff_more", len(g.changes)-shown)))
				break
			}
			name := ch.Kind + " " + ch.Name
			if ch.Namespace != "" {
				name = ch.Kind + " " + ch.Namespace + "/" + ch.Name
			}
			t.add(c(g.code, a.t(g.key)), ch.Check, name, c(cDim, a.checkResultText(ch.Old)+" → "+a.checkResultText(ch.New)))
		}
	}
	t.print(w, "  ")
}

// checkResultText is an object's result in a comparison; "" is absent.
func (a *app) checkResultText(r string) string {
	if r == "" {
		return a.t("diff_chk_absent")
	}
	return a.resultLabel(r)
}

// writeDiffPath is one changed path: its scenario, its verdicts when they
// say more than the section, its first connection and the objects of it
// that changed.
func (a *app) writeDiffPath(w io.Writer, doc *diffDoc, p pathChange, code string, c func(string, string) string) {
	head := []string{c(code, p.Scenario), p.Name, c(cDim, p.Key)}
	if p.Change == changeDecided || p.Change == changeBecameUnknown || p.Change == changeOutOfScope {
		head = append(head, c(cDim, a.valueText(p.Base)+" → "+a.valueText(p.Head)))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+strings.Join(head, "  "))
	// the connections NEW shows, or OLD's when the path no longer holds
	d := doc.sides[1]
	if p.Head == nil || p.Change == changeResolved {
		d = doc.sides[0]
	}
	var dp *digestPath
	if d != nil {
		dp = pathsByKey(d)[p.Key]
	}
	if dp != nil && len(dp.Connections) > 0 {
		cn := dp.Connections[0]
		fmt.Fprintln(w, "    "+a.connLine(d, cn.Source, cn.Via, cn.Target, c))
		if len(dp.Connections) > 1 {
			fmt.Fprintln(w, "    "+c(cDim, a.tf("diff_more_conns", len(dp.Connections)-1)))
		}
	}
	if len(p.ChangedObjects) > 0 {
		var parts []string
		const shownObjects = 3
		for i, o := range p.ChangedObjects {
			if i == shownObjects {
				parts = append(parts, fmt.Sprintf("+%d", len(p.ChangedObjects)-shownObjects))
				break
			}
			s := a.t("as_"+o.Change) + " " + assetText(o)
			if f := fieldsText(o.Fields); f != "" {
				s += " " + f
			}
			parts = append(parts, s)
		}
		fmt.Fprintln(w, "    "+c(cDim, a.t("diff_objects")+" "+strings.Join(parts, " · ")))
	}
}

func (a *app) valueText(v *string) string {
	if v == nil {
		return "-"
	}
	switch *v {
	case "TRUE":
		return a.t("sum_true")
	case "FALSE":
		return a.t("sum_false")
	}
	return a.t("sum_unknown")
}

func assetText(ch assetChange) string {
	if ch.Namespace == "" {
		return ch.Kind + " " + ch.Name
	}
	return ch.Kind + " " + ch.Namespace + "/" + ch.Name
}

func fieldsText(f []string) string {
	const shown = 4
	if len(f) == 0 {
		return ""
	}
	if len(f) > shown {
		return "(" + strings.Join(f[:shown], ", ") + fmt.Sprintf(", +%d)", len(f)-shown)
	}
	return "(" + strings.Join(f, ", ") + ")"
}
