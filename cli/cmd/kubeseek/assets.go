package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

// kubeseek assets [DIR|snapshot.json]: lists the Kubernetes objects of a
// collected snapshot as a table, CSV (same columns as the dashboard's
// assetsCSV), or JSON. Reads snapshot.json directly without running the
// engine.

func init() {
	for k, v := range assetsMessages {
		messages[k] = v
	}
	for k, v := range map[string]string{
		"f_assets_kind":      "KIND",
		"f_assets_namespace": "NAMESPACE",
		"f_assets_search":    "TEXT",
		"f_format_assets":    "text|csv|json",
	} {
		ownArgs[k] = v
	}
}

var assetsMessages = map[string][2]string{
	"assets_short": {"List the collected cluster assets (text, csv, json)", "수집한 클러스터 자산 목록·CSV 보기"},
	"assets_long": {"Lists the Kubernetes objects saved in DIR/snapshot.json (or a snapshot.json file) as a table, CSV, or JSON.\n\n" +
		"Without DIR: the results of the last scan in this kubeseek session, else the newest in " + resultsBase + ". " +
		"Filter by --kind, --namespace (use - for cluster-scoped objects), or --search. CSV uses the same columns as the dashboard.",
		"DIR/snapshot.json(또는 지정한 snapshot.json 파일)에 저장된 쿠버네티스 객체를 표, CSV, JSON으로 보여 줍니다.\n\n" +
			"DIR이 없으면 이 세션에서 마지막으로 한 scan의 결과를, 없으면 " + resultsBase + "에서 가장 최근 결과를 읽습니다. " +
			"--kind, --namespace(클러스터 범위 객체는 -), --search로 걸러 볼 수 있습니다. CSV는 대시보드와 같은 열을 씁니다."},
	"ex_assets": {"  # Assets of the last scan\n  kubeseek assets\n\n  # Pods and Deployments in one namespace\n  kubeseek assets out/prod --kind Pod,Deployment -n shop\n\n  # Export every asset as CSV\n  kubeseek assets out/prod --format csv -o assets.csv",
		"  # 마지막 scan의 자산 목록\n  kubeseek assets\n\n  # 네임스페이스 하나의 Pod·Deployment만 보기\n  kubeseek assets out/prod --kind Pod,Deployment -n shop\n\n  # 모든 자산을 CSV로 내보내기\n  kubeseek assets out/prod --format csv -o assets.csv"},
	"f_assets_kind":      {"resource kinds to list (e.g. Pod,Deployment)", "보일 리소스 종류 (예: Pod,Deployment)"},
	"f_assets_namespace": {"keep only objects in this namespace (- for cluster-scoped objects)", "이 네임스페이스의 객체만 보기 (클러스터 범위는 -)"},
	"f_assets_search":    {"keep only objects matching this text (kind, namespace, name, uid, or label)", "이 문구가 들어간 객체만 보기 (종류·네임스페이스·이름·UID·라벨)"},
	"f_format_assets":    {"output format: text, csv or json", "출력 형식: text, csv, json"},
	"assets_head":        {"Assets  %s · %d objects", "자산  %s · 객체 %d개"},
	"assets_head_sub":    {"Assets  %s · %d/%d objects", "자산  %s · 객체 %d/%d개"},
	"assets_incomplete":  {"Incomplete collection: %s", "일부 수집 불완전: %s"},
	"assets_none":        {"No assets match.", "조건에 맞는 자산이 없습니다."},
	"assets_cond_kind":   {"kind %s", "종류 %s"},
	"assets_cond_ns_cls": {"cluster-scoped", "클러스터 범위"},
	"e_assets_format":    {"%s: unsupported snapshot format %q", "%s: 지원하지 않는 스냅샷 형식 %q"},
	"col_kind":           {"KIND", "종류"},
	"col_namespace":      {"NAMESPACE", "네임스페이스"},
	"col_name":           {"NAME", "이름"},
	"col_owners":         {"OWNERS", "소유자"},
	"col_status":         {"STATUS", "수집 상태"},
}

type assetsFlags struct {
	kinds     []string
	namespace string
	search    string
	format    string
	output    string
}

func (a *app) assetsCmd() *cobra.Command {
	o := &assetsFlags{format: "text"}
	c := &cobra.Command{
		Use:     "assets [DIR|snapshot.json]",
		Short:   a.t("assets_short"),
		Long:    a.t("assets_long"),
		Example: a.t("ex_assets"),
		Args:    cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return a.runAssets(o, args)
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "kind", "", "f_assets_kind", &o.kinds)
	a.own(fs, basic, "namespace", "n", "f_assets_namespace", &o.namespace)
	a.own(fs, basic, "search", "", "f_assets_search", &o.search)
	a.own(fs, basic, "format", "", "f_format_assets", &o.format)
	a.own(fs, basic, "output", "o", "f_output_plain", &o.output)
	return c
}

type assetOwner struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
	Controller bool   `json:"controller,omitempty"`
}

type assetItem struct {
	UID        string            `json:"uid"`
	Type       string            `json:"type"`
	Kind       string            `json:"kind"`
	APIVersion string            `json:"api_version"`
	Namespace  string            `json:"namespace,omitempty"`
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels"`
	Owners     []assetOwner      `json:"owners"`
	Status     string            `json:"collection_status"`
}

type assetKindInfo struct {
	Type       string `json:"type"`
	Kind       string `json:"kind"`
	APIVersion string `json:"api_version,omitempty"`
	Namespaced bool   `json:"namespaced"`
	Count      int    `json:"count"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
}

type snapshotAssets struct {
	ClusterID   string
	CollectedAt string
	Kinds       []assetKindInfo
	Assets      []assetItem
}

func unlistedAssetType(typ string) bool {
	return typ == "K8S::core::Event" || typ == "K8S::events.k8s.io::Event"
}

func assetKindOf(typ string) string {
	if i := strings.LastIndex(typ, "::"); i >= 0 {
		return typ[i+2:]
	}
	return typ
}

const snapshotFormat = "kubeseek.snapshot.v1"

func (a *app) readSnapshotAssets(path string) (*snapshotAssets, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var raw struct {
		Format      string `json:"format"`
		ClusterID   string `json:"cluster_id"`
		CollectedAt string `json:"collected_at"`
		Inventory   struct {
			Collections map[string]struct {
				Count    int    `json:"count"`
				Status   string `json:"status"`
				Reason   string `json:"reason"`
				Selected *struct {
					APIVersion string `json:"api_version"`
					Namespaced bool   `json:"namespaced"`
				} `json:"selected"`
			} `json:"collections"`
			Resources []struct {
				UID        string            `json:"uid"`
				Type       string            `json:"type"`
				Kind       string            `json:"kind"`
				APIVersion string            `json:"api_version"`
				Namespace  *string           `json:"namespace"`
				Name       string            `json:"name"`
				Labels     map[string]string `json:"labels"`
				Owners     []assetOwner      `json:"owner_references"`
			} `json:"resources"`
		} `json:"inventory"`
	}
	if err := json.NewDecoder(f).Decode(&raw); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if raw.Format != snapshotFormat {
		return nil, errors.New(a.tf("e_assets_format", path, raw.Format))
	}
	out := &snapshotAssets{ClusterID: raw.ClusterID, CollectedAt: raw.CollectedAt, Kinds: []assetKindInfo{}, Assets: []assetItem{}}
	statusByType := map[string]string{}
	for typ, c := range raw.Inventory.Collections {
		statusByType[typ] = c.Status
		if unlistedAssetType(typ) {
			continue
		}
		k := assetKindInfo{Type: typ, Kind: assetKindOf(typ), Count: c.Count, Status: c.Status, Reason: c.Reason}
		if c.Selected != nil {
			k.APIVersion, k.Namespaced = c.Selected.APIVersion, c.Selected.Namespaced
		}
		out.Kinds = append(out.Kinds, k)
	}
	sort.Slice(out.Kinds, func(i, j int) bool { return out.Kinds[i].Type < out.Kinds[j].Type })
	for _, r := range raw.Inventory.Resources {
		if unlistedAssetType(r.Type) {
			continue
		}
		ns := ""
		if r.Namespace != nil {
			ns = *r.Namespace
		}
		labels := r.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		owners := r.Owners
		if owners == nil {
			owners = []assetOwner{}
		}
		st := statusByType[r.Type]
		if st == "" {
			st = "UNKNOWN"
		}
		out.Assets = append(out.Assets, assetItem{
			UID: r.UID, Type: r.Type, Kind: r.Kind, APIVersion: r.APIVersion,
			Namespace: ns, Name: r.Name, Labels: labels, Owners: owners, Status: st,
		})
	}
	sort.Slice(out.Assets, func(i, j int) bool {
		a, b := out.Assets[i], out.Assets[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.UID < b.UID
	})
	return out, nil
}

func (a *app) runAssets(o *assetsFlags, args []string) error {
	switch o.format {
	case "text", "csv", "json":
	default:
		return withHints(usageErr(errors.New(a.tf("e_format", o.format))), a.hint("h_values", "text, csv, json"))
	}
	var err error
	if o.kinds, err = a.lowerAll("--kind", o.kinds, nil); err != nil {
		return err
	}
	target := ""
	if len(args) == 1 {
		target = args[0]
	} else {
		d, ok := a.lastDir, a.lastDir != ""
		if !ok {
			d, ok = latestResult()
		}
		if !ok {
			return withHints(usageErr(errors.New(a.tf("e_report_none", resultsBase))), a.hint("h_scan"))
		}
		fmt.Fprintln(a.stderr, a.tf("report_using", d))
		target = d
	}
	shown := target
	st, err := os.Stat(target)
	if err != nil {
		return withHints(runtimeErr(errors.New(a.tf("e_no_path", target))), a.hint("h_results_dirs", resultsBase))
	}
	snapPath := target
	if st.IsDir() {
		snapPath = filepath.Join(target, snapshotFile)
		if !exists(snapPath) {
			return withHints(runtimeErr(errors.New(a.tf("e_no_snapshot", target))), a.hint("h_collect", target))
		}
	}
	doc, err := a.readSnapshotAssets(snapPath)
	if err != nil {
		return runtimeErr(err)
	}
	filtered := filterAssets(doc.Assets, o)

	toFile := o.output != "" && o.output != "-"
	color := a.color && !toFile
	var buf bytes.Buffer
	switch o.format {
	case "json":
		payload := map[string]any{
			"format":       "kubeseek.assets.v1",
			"cluster_id":   doc.ClusterID,
			"collected_at": doc.CollectedAt,
			"kinds":        doc.Kinds,
			"assets":       filtered,
		}
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return runtimeErr(err)
		}
	case "csv":
		if err := writeAssetsCSV(&buf, filtered, toFile); err != nil {
			return runtimeErr(err)
		}
	default:
		a.writeAssetsText(&buf, shown, doc, filtered, o, color)
	}
	if !toFile {
		_, err := a.stdout.Write(buf.Bytes())
		return runtimeErr(err)
	}
	return runtimeErr(writeAtomic(o.output, buf.Bytes()))
}

func filterAssets(items []assetItem, o *assetsFlags) []assetItem {
	q := strings.ToLower(o.search)
	out := make([]assetItem, 0, len(items))
	for _, it := range items {
		if len(o.kinds) > 0 && !contains(o.kinds, strings.ToLower(it.Kind)) {
			continue
		}
		if o.namespace != "" {
			if o.namespace == "-" {
				if it.Namespace != "" {
					continue
				}
			} else if it.Namespace != o.namespace && !(it.Kind == "Namespace" && it.Name == o.namespace) {
				continue
			}
		}
		if q != "" && !assetMatchesSearch(it, q) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func assetMatchesSearch(it assetItem, q string) bool {
	for _, s := range []string{it.Kind, it.Namespace, it.Name, it.UID, it.Namespace + "/" + it.Name} {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	for k, v := range it.Labels {
		if strings.Contains(strings.ToLower(k+"="+v), q) {
			return true
		}
	}
	return false
}

func formatAssetLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + labels[k]
	}
	return strings.Join(parts, ";")
}

func formatAssetOwners(owners []assetOwner) string {
	if len(owners) == 0 {
		return ""
	}
	parts := make([]string, len(owners))
	for i, o := range owners {
		parts[i] = o.Kind + "/" + o.Name
	}
	return strings.Join(parts, ";")
}

func writeAssetsCSV(w io.Writer, items []assetItem, bom bool) error {
	rows := [][]string{{"kind", "namespace", "name", "uid", "api_version", "labels", "owners", "collection_status"}}
	for _, it := range items {
		rows = append(rows, []string{
			it.Kind, it.Namespace, it.Name, it.UID, it.APIVersion,
			formatAssetLabels(it.Labels), formatAssetOwners(it.Owners), it.Status,
		})
	}
	var b strings.Builder
	if bom {
		b.WriteString("\uFEFF")
	}
	for i, row := range rows {
		if i > 0 {
			b.WriteString("\r\n")
		}
		for j, cell := range row {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(cell))
		}
	}
	b.WriteString("\r\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func (a *app) writeAssetsText(w io.Writer, shown string, doc *snapshotAssets, items []assetItem, o *assetsFlags, color bool) {
	c := func(code, s string) string { return paint(color, code, s) }
	filtered := len(o.kinds) > 0 || o.namespace != "" || o.search != ""
	if filtered {
		fmt.Fprintln(w, c(cBold, a.tf("assets_head_sub", shown, len(items), len(doc.Assets))))
		var conds []string
		if len(o.kinds) > 0 {
			conds = append(conds, a.tf("assets_cond_kind", strings.Join(o.kinds, ", ")))
		}
		if o.namespace == "-" {
			conds = append(conds, a.t("assets_cond_ns_cls"))
		} else if o.namespace != "" {
			conds = append(conds, a.tf("chk_cond_ns", o.namespace))
		}
		if o.search != "" {
			conds = append(conds, a.tf("rep_cond_search", o.search))
		}
		fmt.Fprintln(w, c(cDim, a.tf("chk_filtered", strings.Join(conds, " · "))))
	} else {
		fmt.Fprintln(w, c(cBold, a.tf("assets_head", shown, len(doc.Assets))))
	}
	if doc.ClusterID != "" {
		fmt.Fprintln(w, c(cDim, a.tf("sum_cluster", doc.ClusterID, localTime(doc.CollectedAt))))
	}
	var incomplete []string
	for _, k := range doc.Kinds {
		if k.Status != "COMPLETE" && k.Reason != "api_not_served" && k.Reason != "kind_not_served" {
			s := k.Kind
			if k.Reason != "" {
				s += " (" + k.Reason + ")"
			}
			incomplete = append(incomplete, s)
		}
	}
	if len(incomplete) > 0 {
		fmt.Fprintln(w, c(cYellow, a.tf("assets_incomplete", strings.Join(incomplete, ", "))))
	}
	fmt.Fprintln(w)
	if len(items) == 0 {
		fmt.Fprintln(w, c(cDim, a.t("assets_none")))
		return
	}
	tb := &table{}
	tb.add(c(cDim, a.t("col_kind")), c(cDim, a.t("col_namespace")), c(cDim, a.t("col_name")), c(cDim, a.t("col_owners")), c(cDim, a.t("col_status")))
	for _, it := range items {
		ns := it.Namespace
		if ns == "" {
			ns = "—"
		}
		owners := formatAssetOwners(it.Owners)
		if owners == "" {
			owners = "—"
		}
		st := it.Status
		if st != "COMPLETE" {
			st = c(cYellow, st)
		}
		tb.add(it.Kind, ns, it.Name, owners, st)
	}
	tb.print(w, "")
}
