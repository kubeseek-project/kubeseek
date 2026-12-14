package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// fixKindText names an enabler kind in the summary.
var fixKindText = map[string]string{
	"RBAC_GRANT":                     "RBAC 권한 부여",
	"ADMISSION_GAP":                  "admission 허용",
	"WORKLOAD_SECURITY":              "워크로드 보안 설정",
	"NODE_SETTING":                   "노드 설정",
	"TOKEN_EXPOSURE":                 "토큰 노출",
	"NETWORK_GAP":                    "네트워크 격리 부재",
	"CLOUD_IAM_TRUST":                "IAM 역할 신뢰 정책",
	"CLOUD_POD_IDENTITY_ASSOCIATION": "쓰이지 않는 Pod Identity 연결",
}

// fixPointsText renders witness_coverage.fix_points (none: empty, so a
// stored report without them summarizes as before).
func fixPointsText(cov any) string {
	wc, _ := cov.(map[string]any)
	fp, _ := wc["fix_points"].(map[string]any)
	if fp == nil {
		return ""
	}
	var b strings.Builder
	n := func(m map[string]any, k string) int64 { v, _ := wire.AsInt64(m[k]); return v }
	pts := CutPoints(fp)
	total := int64(len(pts)) + n(fp, "omitted_points")
	if _, ok := fp["cut_points"]; ok {
		total = n(fp, "cut_points")
	}
	fmt.Fprintf(&b, "고칠 지점: %d곳 (관찰된 증인 %d개 기준 추정, 고친 뒤 경로가 끊기는지는 재평가하지 않음)\n", total, n(fp, "witnesses"))
	for i, p := range pts {
		pm := p.(map[string]any)
		alts, _ := pm["alternatives"].([]any)
		for j, a := range alts {
			am := a.(map[string]any)
			lead := fmt.Sprintf("  %d. ", i+1)
			if j > 0 {
				lead = "     또는 "
			}
			kind := fixKindText[strOr(am["kind"])]
			if kind == "" {
				kind = strOr(am["kind"])
			}
			var objs []string
			ol, _ := am["objects"].([]any)
			for _, o := range ol {
				om, _ := o.(map[string]any)
				objs = append(objs, objText(om))
			}
			detail, _ := am["detail"].(map[string]any)
			if c := strOr(detail["container"]); c != "" && len(objs) > 0 {
				objs[len(objs)-1] += " 컨테이너 " + c
			}
			b.WriteString(lead + kind + ": " + strings.Join(objs, " + "))
			if len(objs) > 1 {
				b.WriteString(" (모두 고쳐야 함)")
			}
			if j == 0 {
				fmt.Fprintf(&b, " / 증인 %d개", n(pm, "covers"))
			}
			b.WriteString("\n")
			if set, _ := detail["settings"].([]any); len(set) > 0 {
				all := ""
				if len(set) > 1 {
					all = " (모두 바꿔야 함)"
				}
				fmt.Fprintf(&b, "     설정: %s%s\n", listText(set, len(set)), all)
			}
			if n := strOr(detail["static_pod_of_node"]); n != "" {
				fmt.Fprintf(&b, "     static Pod: 노드 %s의 manifest 파일에서 고침 (API로 바꿀 수 없음)\n", n)
			}
			if strOr(am["kind"]) == "CLOUD_IAM_TRUST" {
				if subs, _ := detail["intended_subjects"].([]any); len(subs) > 0 {
					fmt.Fprintf(&b, "     남길 주체: %s (sub를 이 목록으로 좁힘)\n", listText(subs, 3))
				} else {
					b.WriteString("     남길 주체: 없음 (이 클러스터 OIDC 제공자를 믿는 문장을 뺌)\n")
				}
			}
			if strOr(am["kind"]) == "CLOUD_POD_IDENTITY_ASSOCIATION" {
				fmt.Fprintf(&b, "     연결: %s/%s -> %s (ServiceAccount가 없음, 지금 쓰는 Pod 없음)\n",
					strOr(detail["namespace"]), strOr(detail["service_account"]), strOr(detail["role_arn"]))
			}
			if a := strOr(detail["assumed"]); a != "" {
				fmt.Fprintf(&b, "     가정: %s (설정이 수집되지 않아 경로의 승인된 가정으로 본 값)\n", a)
			}
			label := "허용 요청"
			if strOr(am["kind"]) != "RBAC_GRANT" {
				label = "기댄 판정"
			}
			if reqs, _ := am["requests"].([]any); len(reqs) > 0 {
				fmt.Fprintf(&b, "     %s: %s\n", label, listText(reqs, 3))
			}
		}
		b.WriteString(dimsText("     ", pm))
	}
	if u, _ := fp["without_enabler"].(map[string]any); u != nil {
		fmt.Fprintf(&b, "  조치 근거가 기록되지 않은 증인: %d개\n", n(u, "witnesses"))
		b.WriteString(dimsText("     ", u))
	}
	// untraced_witnesses counts true lineages merged without a trace: one
	// witness can be many lineages, so it is not in the unit of witnesses
	if k := n(fp, "untraced_witnesses"); k > 0 {
		fmt.Fprintf(&b, "  추적 없이 개수만 센 참 계보 %d개 (증인 수가 아님: 한 증인이 여러 계보로 세질 수 있음, 고칠 지점 계산에서 빠짐)\n", k)
	}
	return b.String()
}

// CutPoints are the points of fix_points the greedy cut picked: those
// with a cut_order (every point of a report written before cut_order
// existed). The summary, digest and HTML show only these; the others are
// for the action recommendation.
func CutPoints(fp map[string]any) []any {
	pts, _ := fp["points"].([]any)
	var out []any
	for _, p := range pts {
		pm, _ := p.(map[string]any)
		if o, ok := pm["cut_order"]; ok && o == nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// dimsText: the starts and the attacker's choices of a point.
func dimsText(indent string, pm map[string]any) string {
	var b strings.Builder
	if s, _ := pm["starts"].(map[string]any); s != nil {
		fmt.Fprintf(&b, "%s시작: %s\n", indent, dimText(s))
	}
	ch, _ := pm["attacker_choices"].(map[string]any)
	var keys []string
	for k := range ch {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		d, _ := ch[k].(map[string]any)
		c, _ := wire.AsInt64(d["count"])
		more := ""
		if d["more"] == true {
			more = "+"
		}
		parts = append(parts, fmt.Sprintf("%s %d%s", k, c, more))
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, "%s공격자 선택지: %s\n", indent, strings.Join(parts, " · "))
	}
	return b.String()
}

func dimText(d map[string]any) string {
	c, _ := wire.AsInt64(d["count"])
	ex, _ := d["examples"].([]any)
	s := fmt.Sprintf("%d곳", c)
	if d["more"] == true {
		s += " 이상"
	}
	if len(ex) > 0 {
		s += " (예: " + listText(ex, 3) + ")"
	}
	return s
}

func listText(xs []any, max int) string {
	var out []string
	for i, x := range xs {
		if i == max {
			out = append(out, fmt.Sprintf("외 %d개", len(xs)-max))
			break
		}
		out = append(out, fmt.Sprint(x))
	}
	return strings.Join(out, ", ")
}

func objText(o map[string]any) string {
	kind, ns, name := strOr(o["kind"]), strOr(o["namespace"]), strOr(o["name"])
	if ns != "" {
		return kind + " " + ns + "/" + name
	}
	return kind + " " + name
}
