package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// SummaryInputs are file-level facts not stored inside the report.
type SummaryInputs struct {
	FileSHA         string
	ModelPlanDigest string
	NativeHelperSHA string
}

// Summary renders the Korean text summary from a verified report document.
// It contains no verdict logic of its own: every value is read back from
// the report.
func Summary(doc map[string]any, in SummaryInputs) string {
	if doc["report_detail"] == DetailFindings {
		return findingsSummary(doc, in)
	}
	return fullSummary(doc, in)
}

func valueText(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "true"
		}
		return "false"
	case string:
		return x
	}
	return fmt.Sprint(v)
}

func reasonsText(cov any) (string, string) {
	m, _ := cov.(map[string]any)
	st, _ := m["status"].(string)
	var rs []string
	if list, ok := m["reasons"].([]any); ok {
		for _, r := range list {
			rs = append(rs, fmt.Sprint(r))
		}
	}
	return st, "[" + strings.Join(rs, ", ") + "]"
}

// controlPlaneText renders the control_plane section.
func controlPlaneText(doc map[string]any) string {
	cp, ok := doc["control_plane"].(map[string]any)
	if !ok {
		return ""
	}
	var b strings.Builder
	hosting := map[string]string{"MANAGED": "관리형", "SELF_MANAGED": "자체 구축", "UNKNOWN": "판별 불가"}[strOr(cp["hosting"])]
	provider := ""
	if p, ok := cp["provider"].(string); ok {
		provider = " (" + p + ")"
	}
	fmt.Fprintf(&b, "컨트롤 플레인: %s%s\n", hosting, provider)
	gaps, _ := cp["collection_gaps"].([]any)
	for _, g := range gaps {
		gm, _ := g.(map[string]any)
		why := strOr(gm["reason"])
		switch {
		case strings.HasPrefix(why, "MANAGED_CONTROL_PLANE_NOT_COLLECTABLE"):
			why = "관리형 컨트롤 플레인이라 수집할 수 없음"
		case why == "CONFIGURATION_FILE_CONTENT_NOT_COLLECTED":
			why = "설정 파일은 지정돼 있으나 내용을 수집하지 않음"
		case why == "NOT_COLLECTED_HOSTING_UNKNOWN":
			why = "수집되지 않음 (컨트롤 플레인 형태 판별 불가)"
		case why == "aws_auth_parse_failed":
			why = "해석에 실패해 내용을 버림"
		case strings.HasPrefix(why, "FORBIDDEN"):
			why = "권한 부족(FORBIDDEN)"
		case strings.HasPrefix(why, "PARTIAL"):
			why = "일부만 수집됨(PARTIAL)"
		case strings.HasPrefix(why, "ERROR"):
			why = "수집 오류(ERROR)"
		default:
			why = "수집되지 않음"
		}
		fmt.Fprintf(&b, "수집 공백: %s — %s\n", strOr(gm["item"]), why)
	}
	if aa, ok := cp["eks_aws_auth"].(map[string]any); ok && strOr(aa["status"]) == "PRESENT" {
		if ms, _ := aa["mappings"].([]any); len(ms) > 0 {
			fmt.Fprintf(&b, "EKS aws-auth 매핑: %d건\n", len(ms))
			for _, m := range ms {
				mm, _ := m.(map[string]any)
				var gs []string
				if rawGroups, ok := mm["groups"].([]any); ok {
					for _, g := range rawGroups {
						gs = append(gs, strOr(g))
					}
				}
				fmt.Fprintf(&b, "  - %s (%s) -> 사용자 %s, 그룹 [%s]\n", strOr(mm["arn"]), strOr(mm["kind"]), strOr(mm["username"]), strings.Join(gs, ", "))
			}
		}
	}
	if irsa, _ := cp["eks_irsa_service_accounts"].([]any); len(irsa) > 0 {
		fmt.Fprintf(&b, "EKS IRSA 연결 ServiceAccount: %d개\n", len(irsa))
		for _, item := range irsa {
			im, _ := item.(map[string]any)
			tp := strOr(im["trust_policy"])
			if tp != "" {
				fmt.Fprintf(&b, "  - %s/%s -> %s (신뢰 정책: %s)\n", strOr(im["namespace"]), strOr(im["name"]), strOr(im["role_arn"]), tp)
			} else {
				fmt.Fprintf(&b, "  - %s/%s -> %s\n", strOr(im["namespace"]), strOr(im["name"]), strOr(im["role_arn"]))
			}
		}
	}
	if pi, _ := cp["eks_pod_identity_associations"].([]any); len(pi) > 0 {
		fmt.Fprintf(&b, "EKS Pod Identity 연결: %d건\n", len(pi))
		for _, item := range pi {
			im, _ := item.(map[string]any)
			tp := strOr(im["trust_policy"])
			if tp != "" {
				fmt.Fprintf(&b, "  - %s/%s -> %s (신뢰 정책: %s)\n", strOr(im["namespace"]), strOr(im["service_account"]), strOr(im["role_arn"]), tp)
			} else {
				fmt.Fprintf(&b, "  - %s/%s -> %s\n", strOr(im["namespace"]), strOr(im["service_account"]), strOr(im["role_arn"]))
			}
		}
	}
	if sm, _ := cp["eks_system_masters"].([]any); len(sm) > 0 {
		fmt.Fprintf(&b, "EKS 클러스터 관리자 대응(system:masters / ClusterAdminPolicy): %d건\n", len(sm))
		for _, item := range sm {
			im, _ := item.(map[string]any)
			fmt.Fprintf(&b, "  - %s (%s)\n", strOr(im["principal_arn"]), strOr(im["basis"]))
		}
	}
	if awsSup, ok := cp["aws_supplement"].(map[string]any); ok {
		aeCount, _ := wire.AsInt64(awsSup["access_entries_count"])
		roleCount, _ := wire.AsInt64(awsSup["iam_roles_count"])
		piCount, _ := wire.AsInt64(awsSup["pod_identity_associations_count"])
		ec2Count, _ := wire.AsInt64(awsSup["ec2_instances_count"])
		profCount, _ := wire.AsInt64(awsSup["iam_instance_profiles_count"])
		extra := ""
		if piCount > 0 {
			extra += fmt.Sprintf(", Pod Identity %d건", piCount)
		}
		if ec2Count > 0 {
			extra += fmt.Sprintf(", EC2 %d건", ec2Count)
		}
		if profCount > 0 {
			extra += fmt.Sprintf(", 인스턴스 프로파일 %d건", profCount)
		}
		suffix := ""
		if awsSup["unverified_on_live_eks"] == true {
			suffix = ", 실제 EKS 미검증"
		}
		cname := strOr(awsSup["cluster_name"])
		if cname == "" {
			cname = "-"
		}
		reg := strOr(awsSup["region"])
		if reg == "" {
			reg = "-"
		}
		fmt.Fprintf(&b, "AWS EKS 보충: 클러스터 %s (리전 %s, 출처 %s, 액세스 항목 %d건, IAM 역할(신뢰 정책) %d건%s%s)\n",
			cname, reg, strOr(awsSup["source"]), aeCount, roleCount, extra, suffix)
	}
	if cl, ok := cp["cloud_paths"].(map[string]any); ok {
		status := strOr(cl["status"])
		reason := strOr(cl["reason"])
		prov := strOr(cl["provider"])
		added, _ := wire.AsInt64(cl["paths_added"])
		switch status {
		case "APPLIED":
			suffix := ""
			if cl["unverified_on_live_eks"] == true {
				suffix = ", 실제 EKS 미검증"
			}
			fmt.Fprintf(&b, "클라우드 신원 경로: 적용됨 (%d개 경로%s)\n", added, suffix)
		case "NOT_APPLICABLE":
			switch reason {
			case "no_cloud_evidence":
				b.WriteString("클라우드 신원 경로: 적용 안 됨 — 클라우드 근거 없음\n")
			case "adapter_not_implemented":
				if prov != "" {
					fmt.Fprintf(&b, "클라우드 신원 경로: 적용 안 됨 — %s 어댑터 미구현\n", prov)
				} else {
					b.WriteString("클라우드 신원 경로: 적용 안 됨 — 어댑터 미구현\n")
				}
			case "forced_off":
				b.WriteString("클라우드 신원 경로: 적용 안 됨 — --cloud-paths off\n")
			case "explicit_selection_without_cloud_paths":
				b.WriteString("클라우드 신원 경로: 적용 안 됨 — 명시적 시나리오 선택에 포함되지 않음\n")
			default:
				fmt.Fprintf(&b, "클라우드 신원 경로: 적용 안 됨 (%s)\n", reason)
			}
		}
	}
	recs, _ := cp["recommendations"].([]any)
	for _, r := range recs {
		rm, _ := r.(map[string]any)
		if rm["command"] == "probe-admission" {
			b.WriteString("권장: PSA 면제 판정이 모델 가정에 의존합니다. probe-admission으로 dry-run 탐침을 수집해 run --admission-probes로 넣으면 관측값으로 판정합니다.\n")
		}
	}
	return b.String()
}

func integrityValue(doc map[string]any) string {
	iv, _ := doc["integrity"].(map[string]any)
	s, _ := iv["value"].(string)
	return s
}

func strOr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func findingsSummary(doc map[string]any, in SummaryInputs) string {
	var b strings.Builder
	results, _ := doc["results"].([]any)
	nT, nTotal, nU, nIncomplete := 0, 0, 0, 0
	type pathRef struct {
		def  string
		path map[string]any
	}
	var positives []pathRef
	for _, r := range results {
		row := r.(map[string]any)
		for _, p := range row["paths"].([]any) {
			pm := p.(map[string]any)
			nTotal++
			switch bucket(pm["result"]) {
			case "TRUE":
				nT++
				positives = append(positives, pathRef{strOr(row["definition_ref"]), pm})
			case "UNKNOWN":
				nU++
			}
			if pm["enumeration_complete"] != true {
				nIncomplete++
			}
		}
	}
	b.WriteString("KubeSeek 성립 공격 경로\n")
	fmt.Fprintf(&b, "성립 %d개. 선택 경로 %d개 중 미확정 %d개, 후보 열거 미완료 %d개.\n", nT, nTotal, nU, nIncomplete)
	b.WriteString("구성 평가 결과입니다. 실제 API 호출이나 배포 실행을 뜻하지 않습니다.\n")
	for _, pr := range positives {
		p := pr.path
		b.WriteString("\n")
		fmt.Fprintf(&b, "%s / %s: 성립\n", pr.def, strOr(p["id"]))
		attempts, _ := wire.AsInt64(p["attempts"])
		fmt.Fprintf(&b, "후보 열거 완료: %s, 시도: %d\n", valueText(p["enumeration_complete"]), attempts)
		st, rs := reasonsText(p["witness_coverage"])
		fmt.Fprintf(&b, "증인 보존: %s / 사유 %s\n", st, rs)
		b.WriteString(fixPointsText(p["witness_coverage"]))
		b.WriteString(relationsText(p["witness_coverage"]))
		cands, _ := p["candidates"].([]any)
		rels := map[string]bool{}
		var modelIDs []string
		seenModel := map[string]bool{}
		for _, c := range cands {
			cm := c.(map[string]any)
			if id, ok := cm["relationship_id"].(string); ok {
				rels[id] = true
			}
			mp, _ := cm["model_profile"].(map[string]any)
			if id := strOr(mp["id"]); id != "" && !seenModel[id] {
				seenModel[id] = true
				modelIDs = append(modelIDs, id)
			}
		}
		retained := int64(0)
		for _, m := range p["models"].([]any) {
			wc, _ := m.(map[string]any)["witness_coverage"].(map[string]any)
			n, _ := wire.AsInt64(wc["retained"])
			retained += n
		}
		line := fmt.Sprintf("표시된 관계 식별자: %d개 / 모델별 증인: %d개", len(rels), retained)
		rst, _ := reasonsText(p["relationship_coverage"])
		if rst != "COMPLETE" || st != "COMPLETE" {
			line += " / 관계 또는 증인 범위 미확정"
		}
		b.WriteString(line + "\n")
		fmt.Fprintf(&b, "성공 후보 / 모델 %s\n", strings.Join(modelIDs, ", "))
		for _, c := range cands {
			cm := c.(map[string]any)
			n, _ := wire.AsInt64(cm["witness_variant_count"])
			fmt.Fprintf(&b, "관계: %s / 식별 %s / 같은 모델 사례 %d\n", strOr(cm["relationship_id"]), strOr(cm["relationship_key_status"]), n)
		}
		if len(cands) > 0 {
			tr, _ := cands[0].(map[string]any)["trace"].(map[string]any)
			steps, _ := tr["steps"].([]any)
			for _, s := range steps {
				sm := s.(map[string]any)
				fmt.Fprintf(&b, "단계 %s: %s\n", strOr(sm["step"]), strOr(sm["action"]))
				if sm["request_status"] == "SELECTED_NOT_MATERIALIZED" {
					b.WriteString("  선택 요청은 평가 중 구체화되지 않았습니다.\n")
				}
			}
			calcs, _ := tr["calculations"].([]any)
			for _, c := range calcs {
				k := c.(map[string]any)
				res, _ := k["result"].(map[string]any)
				fmt.Fprintf(&b, "구성 평가: %s / %s / 결과 %s\n", strOr(k["scope"]), strOr(k["operation"]), valueText(res["value"]))
			}
		}
		b.WriteString("검토 지점: 위 단계의 주체, 대상과 권한을 상세 근거와 함께 검토\n")
	}
	b.WriteString(controlPlaneText(doc))
	b.WriteString("\n상세 근거: 연결된 JSON 보고서\n")
	fmt.Fprintf(&b, "JSON 저장 파일 SHA-256: %s\n", in.FileSHA)
	fmt.Fprintf(&b, "보고서 무결성 SHA-256 (canonical 본문): %s\n", integrityValue(doc))
	fmt.Fprintf(&b, "스냅샷 SHA-256: %s\n", strOr(doc["snapshot_sha256"]))
	fmt.Fprintf(&b, "보고서 분석 요약 SHA-256: %s\n", strOr(doc["analysis_sha256"]))
	fmt.Fprintf(&b, "모델 계획 SHA-256: %s\n", in.ModelPlanDigest)
	fmt.Fprintf(&b, "native helper SHA-256: %s\n", in.NativeHelperSHA)
	return b.String()
}

func fullSummary(doc map[string]any, in SummaryInputs) string {
	var b strings.Builder
	nodes := doc["result_graph"].(map[string]any)["nodes"].(map[string]any)
	b.WriteString("KubeSeek 판정 요약\n")
	b.WriteString("보고서 발행: 완료. 상세 근거는 연결된 JSON 보고서에 있습니다.\n")
	fmt.Fprintf(&b, "JSON 저장 파일 SHA-256: %s\n", in.FileSHA)
	fmt.Fprintf(&b, "보고서 무결성 SHA-256 (canonical 본문): %s\n", integrityValue(doc))
	fmt.Fprintf(&b, "스냅샷 SHA-256: %s\n", strOr(doc["snapshot_sha256"]))
	fmt.Fprintf(&b, "분석 SHA-256: %s\n", strOr(doc["analysis_sha256"]))
	fmt.Fprintf(&b, "입력 컨텍스트 SHA-256: %s\n", strOr(doc["context_sha256"]))
	fmt.Fprintf(&b, "보충 입력 SHA-256: %s\n", strOr(doc["supplement_sha256"]))
	fmt.Fprintf(&b, "모델 계획 SHA-256: %s\n", in.ModelPlanDigest)
	fmt.Fprintf(&b, "native helper SHA-256: %s\n", in.NativeHelperSHA)
	sel, _ := doc["selection"].(map[string]any)
	fmt.Fprintf(&b, "실행 모드: %s / %s, 선택: %s\n", strOr(doc["execution_kind"]), strOr(doc["evaluation_mode"]), strOr(sel["mode"]))
	sum, _ := doc["summary"].(map[string]any)
	n := func(k string) int64 { v, _ := wire.AsInt64(sum[k]); return v }
	fmt.Fprintf(&b, "시나리오 집계: 전체 %d, TRUE %d, FALSE %d, UNKNOWN %d\n", n("total"), n("TRUE"), n("FALSE"), n("UNKNOWN"))
	fmt.Fprintf(&b, "실행 확인: %s\n", valueText(doc["execution_verified"]))
	b.WriteString(controlPlaneText(doc))
	results, _ := doc["results"].([]any)
	for _, r := range results {
		row := r.(map[string]any)
		for _, p := range row["paths"].([]any) {
			pm := p.(map[string]any)
			res := pm["result"].(map[string]any)
			b.WriteString("\n")
			fmt.Fprintf(&b, "%s / %s: %s (%s, %s)\n", strOr(row["definition_ref"]), strOr(pm["id"]), valueText(res["value"]), strOr(res["status"]), strOr(res["reason"]))
			attempts, _ := wire.AsInt64(pm["attempts"])
			fmt.Fprintf(&b, "후보 시도: %d, 열거 완료: %s, 증거 노드: %s\n", attempts, valueText(pm["enumeration_complete"]), refID(res))
			st, rs := reasonsText(pm["witness_coverage"])
			fmt.Fprintf(&b, "증인 보존: %s / 사유 %s\n", st, rs)
			b.WriteString(fixPointsText(pm["witness_coverage"]))
			b.WriteString(relationsText(pm["witness_coverage"]))
			st, rs = reasonsText(pm["diagnostic_coverage"])
			fmt.Fprintf(&b, "진단 상세 보존: %s / 사유 %s\n", st, rs)
			for _, m := range pm["models"].([]any) {
				mm := m.(map[string]any)
				mres := mm["result"].(map[string]any)
				mp, _ := mm["model_profile"].(map[string]any)
				ma, _ := wire.AsInt64(mm["attempts"])
				fmt.Fprintf(&b, "모델 %s: %s (%s, %s), 열거 완료: %s, 시도: %d, 증거 노드: %s\n", strOr(mp["id"]), valueText(mres["value"]),
					strOr(mres["status"]), strOr(mres["reason"]), valueText(mm["enumeration_complete"]), ma, refID(mres))
				st, rs = reasonsText(mm["diagnostic_coverage"])
				fmt.Fprintf(&b, "  모델 진단 상세 보존: %s / 사유 %s\n", st, rs)
			}
			v, _ := evaluate.ParseValue(res["value"])
			groups := leafGroups(nodes, refID(res), v)
			label := "판정 근거 노드"
			if v == evaluate.Unknown {
				label = "미결 노드"
			}
			for _, g := range groups {
				fmt.Fprintf(&b, "%s: %s / %s / 노드 %d개 / 예시 %s\n", label, g.status, g.reason, len(g.ids), g.ids[0])
			}
			if v == evaluate.Unknown {
				b.WriteString("최초 불일치 단계: 미확정\n")
			}
		}
	}
	return b.String()
}

func refID(ref map[string]any) string {
	d, _ := ref["details"].(map[string]any)
	return strOr(d["result_node_id"])
}

type leafGroup struct {
	status, reason string
	ids            []string
}

// leafGroups collects the leaf nodes under root whose value equals the
// aggregate value (the decisive or unresolved evidence), grouped by
// status and reason.
func leafGroups(nodes map[string]any, root string, want evaluate.Value) []leafGroup {
	seen := map[string]bool{}
	byKey := map[string]*leafGroup{}
	var walk func(id string)
	walk = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		n, _ := nodes[id].(map[string]any)
		d, _ := n["details"].(map[string]any)
		ops, _ := d["operands"].([]any)
		v, _ := evaluate.ParseValue(n["value"])
		if len(ops) == 0 {
			if v == want {
				k := strOr(n["status"]) + "\x00" + strOr(n["reason"])
				g := byKey[k]
				if g == nil {
					g = &leafGroup{status: strOr(n["status"]), reason: strOr(n["reason"])}
					byKey[k] = g
				}
				g.ids = append(g.ids, id)
			}
			return
		}
		for _, o := range ops {
			om, _ := o.(map[string]any)
			ov, _ := evaluate.ParseValue(om["value"])
			if ov == want {
				walk(refID(om))
			}
		}
	}
	walk(root)
	var out []leafGroup
	for _, g := range byKey {
		sort.Strings(g.ids)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].status != out[j].status {
			return out[i].status < out[j].status
		}
		return out[i].reason < out[j].reason
	})
	return out
}
