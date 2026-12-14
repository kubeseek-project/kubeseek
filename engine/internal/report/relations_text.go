package report

import (
	"fmt"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// relReasonText names an incomplete_reasons code in the summary.
var relReasonText = map[string]string{
	"untraced_lineages": "시작·목표 기록 없이 합쳐진 계보",
	"target_unresolved": "목표를 정하지 못한 증인",
	"relation_bound":    "관계 수집 한도",
	"search_limited":    "탐색 한도",
}

// relationsShown is how many relations the summary names.
const relationsShown = 3

// relationsText renders witness_coverage.relations (none: empty, so a
// stored report without them summarizes as before).
func relationsText(cov any) string {
	wc, _ := cov.(map[string]any)
	rel, _ := wc["relations"].(map[string]any)
	if rel == nil {
		return ""
	}
	n := func(k string) int64 { v, _ := wire.AsInt64(rel[k]); return v }
	var b strings.Builder
	fmt.Fprintf(&b, "성립 관계(시작 → 목표): %d쌍", n("total"))
	if rel["complete"] == true {
		b.WriteString(", 빠짐없음")
	} else {
		var why []string
		rs, _ := rel["incomplete_reasons"].([]any)
		for _, r := range rs {
			s := strOr(r)
			if t := relReasonText[s]; t != "" {
				s = t
			}
			why = append(why, s)
		}
		b.WriteString(" 이상, 빠졌을 수 있음: " + strings.Join(why, ", "))
	}
	if n("listed") < n("total") {
		fmt.Fprintf(&b, " (보고서에는 %d쌍만 나열)", n("listed"))
	}
	b.WriteString("\n")
	items, _ := rel["items"].([]any)
	for i, it := range items {
		if i == relationsShown {
			fmt.Fprintf(&b, "  외 %d쌍\n", len(items)-relationsShown)
			break
		}
		im, _ := it.(map[string]any)
		src, tgt := "(시작 선택 없음)", "(목표를 정하지 못함)"
		if s, ok := im["source"].(map[string]any); ok {
			src = strOr(s["label"])
		}
		if t, ok := im["target"].(map[string]any); ok {
			tgt = strOr(t["label"])
		}
		models, _ := im["models"].([]any)
		w, _ := wire.AsInt64(im["witnesses"])
		fmt.Fprintf(&b, "  %s → %s / 증인 %d개 / 모델 %s\n", src, tgt, w, listText(models, len(models)))
	}
	return b.String()
}
