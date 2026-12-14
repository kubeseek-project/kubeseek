package report

import (
	"strings"
	"testing"
)

func TestRelationsText(t *testing.T) {
	item := func(src, tgt any) any {
		return map[string]any{"source": src, "target": tgt, "witnesses": int64(2), "models": []any{"general-v1", "vulnerable-v1"}}
	}
	end := func(l string) any { return map[string]any{"label": l} }
	cov := map[string]any{"relations": map[string]any{
		"complete": false, "incomplete_reasons": []any{"untraced_lineages", "search_limited"}, "total": int64(5), "listed": int64(4),
		"items": []any{item(end("Deployment app/web"), end("Secret app/s")), item(nil, end("Node n1")), item(end("Pod app/p"), nil), item(end("a"), end("b"))},
	}}
	got := relationsText(cov)
	for _, want := range []string{
		"성립 관계(시작 → 목표): 5쌍 이상, 빠졌을 수 있음: 시작·목표 기록 없이 합쳐진 계보, 탐색 한도 (보고서에는 4쌍만 나열)",
		"  Deployment app/web → Secret app/s / 증인 2개 / 모델 general-v1, vulnerable-v1",
		"  (시작 선택 없음) → Node n1",
		"  Pod app/p → (목표를 정하지 못함)",
		"  외 1쌍",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("without %q:\n%s", want, got)
		}
	}
	whole := relationsText(map[string]any{"relations": map[string]any{"complete": true, "incomplete_reasons": []any{}, "total": int64(1), "listed": int64(1), "items": []any{}}})
	if !strings.HasPrefix(whole, "성립 관계(시작 → 목표): 1쌍, 빠짐없음\n") {
		t.Errorf("complete: %q", whole)
	}
	if relationsText(map[string]any{}) != "" {
		t.Error("no relations: not empty")
	}
}
