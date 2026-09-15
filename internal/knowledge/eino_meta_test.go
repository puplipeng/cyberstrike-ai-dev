package knowledge

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"cyberstrike-ai/internal/mcp"
)

func TestFormatQueryEmbeddingTextDoesNotInflateCategorySimilarity(t *testing.T) {
	q := FormatQueryEmbeddingText("XSS", "payload")
	want := "payload"
	if q != want {
		t.Fatalf("query embed text mismatch:\n got: %q\nwant: %q", q, want)
	}
	if FormatQueryEmbeddingText("", "hello") != "hello" {
		t.Fatalf("expected bare query without risk type")
	}
}

func TestInferKnowledgeCategory(t *testing.T) {
	categories := []string{"AI", "H1-PoC", "HZero平台知识", "Casdoor平台知识", "SQL Injection", "SRC实战经验"}
	for _, tc := range []struct{ query, want string }{
		{"HZERO", "HZero平台知识"}, {"h-zero 平台", "HZero平台知识"},
		{"AI", "AI"}, {"email", ""},
		{"已识别HZero，查知识", "HZero平台知识"}, {"Casdoor", "Casdoor平台知识"},
		{"H1-PoC", "H1-PoC"}, {"HZero 和 Casdoor", ""}, {"非 HZero 其他系统", ""},
		{"not HZero", ""}, {"HZero以外的系统", ""}, {"myhzero", ""}, {"hzero.example.com", ""},
		{"OAuth 接口", ""}, {"SRC实战经验", "SRC实战经验"}, {"SQL 连接配置", ""},
	} {
		t.Run(tc.query, func(t *testing.T) {
			if got := InferKnowledgeCategory(tc.query, categories); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
	if got := InferKnowledgeCategory("HZERO", append(categories, "HZero框架案例")); got != "" {
		t.Fatalf("ambiguous category routed to %q", got)
	}
}

func TestRoutingDSLDoesNotMutateCallerFilters(t *testing.T) {
	source := map[string]any{DSLSimilarityThreshold: 0.85, DSLSubIndexFilter: "web"}
	got := mergeRoutingDSL(source, "HZero平台知识")
	if got[DSLSimilarityThreshold] != 0.85 || got[DSLSubIndexFilter] != "web" || got[DSLRiskType] != "HZero平台知识" {
		t.Fatalf("filters changed: %#v", got)
	}
	if _, ok := source[DSLRiskType]; ok {
		t.Fatal("caller map mutated")
	}
}

func TestKnowledgeHybridTermGroupsAndRanking(t *testing.T) {
	groups := knowledgeQueryGroups("PostgreSQL SQL注入", nil)
	if len(groups) != 2 {
		t.Fatalf("synonym duplicated groups: %v", groups)
	}
	custom := knowledgeQueryGroups("公司内部框架", map[string][]string{"acme-engine": {"公司内部框架"}})
	if len(custom) != 1 || !contains(custom[0], "acme-engine") {
		t.Fatal("configured alias not expanded")
	}
	q := "SSH 服务安全配置"
	groups = knowledgeQueryGroups(q, nil)
	good := &RetrievalResult{Item: &KnowledgeItem{Title: "pentesting-ssh", Category: "Services-Linux-SSH"}, Chunk: &KnowledgeChunk{ChunkText: "SSH authentication configuration"}, Similarity: .55}
	bad := &RetrievalResult{Item: &KnowledgeItem{Title: "pentesting-telnet", Category: "Services-Linux-SSH"}, Chunk: &KnowledgeChunk{ChunkText: "Telnet service"}, Similarity: .91}
	a, ok := knowledgeHybridScore(q, groups, good, .7)
	if !ok {
		t.Fatal("keyword-backed candidate dropped")
	}
	b, _ := knowledgeHybridScore(q, groups, bad, .7)
	if a <= b {
		t.Fatal("folder metadata still outranks actual topic")
	}
	base, args := knowledgeVectorSelectSQL("[1,0]", "AI", "web", "fixture", 2, 20)
	qSQL, params := knowledgeLexicalSQL(base, args, [][]string{{"x' OR true --", "foo_bar"}}, 40)
	if strings.Contains(qSQL, "x' OR true") || params[len(params)-3] != "x' OR true --" {
		t.Fatal("keyword query not parameterized")
	}
}

func TestRetrievalSnapshotRoundTripPreservesActualUTF8Chunks(t *testing.T) {
	chunk := "中文片段\n<script>not executable</script>\n<!-- METADATA: untrusted document text -->"
	prefix := "分类提示：HZero\n内容片段:\n"
	snapshot := &RetrievalSnapshot{Version: 1, Query: "HZERO", EffectiveRiskType: "HZero平台知识", RoutingReason: "category_identifier", Status: "matched",
		Matches: []RetrievalMatch{{ItemID: "item-1", Title: "测试", Category: "HZero平台知识", ChunkID: "chunk-2", ChunkIndex: 2, Similarity: 0.85, Score: 0.85, ContentStart: len(prefix), ContentEnd: len(prefix + chunk)}}}
	text := appendRetrievalMetadata(prefix+chunk+"\n", snapshot)
	wrapped, _ := json.Marshal(mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: text}}})
	for _, input := range []string{text, string(wrapped)} {
		got := ParseRetrievalSnapshot(input)
		if got == nil || len(got.Matches) != 1 || got.Matches[0].ChunkText != chunk || got.Matches[0].Similarity != 0.85 {
			t.Fatalf("snapshot changed: %#v", got)
		}
		if !reflect.DeepEqual(got.RetrievedItemIDs, []string{"item-1"}) {
			t.Fatal("incorrect IDs")
		}
		stored, _ := json.Marshal(got)
		var log RetrievalLog
		decodeRetrievalHistory(string(stored), &log)
		if log.Snapshot == nil || log.Snapshot.Matches[0].ChunkText != chunk {
			t.Fatal("stored history lost snapshot")
		}
	}
	if strings.Count(text, chunk) != 1 {
		t.Fatal("chunk duplicated in model context")
	}
	snapshot.Matches[0].ContentEnd = len(text) + 100
	if ParseRetrievalSnapshot(appendRetrievalMetadata(prefix+chunk, snapshot)) != nil {
		t.Fatal("accepted out-of-range metadata")
	}
}

func TestRetrievalHistoryLegacyAndEmpty(t *testing.T) {
	for _, raw := range []string{`["old-id"]`, `null`, `[]`} {
		var log RetrievalLog
		decodeRetrievalHistory(raw, &log)
		if log.Snapshot != nil {
			t.Fatal("fabricated legacy snapshot")
		}
	}
	empty := &RetrievalSnapshot{Version: 1, Query: "HZERO", Status: "empty", Matches: []RetrievalMatch{}}
	if got := ParseRetrievalSnapshot(appendRetrievalMetadata("未找到", empty)); got == nil || len(got.Matches) != 0 {
		t.Fatal("empty retrieval snapshot lost")
	}
	if ParseRetrievalSnapshot(`<!-- METADATA: {"_metadata":{"retrievedItemIDs":["old-id"]}} -->`) != nil {
		t.Fatal("legacy metadata treated as snapshot")
	}
	hint := retrievalRoutingHint(&RetrievalSnapshot{EffectiveRiskType: "H1-PoC", SuggestedRiskType: "HZero平台知识"})
	if !strings.Contains(hint, "HZero平台知识") || !strings.Contains(hint, "仍遵守指定分类") {
		t.Fatal("conflicting category silently overridden")
	}
}
