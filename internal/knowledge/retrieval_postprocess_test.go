package knowledge

import (
	"testing"

	"cyberstrike-ai/internal/config"

	"github.com/cloudwego/eino/schema"
	"github.com/pkoukk/tiktoken-go"
)

func doc(id, content string, score float64) *schema.Document {
	d := &schema.Document{ID: id, Content: content, MetaData: map[string]any{metaKBItemID: "it1"}}
	d.WithScore(score)
	return d
}

func TestDedupeByNormalizedContent(t *testing.T) {
	a := doc("1", "hello   world", 0.9)
	b := doc("2", "hello world", 0.8)
	c := doc("3", "other", 0.7)
	out := dedupeByNormalizedContent([]*schema.Document{a, b, c})
	if len(out) != 2 {
		t.Fatalf("len=%d want 2", len(out))
	}
	if out[0].ID != "1" || out[1].ID != "3" {
		t.Fatalf("order/ids wrong: %#v", out)
	}
}

func TestEffectivePrefetchTopK(t *testing.T) {
	if g := EffectivePrefetchTopK(5, nil); g != 20 {
		t.Fatalf("default prefetch got %d want 20", g)
	}
	if g := EffectivePrefetchTopK(5, &config.PostRetrieveConfig{PrefetchTopK: 50}); g != 50 {
		t.Fatalf("got %d", g)
	}
	if g := EffectivePrefetchTopK(5, &config.PostRetrieveConfig{PrefetchTopK: 9999}); g != postRetrieveMaxPrefetchCap {
		t.Fatalf("cap: got %d", g)
	}
}

func TestApplyPostRetrieveTruncateAndTopK(t *testing.T) {
	d1 := doc("1", "ab", 0.9)
	d2 := doc("2", "cd", 0.8)
	d3 := doc("3", "ef", 0.7)
	po := &config.PostRetrieveConfig{MaxContextChars: 3}
	out, err := ApplyPostRetrieve([]*schema.Document{d1, d2, d3}, po, "gpt-4", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].ID != "1" {
		t.Fatalf("got %#v", out)
	}

	out2, err := ApplyPostRetrieve([]*schema.Document{d1, d2, d3}, nil, "gpt-4", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(out2) != 2 {
		t.Fatalf("topk: len=%d", len(out2))
	}
}

// Keep token-budget tests offline: one fixture token per byte, no tokenizer
// vocabulary download and no mutation of the production model encodings.
func installKnowledgeByteTokenizer(t *testing.T) string {
	t.Helper()
	ranks := make(map[string]int, 256)
	for b := 0; b < 256; b++ {
		ranks[string([]byte{byte(b)})] = b
	}
	core, err := tiktoken.NewCoreBPE(ranks, map[string]int{"<|fixture_end|>": 256}, `(?s).`)
	if err != nil {
		t.Fatal(err)
	}
	key := "test-byte-tokenizer-" + t.Name()
	enc := tiktoken.NewTiktoken(core, &tiktoken.Encoding{}, map[string]any{})
	tiktokenEncMu.Lock()
	tiktokenEncCache[key] = enc
	tiktokenEncMu.Unlock()
	t.Cleanup(func() {
		tiktokenEncMu.Lock()
		delete(tiktokenEncCache, key)
		tiktokenEncMu.Unlock()
	})
	return key
}

func TestApplyPostRetrieveEnforcesTokenBudgetOffline(t *testing.T) {
	model := installKnowledgeByteTokenizer(t)
	input := []*schema.Document{doc("1", "ab", 0.9), doc("2", "cd", 0.8)}
	out, err := ApplyPostRetrieve(input, &config.PostRetrieveConfig{MaxContextTokens: 3}, model, 5)
	if err != nil || len(out) != 1 || out[0].ID != "1" {
		t.Fatalf("token budget ignored: docs=%v err=%v", out, err)
	}
}

func TestBudgetSkipsOversizedCandidate(t *testing.T) {
	model := installKnowledgeByteTokenizer(t)
	for _, po := range []*config.PostRetrieveConfig{{MaxContextChars: 3}, {MaxContextTokens: 3}} {
		out, err := ApplyPostRetrieve([]*schema.Document{doc("large", "oversized", .9), doc("small", "ok", .8)}, po, model, 5)
		if err != nil || len(out) != 1 || out[0].ID != "small" {
			t.Fatalf("fitting candidate lost: %v %v", out, err)
		}
	}
}
