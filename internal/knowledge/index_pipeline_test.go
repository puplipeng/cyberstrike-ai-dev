package knowledge

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/testutil/testpostgres"
	"github.com/cloudwego/eino/components/embedding"
	einoindexer "github.com/cloudwego/eino/components/indexer"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

func TestMarkdownSectionsKeepBodyAndAncestry(t *testing.T) {
	ctx := context.Background()
	md, _ := newMarkdownHeaderSplitter(ctx)
	source := "# Root\n## Empty\n## HZero\n### Auth\n" + strings.Repeat("auth body text. ", 80) + "\n## 非 HZero / Other\n### Child\nother body\n```sh\n# comment in code\n```\n## Last\nlast body"
	root := &schema.Document{ID: "item", Content: source, MetaData: map[string]any{metaKBItemID: "item"}}
	sections, err := md.Transform(ctx, []*schema.Document{root})
	if err != nil || len(sections) != 3 {
		t.Fatalf("sections=%d err=%v", len(sections), err)
	}
	if strings.Contains(sections[0].Content, "##") || !strings.Contains(sections[1].Content, "# comment in code") {
		t.Fatal("headers entered body or code lost")
	}
	splitter, err := newKnowledgeSplitter(60, 5, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	chain, err := compose.NewChain[[]*schema.Document, []*schema.Document]().AppendDocumentTransformer(md).AppendDocumentTransformer(splitter).AppendLambda(newChunkEnrichLambda(0)).Compile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := chain.Invoke(ctx, []*schema.Document{root})
	if err != nil || len(chunks) <= 3 {
		t.Fatalf("chunks=%d err=%v", len(chunks), err)
	}
	for i, d := range chunks {
		if d.MetaData[metaKBChunkIndex] != i {
			t.Fatal("chunk index missing")
		}
		if strings.Contains(d.Content, "auth body") && !strings.HasPrefix(d.Content, "# Root\n## HZero\n### Auth\n\n") {
			t.Fatal("long body lost ancestry")
		}
		if strings.Contains(d.Content, "other body") && !strings.Contains(d.Content, "## 非 HZero / Other\n### Child") {
			t.Fatal("negative parent lost")
		}
		if strings.Contains(d.Content, "last body") && strings.Contains(d.Content, "非 HZero") {
			t.Fatal("sibling inherited wrong parent")
		}
		if strings.Contains(d.Content, "## Empty") {
			t.Fatal("empty heading emitted")
		}
	}
	if root.Content != source || len(root.MetaData) != 1 {
		t.Fatal("source mutated")
	}
	empty, err := md.Transform(ctx, []*schema.Document{{Content: "# only\n## headings\n"}})
	if err != nil || len(empty) != 0 {
		t.Fatal("heading-only document indexed")
	}
	intro, err := md.Transform(ctx, []*schema.Document{{Content: "# Parent\nshort caveat\n## A\nfirst body\n## B\nsecond body\n# Sibling\nthird body"}})
	if err != nil || len(intro) != 3 {
		t.Fatalf("parent intro became standalone chunk: %v", err)
	}
	for i, d := range intro {
		has := strings.Contains(MetaLookupString(d.MetaData, metaKBSectionHeaders), "short caveat")
		if has != (i < 2) {
			t.Fatal("parent introduction scope incorrect")
		}
	}
	orphan, err := md.Transform(ctx, []*schema.Document{{Content: "# Parent\nimportant caveat\n## Empty\n# Sibling\nnext body"}})
	if err != nil || len(orphan) != 2 || orphan[0].Content != "important caveat" {
		t.Fatal("empty children discarded parent body")
	}
}

type knowledgeEmbeddingFixture func(context.Context, []string, ...embedding.Option) ([][]float64, error)

func (f knowledgeEmbeddingFixture) EmbedStrings(ctx context.Context, texts []string, opts ...embedding.Option) ([][]float64, error) {
	return f(ctx, texts, opts...)
}

func TestKnowledgeIndexReplacementAtomicPostgres(t *testing.T) {
	db, err := sql.Open("pgx", testpostgres.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE knowledge_base_items(id TEXT PRIMARY KEY);
CREATE TABLE knowledge_embeddings(id TEXT PRIMARY KEY,item_id TEXT,chunk_index INTEGER,chunk_text TEXT,embedding vector(2),sub_indexes TEXT,embedding_model TEXT,embedding_dim INTEGER,created_at TIMESTAMPTZ);
INSERT INTO knowledge_base_items VALUES ('item');
INSERT INTO knowledge_embeddings VALUES ('old','item',0,'previous body','[1,0]','','fixture',2,now());`)
	if err != nil {
		t.Fatal(err)
	}
	good := knowledgeEmbeddingFixture(func(_ context.Context, texts []string, _ ...embedding.Option) ([][]float64, error) {
		var v [][]float64
		for range texts {
			v = append(v, []float64{1, 0})
		}
		return v, nil
	})
	fail := knowledgeEmbeddingFixture(func(context.Context, []string, ...embedding.Option) ([][]float64, error) {
		return nil, errors.New("embedding failed")
	})
	store := NewSQLiteIndexer(db, 2, "fixture")
	doc := &schema.Document{Content: "new body", MetaData: map[string]any{metaKBItemID: "item", metaKBChunkIndex: 0}}
	assertOld := func() {
		t.Helper()
		var body string
		if err := db.QueryRow("SELECT chunk_text FROM knowledge_embeddings WHERE item_id='item'").Scan(&body); err != nil || body != "previous body" {
			t.Fatalf("old index lost: %v", err)
		}
	}
	if _, err = store.Store(context.Background(), []*schema.Document{doc}, einoindexer.WithEmbedding(fail)); err == nil {
		t.Fatal("expected embedding error")
	}
	assertOld()
	if _, err = store.Store(context.Background(), nil, einoindexer.WithEmbedding(good)); err == nil {
		t.Fatal("expected empty chunks error")
	}
	assertOld()
	doc.MetaData[metaKBChunkIndex] = "invalid"
	if _, err = store.Store(context.Background(), []*schema.Document{doc}, einoindexer.WithEmbedding(good)); err == nil {
		t.Fatal("expected insert metadata error")
	}
	assertOld()
	doc.MetaData[metaKBChunkIndex] = 0
	if _, err = db.Exec("ALTER TABLE knowledge_base_items ADD COLUMN content TEXT DEFAULT 'original', ADD COLUMN category TEXT DEFAULT 'AI', ADD COLUMN title TEXT DEFAULT 'title'"); err != nil {
		t.Fatal(err)
	}
	doc.MetaData[metaKBSourceHash] = knowledgeSourceHash("original", "AI", "title")
	racing := knowledgeEmbeddingFixture(func(ctx context.Context, texts []string, opts ...embedding.Option) ([][]float64, error) {
		if _, e := db.Exec("UPDATE knowledge_base_items SET content='edited' WHERE id='item'"); e != nil {
			return nil, e
		}
		return good(ctx, texts, opts...)
	})
	if _, err = store.Store(context.Background(), []*schema.Document{doc}, einoindexer.WithEmbedding(racing)); err == nil {
		t.Fatal("stale build overwrote edited source")
	}
	assertOld()
	doc.MetaData[metaKBSourceHash] = knowledgeSourceHash("edited", "AI", "title")
	for n := 0; n < 2; n++ {
		if _, err = store.Store(context.Background(), []*schema.Document{doc}, einoindexer.WithEmbedding(good)); err != nil {
			t.Fatal(err)
		}
		var count int
		if err = db.QueryRow("SELECT count(*) FROM knowledge_embeddings WHERE item_id='item' AND chunk_text='new body'").Scan(&count); err != nil || count != 1 {
			t.Fatalf("replacement duplicated/lost: %d %v", count, err)
		}
	}
}

func TestKnowledgeManagerPaginationAndEditRetainsIndexPostgres(t *testing.T) {
	db, err := sql.Open("pgx", testpostgres.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE knowledge_base_items(id TEXT PRIMARY KEY,category TEXT,title TEXT,file_path TEXT,content TEXT,created_at TIMESTAMPTZ,updated_at TIMESTAMPTZ);
CREATE TABLE knowledge_embeddings(id TEXT,item_id TEXT,chunk_text TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "AI")
	if err = os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "title.md")
	if err = os.WriteFile(path, []byte("old body"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("INSERT INTO knowledge_base_items VALUES ('item','AI','title',$1,'old body',now(),now());", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO knowledge_embeddings VALUES ('old','item','old body')"); err != nil {
		t.Fatal(err)
	}
	m := NewManager(db, root, zap.NewNop())
	for _, cat := range []string{"", "AI"} {
		for _, offset := range []int{0, 1} {
			items, total, e := m.GetItemsSummary(cat, 10, offset)
			if e != nil || total != 1 || len(items) != 1-offset {
				t.Fatalf("summary pagination: %v", e)
			}
			for _, content := range []bool{false, true} {
				items, e := m.GetItemsWithOptions(cat, 10, offset, content)
				if e != nil || len(items) != 1-offset {
					t.Fatalf("items pagination: %v", e)
				}
			}
		}
	}
	if _, err = m.UpdateItem("item", "AI", "title", "edited body"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = db.QueryRow("SELECT count(*) FROM knowledge_embeddings WHERE item_id='item'").Scan(&n); err != nil || n != 1 {
		t.Fatal("editor deleted previous vectors before successful rebuild")
	}
}

func TestNormalizeChunkStrategy(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "markdown_then_recursive"},
		{"recursive", "recursive"},
		{"RECURSIVE", "recursive"},
		{"markdown_then_recursive", "markdown_then_recursive"},
		{"markdown", "markdown_then_recursive"},
		{"unknown", "markdown_then_recursive"},
	}
	for _, tc := range cases {
		if got := normalizeChunkStrategy(tc.in); got != tc.want {
			t.Errorf("normalizeChunkStrategy(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestKnowledgeIndexBodyFallsBackToStoredMetadata(t *testing.T) {
	if got := knowledgeIndexBody("  body  ", "category", "title"); got != "body" {
		t.Fatalf("content fallback changed non-empty body: %q", got)
	}
	if got := knowledgeIndexBody("\n", "category", "title"); got != "title" {
		t.Fatalf("empty item should index its title, got %q", got)
	}
	if got := knowledgeIndexBody("", " category ", " "); got != "category" {
		t.Fatalf("untitled item should index its category, got %q", got)
	}
}
