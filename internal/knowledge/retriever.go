package knowledge

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"

	"cyberstrike-ai/internal/config"

	"github.com/cloudwego/eino/components/retriever"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

// Retriever uses bounded keyword and pgvector candidates with Eino post-processing.
// 实现语义与 [retriever.Retriever] 适配层 [VectorEinoRetriever] 一致。
type Retriever struct {
	db       *sql.DB
	embedder *Embedder
	config   *RetrievalConfig
	logger   *zap.Logger

	rerankMu sync.RWMutex
	reranker DocumentReranker

	pipeline   retriever.Retriever
	wireOpenAI *config.OpenAIConfig
}

// RetrievalConfig 检索配置
type RetrievalConfig struct {
	Aliases             map[string][]string
	TopK                int
	SimilarityThreshold float64
	SubIndexFilter      string
	MultiQuery          config.MultiQueryConfig
	Rerank              config.RerankConfig
	PostRetrieve        config.PostRetrieveConfig
}

// NewRetriever 创建新的检索器
func NewRetriever(db *sql.DB, embedder *Embedder, config *RetrievalConfig, logger *zap.Logger) *Retriever {
	return &Retriever{
		db:       db,
		embedder: embedder,
		config:   config,
		logger:   logger,
	}
}

// UpdateConfig 更新检索配置并重建 Eino MultiQuery + 重排流水线。
func (r *Retriever) UpdateConfig(cfg *RetrievalConfig) {
	if cfg != nil {
		r.config = cfg
		if r.logger != nil {
			r.logger.Info("检索器配置已更新",
				zap.Int("top_k", cfg.TopK),
				zap.Float64("similarity_threshold", cfg.SimilarityThreshold),
				zap.String("sub_index_filter", cfg.SubIndexFilter),
				zap.Int("multi_query_max", cfg.MultiQuery.MaxQueriesEffective()),
				zap.Int("post_retrieve_prefetch_top_k", cfg.PostRetrieve.PrefetchTopK),
				zap.Int("post_retrieve_max_context_chars", cfg.PostRetrieve.MaxContextChars),
				zap.Int("post_retrieve_max_context_tokens", cfg.PostRetrieve.MaxContextTokens),
			)
		}
	}
	if r.wireOpenAI != nil {
		if err := WireRetrieverPipeline(context.Background(), r, r.wireOpenAI); err != nil && r.logger != nil {
			r.logger.Warn("检索流水线重建失败", zap.Error(err))
		}
	}
}

// SetDocumentReranker 注入可选重排器（并发安全）；nil 表示禁用。
func (r *Retriever) SetDocumentReranker(rr DocumentReranker) {
	if r == nil {
		return
	}
	r.rerankMu.Lock()
	defer r.rerankMu.Unlock()
	r.reranker = rr
}

func (r *Retriever) documentReranker() DocumentReranker {
	if r == nil {
		return nil
	}
	r.rerankMu.RLock()
	defer r.rerankMu.RUnlock()
	return r.reranker
}

func cosineSimilarity(a, b []float32) float64 {
	if len(a) != len(b) {
		return 0.0
	}

	var dotProduct, normA, normB float64
	for i := range a {
		dotProduct += float64(a[i] * b[i])
		normA += float64(a[i] * a[i])
		normB += float64(b[i] * b[i])
	}

	if normA == 0 || normB == 0 {
		return 0.0
	}

	return dotProduct / (math.Sqrt(normA) * math.Sqrt(normB))
}

// Search 搜索知识库（Eino MultiQuery → 向量检索 → 重排 → 后处理）。
func (r *Retriever) Search(ctx context.Context, req *SearchRequest) ([]*RetrievalResult, error) {
	results, _, err := r.SearchWithTrace(ctx, req)
	return results, err
}

func (r *Retriever) SearchWithTrace(ctx context.Context, req *SearchRequest) ([]*RetrievalResult, *RetrievalSnapshot, error) {
	if req == nil {
		return nil, nil, fmt.Errorf("请求不能为空")
	}
	q := strings.TrimSpace(req.Query)
	if q == "" {
		return nil, nil, fmt.Errorf("查询不能为空")
	}
	req, trace, err := r.resolveSearchRequest(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	opts := r.einoRetrieverOptions(req)
	docs, err := r.activeEinoRetriever().Retrieve(ctx, q, opts...)
	if err != nil {
		return nil, trace, err
	}
	results, err := documentsToRetrievalResults(docs)
	if len(results) > 0 {
		trace.Status = "matched"
	}
	return results, trace, err
}

func (r *Retriever) einoRetrieverOptions(req *SearchRequest) []retriever.Option {
	var opts []retriever.Option
	if req.TopK > 0 {
		opts = append(opts, retriever.WithTopK(req.TopK))
	}
	dsl := map[string]any{}
	if strings.TrimSpace(req.RiskType) != "" {
		dsl[DSLRiskType] = strings.TrimSpace(req.RiskType)
	}
	if req.Threshold > 0 {
		dsl[DSLSimilarityThreshold] = req.Threshold
	}
	if strings.TrimSpace(req.SubIndexFilter) != "" {
		dsl[DSLSubIndexFilter] = strings.TrimSpace(req.SubIndexFilter)
	}
	if len(dsl) > 0 {
		opts = append(opts, retriever.WithDSLInfo(dsl))
	}
	return opts
}

// EinoRetrieve 直接返回 [schema.Document]，供 Eino Graph / Chain 使用。
func (r *Retriever) EinoRetrieve(ctx context.Context, query string, opts ...retriever.Option) ([]*schema.Document, error) {
	return r.activeEinoRetriever().Retrieve(ctx, query, opts...)
}

func (r *Retriever) activeEinoRetriever() retriever.Retriever {
	if r == nil {
		return NewVectorEinoRetriever(nil)
	}
	if r.pipeline != nil {
		return r.pipeline
	}
	return newKnowledgePipelineRetriever(NewVectorEinoRetriever(r), r)
}

// AsEinoRetriever 将知识库检索流水线暴露为 Eino [retriever.Retriever]。
func (r *Retriever) AsEinoRetriever() retriever.Retriever {
	return r.activeEinoRetriever()
}

// vectorSearch retains its internal name for compatibility, but merges lexical
// candidates before final ranking. Similarity remains the unmodified cosine value.
func (r *Retriever) vectorSearch(ctx context.Context, req *SearchRequest) ([]*RetrievalResult, error) {
	if req.Query == "" {
		return nil, fmt.Errorf("查询不能为空")
	}

	topK := req.TopK
	if topK <= 0 && r.config != nil {
		topK = r.config.TopK
	}
	if topK <= 0 {
		topK = 5
	}
	if topK > postRetrieveMaxPrefetchCap {
		topK = postRetrieveMaxPrefetchCap
	}

	threshold := req.Threshold
	if threshold <= 0 && r.config != nil {
		threshold = r.config.SimilarityThreshold
	}
	if threshold <= 0 {
		threshold = 0.7
	}

	subIdxFilter := strings.TrimSpace(req.SubIndexFilter)
	if subIdxFilter == "" && r.config != nil {
		subIdxFilter = strings.TrimSpace(r.config.SubIndexFilter)
	}

	queryText := FormatQueryEmbeddingText(req.RiskType, req.Query)
	queryEmbedding, err := r.embedder.EmbedText(ctx, queryText)
	if err != nil {
		return nil, fmt.Errorf("向量化查询失败: %w", err)
	}
	queryDim := len(queryEmbedding)
	expectedModel := ""
	if r.embedder != nil {
		expectedModel = r.embedder.EmbeddingModelName()
	}

	// pgvector 版检索：SQL 层余弦距离排序（embedding 列为 vector(1024)）
	queryVecJSON, _ := json.Marshal(queryEmbedding)
	vecText := string(queryVecJSON) // "[0.1,0.2,...]" 兼容 pgvector 输入

	// The Eino adapter has already applied the capped prefetch budget. Do not
	// multiply it again here or let a raw configuration value bypass that cap.
	sqlStr, args := knowledgeVectorSelectSQL(vecText, req.RiskType, subIdxFilter, expectedModel, queryDim, topK)
	var aliases map[string][]string
	if r.config != nil {
		aliases = r.config.Aliases
	}
	groups := knowledgeQueryGroups(req.Query, aliases)
	sqlStr, args = knowledgeQueryExclusions(sqlStr, args, groups)

	candidates, err := r.readKnowledgeCandidates(ctx, sqlStr, args)
	if err != nil {
		return nil, fmt.Errorf("vector candidates: %w", err)
	}
	lexSQL, lexArgs := knowledgeLexicalSQL(sqlStr, args, groups, max(40, topK))
	if lexSQL != "" {
		lexical, lexErr := r.readKnowledgeCandidates(ctx, lexSQL, lexArgs)
		if lexErr != nil {
			return nil, fmt.Errorf("keyword candidates: %w", lexErr)
		}
		candidates = append(candidates, lexical...)
	}
	results := make([]*RetrievalResult, 0, len(candidates))
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c.Chunk.ID] {
			continue
		}
		seen[c.Chunk.ID] = true
		if score, ok := knowledgeHybridScore(req.Query, groups, c, threshold); ok {
			c.Score = score
			results = append(results, c)
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Score == results[j].Score {
			return results[i].Chunk.ID < results[j].Chunk.ID
		}
		return results[i].Score > results[j].Score
	})
	if len(results) > topK {
		results = results[:topK]
	}
	return results, nil
}

// knowledgeVectorSelectSQL keeps placeholder allocation in one place. $1 is
// always the vector; optional filters must never reference or leave holes in it.
func knowledgeVectorSelectSQL(vecText, riskType, subIndexFilter, expectedModel string, queryDim, limit int) (string, []interface{}) {
	q := `SELECT e.id, e.item_id, e.chunk_index, e.chunk_text, e.embedding_model, e.embedding_dim, i.category, i.title,
       1 - (e.embedding <=> $1::vector) AS similarity
FROM knowledge_embeddings e
JOIN knowledge_base_items i ON e.item_id = i.id
WHERE regexp_replace(e.chunk_text, '(?m)^ {0,3}#{1,6}[\t ]+[^\r\n]*(\r?\n|$)', '', 'g') ~ '[^[:space:]]'`
	args := []interface{}{vecText}
	appendFilter := func(clause string, value interface{}) {
		args = append(args, value)
		q += fmt.Sprintf(clause, len(args))
	}
	if riskType = strings.TrimSpace(riskType); riskType != "" {
		appendFilter(` AND LOWER(TRIM(i.category)) = LOWER($%d::text)`, riskType)
		if pattern := knowledgeExcludedSectionPattern(riskType); pattern != "" {
			appendFilter(` AND e.chunk_text !~* $%d::text`, pattern)
		}
	}
	if tag := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(subIndexFilter), " ", "")); tag != "" {
		appendFilter(` AND (TRIM(COALESCE(e.sub_indexes,'')) = '' OR POSITION(',' || $%d::text || ',' IN ',' || LOWER(REPLACE(e.sub_indexes,' ','')) || ',') > 0)`, tag)
	}
	if expectedModel = strings.TrimSpace(expectedModel); expectedModel != "" {
		appendFilter(` AND (TRIM(e.embedding_model) = '' OR e.embedding_model = $%d::text)`, expectedModel)
	}
	if queryDim > 0 {
		appendFilter(` AND (e.embedding_dim <= 0 OR e.embedding_dim = $%d::integer)`, queryDim)
	}
	appendFilter(` ORDER BY e.embedding <=> $1::vector LIMIT $%d::bigint`, limit)
	return q, args
}

// RetrievalConfigFromYAML maps API/YAML retrieval settings into the knowledge package.
func RetrievalConfigFromYAML(r config.RetrievalConfig) *RetrievalConfig {
	return &RetrievalConfig{
		Aliases:             r.Aliases,
		TopK:                r.TopK,
		SimilarityThreshold: r.SimilarityThreshold,
		SubIndexFilter:      r.SubIndexFilter,
		MultiQuery:          r.MultiQuery,
		Rerank:              r.Rerank,
		PostRetrieve:        r.PostRetrieve,
	}
}
