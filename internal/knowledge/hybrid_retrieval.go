package knowledge

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Small, auditable vocabulary. Deployments can override/extend each canonical
// group through knowledge.retrieval.aliases; no query-rewrite model is needed.
var defaultKnowledgeAliases = map[string][]string{
	"hzero":            {"h-zero", "汉得", "汉得平台知识"},
	"prompt injection": {"提示词注入", "提示注入"},
	"sql injection":    {"sql注入", "sql 注入", "数据库注入"},
	"ssrf":             {"服务端请求伪造", "服务器端请求伪造"},
	"xss":              {"跨站脚本"}, "csrf": {"跨站请求伪造"},
	"jwt":   {"json web token", "json web tokens"},
	"idor":  {"越权访问", "对象级授权"},
	"src":   {"src实战经验", "src 经验"},
	"redis": {"redis数据库"}, "postgresql": {"postgres"},
	"mysql": {"mysql数据库"}, "xxe": {"xml外部实体", "xml 外部实体"},
}

var knowledgeWords = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9_.-]*`)

func knowledgeAliases(custom map[string][]string) map[string][]string {
	out := make(map[string][]string, len(defaultKnowledgeAliases)+len(custom))
	for k, v := range defaultKnowledgeAliases {
		out[k] = v
	}
	for k, v := range custom {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			out[k] = v
		}
	}
	return out
}

func keywordMatch(text, term string) bool {
	text, term = strings.ToLower(text), strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return false
	}
	for start := 0; start < len(text); {
		n := strings.Index(text[start:], term)
		if n < 0 {
			return false
		}
		n += start
		end := n + len(term)
		start = end
		asciiWord := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
		if term[0] < 128 && n > 0 && asciiWord(text[n-1]) {
			continue
		}
		if term[len(term)-1] < 128 && end < len(text) && asciiWord(text[end]) {
			continue
		}
		return true
	}
	return false
}

func knowledgeQueryGroups(query string, custom map[string][]string) [][]string {
	q := strings.ToLower(strings.TrimSpace(query))
	aliases := knowledgeAliases(custom)
	keys := make([]string, 0, len(aliases))
	for k := range aliases {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) == len(keys[j]) {
			return keys[i] < keys[j]
		}
		return len(keys[i]) > len(keys[j])
	})
	var groups [][]string
	rest := q
	for _, key := range keys {
		terms := append([]string{key}, aliases[key]...)
		hit := false
		for _, term := range terms {
			if keywordMatch(rest, term) && positiveIdentifier(rest, strings.ToLower(term)) {
				hit = true
			}
		}
		if !hit {
			continue
		}
		var group []string
		for _, term := range terms {
			term = strings.ToLower(strings.TrimSpace(term))
			if term == "" || len([]rune(term)) > 80 {
				continue
			}
			if !contains(group, term) {
				group = append(group, term)
			}
			rest = strings.ReplaceAll(rest, term, " ")
			if len(group) >= 8 {
				break
			}
		}
		if len(group) > 0 {
			groups = append(groups, group)
		}
	}
	stop := map[string]bool{"the": true, "and": true, "with": true, "for": true, "from": true, "how": true, "what": true, "security": true, "pentesting": true, "knowledge": true, "vulnerability": true, "vulnerabilities": true, "platform": true, "service": true, "services": true}
	for _, word := range knowledgeWords.FindAllString(rest, -1) {
		word = strings.Trim(word, "._-")
		if len(word) < 3 && word != "ai" {
			continue
		}
		if stop[word] {
			continue
		}
		if word == "not" || word == "without" || word == "excluding" || !positiveIdentifier(q, word) {
			continue
		}
		duplicate := false
		for _, group := range groups {
			if contains(group, word) {
				duplicate = true
			}
		}
		if !duplicate {
			groups = append(groups, []string{word})
		}
	}
	if len(groups) == 0 && q != "" && len([]rune(q)) <= 80 {
		groups = append(groups, []string{q})
	}
	if len(groups) > 12 {
		groups = groups[:12]
	}
	return groups
}

func normalizedKnowledgeName(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// Returns an independent ranking score, never overwriting raw similarity.
func knowledgeHybridScore(query string, groups [][]string, r *RetrievalResult, threshold float64) (float64, bool) {
	exact := normalizedKnowledgeName(query) == normalizedKnowledgeName(r.Item.Title)
	titleHits, bodyHits, categoryHits, hits := 0, 0, 0, 0
	for _, g := range groups {
		title, body, category := false, false, false
		for _, term := range g {
			title = title || keywordMatch(r.Item.Title, term)
			body = body || keywordMatch(r.Chunk.ChunkText, term)
			category = category || keywordMatch(r.Item.Category, term)
		}
		if title {
			titleHits++
		}
		if body {
			bodyHits++
		}
		if category {
			categoryHits++
		}
		if title || body || category {
			hits++
		}
	}
	coverage := float64(hits) / float64(max(1, len(groups)))
	if exact && strings.TrimSpace(r.Item.Title) != "" {
		return 3 + r.Similarity*.1 + float64(bodyHits)*.01, true
	}
	if titleHits > 0 && coverage >= .5 && r.Similarity >= .2 {
		return 1.5 + coverage*.3 + r.Similarity*.1 + float64(bodyHits)*.01, true
	}
	if len(groups) > 0 && categoryHits == len(groups) {
		return 1.2 + r.Similarity*.2 + float64(bodyHits)*.01, true
	}
	if categoryHits > 0 && coverage >= .5 && r.Similarity >= .4 {
		return 1 + coverage*.2 + r.Similarity*.1, true
	}
	if bodyHits > 0 && coverage >= .67 && r.Similarity >= .4 {
		return .8 + coverage*.3 + r.Similarity*.1, true
	}
	return r.Similarity * .7, r.Similarity >= threshold
}

func knowledgeQueryExclusions(base string, args []interface{}, groups [][]string) (string, []interface{}) {
	at := strings.LastIndex(base, " ORDER BY ")
	if at < 0 {
		return base, args
	}
	where, order := base[:at], base[at:]
	params := append([]interface{}{}, args[:len(args)-1]...)
	for _, g := range groups {
		if len(g) == 0 {
			continue
		}
		pattern := knowledgeExcludedSectionPattern(g[0])
		if pattern == "" {
			continue
		}
		params = append(params, pattern)
		where += fmt.Sprintf(" AND e.chunk_text !~* $%d::text", len(params))
	}
	// Only the trailing LIMIT changes position. The vector remains $1.
	oldLimit := fmt.Sprintf("$%d::bigint", len(args))
	params = append(params, args[len(args)-1])
	return where + strings.Replace(order, oldLimit, fmt.Sprintf("$%d::bigint", len(params)), 1), params
}

// Build bounded lexical candidates with the same category, model, dimension,
// heading and sub-index filters as the vector path. All terms are parameters.
func knowledgeLexicalSQL(base string, args []interface{}, groups [][]string, limit int) (string, []interface{}) {
	at := strings.LastIndex(base, " ORDER BY ")
	if at < 0 || len(groups) == 0 {
		return "", nil
	}
	q := base[:at]
	params := append([]interface{}{}, args[:len(args)-1]...)
	var matches, scores []string
	for _, g := range groups {
		var title, body, category []string
		for _, term := range g {
			params = append(params, term)
			n := len(params)
			title = append(title, fmt.Sprintf("POSITION($%d::text IN LOWER(i.title))>0", n))
			body = append(body, fmt.Sprintf("POSITION($%d::text IN LOWER(e.chunk_text))>0", n))
			category = append(category, fmt.Sprintf("POSITION($%d::text IN LOWER(i.category))>0", n))
		}
		t, b, c := "("+strings.Join(title, " OR ")+")", "("+strings.Join(body, " OR ")+")", "("+strings.Join(category, " OR ")+")"
		matches = append(matches, t+" OR "+b+" OR "+c)
		scores = append(scores, "(CASE WHEN "+t+" THEN 7 WHEN "+c+" THEN 3 WHEN "+b+" THEN 1 ELSE 0 END)")
	}
	params = append(params, min(limit, postRetrieveMaxPrefetchCap))
	q += " AND (" + strings.Join(matches, " OR ") + ") ORDER BY (" + strings.Join(scores, " + ") + ") DESC, e.embedding <=> $1::vector, e.id LIMIT " + fmt.Sprintf("$%d::bigint", len(params))
	return q, params
}

func (r *Retriever) readKnowledgeCandidates(ctx context.Context, q string, args []interface{}) ([]*RetrievalResult, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var results []*RetrievalResult
	for rows.Next() {
		v := &RetrievalResult{Chunk: &KnowledgeChunk{}, Item: &KnowledgeItem{}}
		var model string
		var dim int
		if err = rows.Scan(&v.Chunk.ID, &v.Chunk.ItemID, &v.Chunk.ChunkIndex, &v.Chunk.ChunkText, &model, &dim, &v.Item.Category, &v.Item.Title, &v.Similarity); err != nil {
			return nil, err
		}
		v.Item.ID = v.Chunk.ItemID
		results = append(results, v)
	}
	return results, rows.Err()
}
