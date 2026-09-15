package knowledge

import (
	"context"
	"regexp"
	"strings"
	"unicode"
)

var categoryIdentifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.-]{2,}`)

// Heading ancestry is repeated on body chunks by the Markdown splitter. Only
// explicit negative section labels are excluded, not body text discussing risk.
func knowledgeExcludedSectionPattern(category string) string {
	identifier := categoryIdentifier.FindString(strings.TrimSpace(category))
	if identifier == "" {
		return ""
	}
	alias := regexp.QuoteMeta(identifier)
	if strings.EqualFold(identifier, "hzero") {
		alias = "h-?zero"
	}
	return `(?m)^ {0,3}#{1,6}[\t ]+(非[\t ]*|不是[\t ]*|not[\t ]+|non[- ]+)` + alias + `([^A-Za-z0-9_.-]|$)`
}

func mergeRoutingDSL(original map[string]any, category string) map[string]any {
	copy := make(map[string]any, len(original)+2)
	for key, value := range original {
		copy[key] = value
	}
	if category != "" {
		copy[DSLRiskType] = category
	}
	return copy
}

// InferKnowledgeCategory only routes an unambiguous, explicit identifier from
// an existing category. It never guesses from broad words such as "平台" or "漏洞".
func InferKnowledgeCategory(query string, categories []string) string {
	q := strings.ToLower(strings.TrimSpace(query))
	var matches []string
	for _, category := range categories {
		category = strings.TrimSpace(category)
		aliases := []string{strings.ToLower(category)}
		if identifier := categoryIdentifier.FindString(category); identifier != "" {
			// A multiword risk category (SQL Injection, Prompt Injection) is
			// not a framework alias for its first, overly broad word.
			suffix := strings.TrimPrefix(category, identifier)
			if suffix == "" || strings.Contains(suffix, "平台") || strings.Contains(suffix, "框架") || strings.Contains(suffix, "知识") {
				aliases = append(aliases, strings.ToLower(identifier))
			}
			if strings.EqualFold(identifier, "hzero") {
				aliases = append(aliases, "h-zero")
			}
		}
		matched := false
		for _, alias := range aliases {
			if len([]rune(alias)) < 3 && q != strings.ToLower(category) {
				continue
			}
			if positiveIdentifier(q, alias) {
				matched = true
				break
			}
		}
		if matched && !contains(matches, category) {
			matches = append(matches, category)
		}
	}
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}

func positiveIdentifier(query, identifier string) bool {
	for offset := 0; offset < len(query); {
		pos := strings.Index(query[offset:], identifier)
		if pos < 0 {
			break
		}
		pos += offset
		end := pos + len(identifier)
		before, after := query[:pos], query[end:]
		offset = end
		// ASCII identifiers must not match substrings of a different product/domain.
		isIdent := func(b byte) bool {
			return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.'
		}
		if identifier[0] < 128 && pos > 0 && isIdent(query[pos-1]) {
			continue
		}
		if identifier[len(identifier)-1] < 128 && end < len(query) && isIdent(query[end]) {
			continue
		}
		before = strings.TrimRightFunc(before, unicode.IsSpace)
		negated := false
		for _, negation := range []string{"非", "不是", "不含", "不包括", "排除", "not", "non-", "without", "excluding"} {
			if strings.HasSuffix(before, negation) {
				negated = true
				break
			}
		}
		if !negated && !strings.HasPrefix(strings.TrimSpace(after), "以外") {
			return true
		}
	}
	return false
}

func (r *Retriever) resolveSearchRequest(ctx context.Context, req *SearchRequest) (*SearchRequest, *RetrievalSnapshot, error) {
	copyReq := *req
	copyReq.Query = strings.TrimSpace(req.Query)
	copyReq.RiskType = strings.TrimSpace(req.RiskType)
	trace := &RetrievalSnapshot{Version: 1, Query: copyReq.Query, RequestedRiskType: copyReq.RiskType,
		EffectiveRiskType: copyReq.RiskType, RoutingReason: "global", Status: "empty", RetrievedItemIDs: []string{}, Matches: []RetrievalMatch{}}
	if copyReq.RiskType != "" {
		trace.RoutingReason = "explicit_category"
	}
	if r == nil || r.db == nil {
		return &copyReq, trace, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT category FROM knowledge_base_items WHERE TRIM(category) <> '' ORDER BY category`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var categories []string
	for rows.Next() {
		var category string
		if err := rows.Scan(&category); err != nil {
			return nil, nil, err
		}
		categories = append(categories, category)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	inferred := InferKnowledgeCategory(copyReq.Query, categories)
	if inferred == "" {
		var custom map[string][]string
		if r.config != nil {
			custom = r.config.Aliases
		}
		// Only whole-query aliases narrow scope. Terms in multi-topic questions
		// remain global and are handled by weighted hybrid recall.
		matches := map[string]bool{}
		for canonical, aliases := range knowledgeAliases(custom) {
			for _, alias := range append([]string{canonical}, aliases...) {
				if strings.EqualFold(strings.TrimSpace(alias), copyReq.Query) {
					candidate := InferKnowledgeCategory(canonical, categories)
					if candidate != "" {
						matches[candidate] = true
					}
				}
			}
		}
		if len(matches) == 1 {
			for candidate := range matches {
				inferred = candidate
			}
		}
	}
	if inferred != "" && copyReq.RiskType == "" {
		var custom map[string][]string
		if r.config != nil {
			custom = r.config.Aliases
		}
		matchedCategories := map[string]bool{}
		for _, g := range knowledgeQueryGroups(copyReq.Query, custom) {
			for _, category := range categories {
				for _, term := range g {
					if keywordMatch(category, term) {
						matchedCategories[category] = true
					}
				}
			}
		}
		if len(matchedCategories) > 1 {
			inferred = ""
		}
	}
	if copyReq.RiskType == "" && inferred != "" {
		copyReq.RiskType, trace.EffectiveRiskType = inferred, inferred
		trace.RoutingReason = "category_identifier"
	} else if inferred != "" && !strings.EqualFold(inferred, copyReq.RiskType) {
		trace.SuggestedRiskType = inferred
	}
	return &copyReq, trace, nil
}
