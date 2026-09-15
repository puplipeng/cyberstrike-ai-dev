package knowledge

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"cyberstrike-ai/internal/mcp"
)

func retrievalRoutingHint(s *RetrievalSnapshot) string {
	if s == nil {
		return ""
	}
	if s.SuggestedRiskType != "" {
		return fmt.Sprintf("分类提示：查询中的框架与知识分类 [%s] 匹配；本次仍遵守指定分类 [%s]。若非有意限定，请省略 risk_type 或使用建议分类重新检索。\n\n", s.SuggestedRiskType, s.EffectiveRiskType)
	}
	if s.RoutingReason == "category_identifier" {
		return fmt.Sprintf("已根据查询中的明确标识选择知识分类 [%s]。向量通道阈值保持不变；明确标题和关键词可独立召回。\n\n", s.EffectiveRiskType)
	}
	return ""
}

// Metadata carries byte ranges, not a second copy of retrieved content in the
// model context. The history writer materializes these into immutable snapshots.
type RetrievalMatch struct {
	ItemID       string  `json:"itemId"`
	Title        string  `json:"title"`
	Category     string  `json:"category"`
	ChunkID      string  `json:"chunkId"`
	ChunkIndex   int     `json:"chunkIndex"`
	Similarity   float64 `json:"similarity"`
	Score        float64 `json:"score"`
	ContentStart int     `json:"contentStart,omitempty"`
	ContentEnd   int     `json:"contentEnd,omitempty"`
	ChunkText    string  `json:"chunkText,omitempty"`
}

type RetrievalSnapshot struct {
	Version           int              `json:"version"`
	Query             string           `json:"query"`
	RequestedRiskType string           `json:"requestedRiskType"`
	EffectiveRiskType string           `json:"effectiveRiskType"`
	SuggestedRiskType string           `json:"suggestedRiskType,omitempty"`
	RoutingReason     string           `json:"routingReason"`
	Status            string           `json:"status"`
	RetrievedItemIDs  []string         `json:"retrievedItemIDs"`
	Matches           []RetrievalMatch `json:"matches"`
}

func appendRetrievalMetadata(text string, snapshot *RetrievalSnapshot) string {
	raw, _ := json.Marshal(map[string]any{"_metadata": snapshot})
	return text + "\n<!-- METADATA: " + string(raw) + " -->"
}

// ParseRetrievalSnapshot accepts both flattened and MCP-wrapped tool results.
// Only the final metadata trailer is authoritative, never markers inside a document.
func ParseRetrievalSnapshot(result string) *RetrievalSnapshot {
	var wrapped mcp.ToolResult
	if json.Unmarshal([]byte(result), &wrapped) == nil && len(wrapped.Content) > 0 {
		for _, content := range wrapped.Content {
			if snapshot := ParseRetrievalSnapshot(content.Text); snapshot != nil {
				return snapshot
			}
		}
		return nil
	}
	result = strings.TrimRight(result, "\r\n\t ")
	start := strings.LastIndex(result, "\n<!-- METADATA: ")
	if start < 0 || !strings.HasSuffix(result, " -->") {
		return nil
	}
	var envelope struct {
		Snapshot *RetrievalSnapshot `json:"_metadata"`
	}
	if json.Unmarshal([]byte(result[start+len("\n<!-- METADATA: "):len(result)-len(" -->")]), &envelope) != nil {
		return nil
	}
	s := envelope.Snapshot
	if s == nil || s.Version != 1 || len(s.Matches) > postRetrieveMaxPrefetchCap {
		return nil
	}
	s.RetrievedItemIDs = []string{}
	for i := range s.Matches {
		m := &s.Matches[i]
		if m.ItemID == "" || m.ChunkID == "" || m.ContentStart < 0 || m.ContentEnd <= m.ContentStart || m.ContentEnd > start {
			return nil
		}
		text := result[m.ContentStart:m.ContentEnd]
		if !utf8.ValidString(text) {
			return nil
		}
		m.ChunkText = text
		m.ContentStart, m.ContentEnd = 0, 0
		if !contains(s.RetrievedItemIDs, m.ItemID) {
			s.RetrievedItemIDs = append(s.RetrievedItemIDs, m.ItemID)
		}
	}
	return s
}

func decodeRetrievalHistory(raw string, log *RetrievalLog) {
	var snapshot RetrievalSnapshot
	if json.Unmarshal([]byte(raw), &snapshot) == nil && snapshot.Version == 1 {
		log.Snapshot = &snapshot
		log.RetrievedItems = snapshot.RetrievedItemIDs
		return
	}
	// Existing arrays/null remain readable; never fabricate past snippets.
	_ = json.Unmarshal([]byte(raw), &log.RetrievedItems)
}
