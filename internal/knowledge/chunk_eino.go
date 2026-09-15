package knowledge

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/cloudwego/eino-ext/components/document/transformer/splitter/recursive"
	"github.com/cloudwego/eino/components/document"
	"github.com/cloudwego/eino/schema"
	"github.com/pkoukk/tiktoken-go"
)

func tokenizerLenFunc(embeddingModel string) func(string) int {
	fallback := func(s string) int {
		r := []rune(s)
		if len(r) == 0 {
			return 0
		}
		return (len(r) + 3) / 4
	}
	m := strings.TrimSpace(embeddingModel)
	if m == "" {
		return fallback
	}
	tok, err := tiktoken.EncodingForModel(m)
	if err != nil {
		return fallback
	}
	return func(s string) int {
		return len(tok.Encode(s, nil, nil))
	}
}

// newKnowledgeSplitter builds an Eino recursive text splitter. LenFunc uses tiktoken for
// embeddingModel when available, else rune/4 approximation.
func newKnowledgeSplitter(chunkSize, overlap int, embeddingModel string) (document.Transformer, error) {
	if chunkSize <= 0 {
		return nil, fmt.Errorf("chunk size must be positive")
	}
	if overlap < 0 {
		overlap = 0
	}
	return recursive.NewSplitter(context.Background(), &recursive.Config{
		ChunkSize:   chunkSize,
		OverlapSize: overlap,
		LenFunc:     tokenizerLenFunc(embeddingModel),
		Separators: []string{
			"\n\n", "\n## ", "\n### ", "\n#### ", "\n",
			"。", "！", "？", ". ", "? ", "! ",
			" ",
		},
	})
}

const metaKBSectionHeaders = "kb_section_headers"

var markdownHeading = regexp.MustCompile(`^ {0,3}(#{1,6})[\t ]+\S`)

type knowledgeMarkdownSections struct{}

// Split the body of each section, carrying its full heading ancestry separately.
// Consecutive headings are context, never independent retrieval candidates.
func newMarkdownHeaderSplitter(context.Context) (document.Transformer, error) {
	return &knowledgeMarkdownSections{}, nil
}

func (*knowledgeMarkdownSections) Transform(ctx context.Context, docs []*schema.Document, _ ...document.TransformerOption) ([]*schema.Document, error) {
	var out []*schema.Document
	for _, doc := range docs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		start := len(out)
		var headers [6]string
		var body []string
		flush := func() {
			text := strings.TrimSpace(strings.Join(body, "\n"))
			body = nil
			if text == "" {
				return
			}
			meta := make(map[string]any, len(doc.MetaData)+1)
			for k, v := range doc.MetaData {
				meta[k] = v
			}
			var ancestry []string
			for _, h := range headers {
				if h != "" {
					ancestry = append(ancestry, h)
				}
			}
			meta[metaKBSectionHeaders] = strings.Join(ancestry, "\n")
			out = append(out, &schema.Document{ID: doc.ID, Content: text, MetaData: meta})
		}
		var fence byte
		fenceLen := 0
		for _, line := range strings.Split(strings.ReplaceAll(doc.Content, "\r\n", "\n"), "\n") {
			trim := strings.TrimLeft(line, " ")
			if len(line)-len(trim) <= 3 && len(trim) >= 3 && (trim[0] == '`' || trim[0] == '~') {
				n := 1
				for n < len(trim) && trim[n] == trim[0] {
					n++
				}
				if n >= 3 {
					if fence == 0 {
						fence, fenceLen = trim[0], n
					} else if fence == trim[0] && n >= fenceLen && strings.TrimSpace(trim[n:]) == "" {
						fence = 0
					}
					body = append(body, line)
					continue
				}
			}
			if fence == 0 {
				if m := markdownHeading.FindStringSubmatch(line); m != nil {
					level := len(m[1]) - 1
					flush()
					headers[level] = strings.TrimSpace(line)
					for j := level + 1; j < len(headers); j++ {
						headers[j] = ""
					}
					continue
				}
			}
			body = append(body, line)
		}
		flush()
		out = append(out[:start], mergeSectionIntroductions(out[start:])...)
	}
	return out, nil
}

// Merge a short parent preamble only after confirming that a descendant has a
// body. Empty subheadings must not cause the parent's only content to disappear.
func mergeSectionIntroductions(sections []*schema.Document) []*schema.Document {
	headers := make([]string, len(sections))
	omit := make([]bool, len(sections))
	for i, d := range sections {
		headers[i] = MetaLookupString(d.MetaData, metaKBSectionHeaders)
	}
	for i := len(sections) - 1; i >= 0; i-- {
		if headers[i] == "" || len([]rune(sections[i].Content)) > 160 {
			continue
		}
		for j := i + 1; j < len(sections) && strings.HasPrefix(headers[j], headers[i]+"\n"); j++ {
			context := MetaLookupString(sections[j].MetaData, metaKBSectionHeaders)
			sections[j].MetaData[metaKBSectionHeaders] = strings.Replace(context, headers[i], headers[i]+"\n"+sections[i].Content, 1)
			omit[i] = true
		}
	}
	out := make([]*schema.Document, 0, len(sections))
	for i, d := range sections {
		if !omit[i] {
			out = append(out, d)
		}
	}
	return out
}
