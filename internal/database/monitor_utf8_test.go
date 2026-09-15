package database

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/testutil/testpostgres"
	"go.uber.org/zap"
)

func TestSQLNullStringRepairsInvalidUTF8(t *testing.T) {
	value := sqlNullString(string([]byte{0xcb, 0xf9, 'o', 'k'}))
	if !value.Valid || !utf8.ValidString(value.String) || !strings.Contains(value.String, "ok") {
		t.Fatalf("invalid UTF-8 was not repaired: %#v", value)
	}
}

func TestSQLNullStringRepairsNULAndPreservesText(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", ""},
		{"中文\n\tresult", "中文\n\tresult"},
		{"before\x00after", "before\uFFFDafter"},
		{"\x00\xff\x00", "\uFFFD\uFFFD\uFFFD"},
	} {
		got := sqlNullString(tc.input)
		if got.String != tc.want || got.Valid != (tc.want != "") {
			t.Fatalf("sqlNullString(%q) = %#v; want %q", tc.input, got, tc.want)
		}
	}
}

func TestSaveToolExecutionFinishesWithBinaryDisplayOutput(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, status := range []string{"completed", "failed"} {
		t.Run(status, func(t *testing.T) {
			execution := &mcp.ToolExecution{
				ID: "nul-finish-" + status, ToolName: "exec", Status: "running", StartTime: time.Now(),
				Arguments: map[string]interface{}{"fixture": "input\x00data"},
			}
			if err := db.SaveToolExecution(execution); err != nil {
				t.Fatal(err)
			}
			execution.PartialOutput = "stdout\x00tail\xff"
			execution.PartialOutputBytes = int64(len(execution.PartialOutput))
			if err := db.SaveToolExecution(execution); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			execution.Status, execution.EndTime = status, &now
			execution.Duration = now.Sub(execution.StartTime)
			if status == "failed" {
				execution.Error = "stderr\x00tail\xff"
			}
			execution.Result = &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "result\x00body"}}, IsError: status == "failed"}
			if err := db.SaveToolExecution(execution); err != nil {
				t.Fatalf("terminal save: %v", err)
			}
			got, err := db.GetToolExecution(execution.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != status || got.EndTime == nil {
				t.Fatalf("terminal state lost: %+v", got)
			}
			if got.PartialOutput != "stdout\uFFFDtail\uFFFD" {
				t.Fatalf("partial output = %q", got.PartialOutput)
			}
			if status == "failed" && got.Error != "stderr\uFFFDtail\uFFFD" {
				t.Fatalf("error = %q", got.Error)
			}
			if got.Arguments["fixture"] != execution.Arguments["fixture"] || got.Result.Content[0].Text != "result\x00body" {
				t.Fatal("JSON evidence was modified")
			}
			if execution.PartialOutput != "stdout\x00tail\xff" {
				t.Fatal("caller execution was modified")
			}
		})
	}
}
