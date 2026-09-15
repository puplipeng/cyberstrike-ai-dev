package multiagent

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"cyberstrike-ai/internal/modelbudget"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

func newPostToolReviewTestSession() (*einoRunRuntimeSession, *int, *[][]adk.Message) {
	base := []adk.Message{schema.UserMessage("验证目标")}
	drain := newEinoRunEventDrain(einoRunEventDrainConfig{BaseMessages: base})
	drain.RunMessages().AppendToolMessage("RAW_NOT_FOR_REPLAY", "call-1")
	drain.RunMessages().AppendAssistantText("仅有浅层结果")
	drain.AssistantOutput().RecordMainAssistant("lead", "仅有浅层结果")
	trace := newModelFacingTraceHolder()
	trace.storeFromState(&adk.ChatModelAgentState{Messages: []adk.Message{
		schema.SystemMessage("instruction"), base[0],
		schema.AssistantMessage("", []schema.ToolCall{{ID: "call-1", Type: "function", Function: schema.FunctionCall{Name: "probe", Arguments: "{}"}}}),
		schema.ToolMessage("REDUCED_EVIDENCE", "call-1"),
	}})
	calls := 0
	var inputs [][]adk.Message
	s := &einoRunRuntimeSession{ctx: context.Background(), baseMsgs: base,
		args: &einoADKRunLoopArgs{ModelFacingTrace: trace}, drain: drain, runMessages: drain.RunMessages()}
	s.startFreshIter = func(msgs []adk.Message) *adk.AsyncIterator[*adk.AgentEvent] {
		calls++
		inputs = append(inputs, msgs)
		iter, gen := adk.NewAsyncIteratorPair[*adk.AgentEvent]()
		gen.Close()
		return iter
	}
	return s, &calls, &inputs
}

func TestPostToolReviewUsesModelTraceAndDoesNotLoopWithoutNewEvidence(t *testing.T) {
	s, calls, inputs := newPostToolReviewTestSession()
	completed, result, err := s.HandleIteratorEnd()
	if completed || result != nil || err != nil || *calls != 1 {
		t.Fatalf("completion=%v result=%v err=%v calls=%d", completed, result, err, *calls)
	}
	var combined string
	for _, msg := range (*inputs)[0] {
		combined += msg.Content
	}
	if !strings.Contains(combined, "REDUCED_EVIDENCE") || !strings.Contains(combined, "仅有浅层结果") || strings.Contains(combined, "RAW_NOT_FOR_REPLAY") {
		t.Fatalf("bad review context: %s", combined)
	}
	if got := (*inputs)[0][len((*inputs)[0])-1]; got.Extra[postToolReviewMessageKey] != true || got.Content != postToolReviewPrompt {
		t.Fatalf("missing review instruction: %#v", got)
	}
	if completed, _, _ := s.HandleIteratorEnd(); !completed || *calls != 1 {
		t.Fatal("no new evidence must not start another review")
	}
}

func TestPostToolReviewNewEvidenceAndHardCap(t *testing.T) {
	s, calls, _ := newPostToolReviewTestSession()
	for i := 0; i < postToolReviewMaxAttempts+2; i++ {
		s.runMessages.AppendToolMessage("new observation", fmt.Sprintf("new-%d", i))
		s.runMessages.AppendAssistantText("仅有浅层结果")
		got := s.tryPostToolReview()
		if got != (i < postToolReviewMaxAttempts) {
			t.Fatalf("attempt %d continued=%v", i, got)
		}
	}
	if *calls != postToolReviewMaxAttempts {
		t.Fatalf("calls=%d", *calls)
	}
}

func TestPostToolReviewRespectsStopAndHistoryBoundaries(t *testing.T) {
	for _, tc := range []string{"cancel", "native_cancel", "hitl", "budget", "pending", "no_trace", "no_tools", "history_only", "empty", "direct_tool_result"} {
		t.Run(tc, func(t *testing.T) {
			s, calls, _ := newPostToolReviewTestSession()
			switch tc {
			case "cancel":
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				s.ctx = ctx
			case "native_cancel":
				s.nativeCancelCause.Store(context.Canceled)
			case "hitl":
				s.postToolReview.interrupted = true
			case "budget":
				s.ctx = modelbudget.WithSnapshot(s.ctx, 10, modelbudget.Snapshot{Used: 10})
			case "pending":
				s.pending().Mark(toolCallPendingInfo{ToolCallID: "pending", ToolName: "probe"})
			case "no_trace":
				s.args.ModelFacingTrace = nil
			case "no_tools":
				s.runMessages = newEinoRunMessageAccumulator(nil)
			case "history_only":
				s.baseMsgs = append(s.baseMsgs, schema.ToolMessage("old", "call-1"))
			case "empty":
				s.drain.assistantOutput = newEinoAssistantOutputAccumulator("")
			case "direct_tool_result":
				s.runMessages.AppendToolMessage("completed directly", "direct")
			}
			if s.tryPostToolReview() || *calls != 0 {
				t.Fatal("unexpected continuation")
			}
		})
	}
}

func TestPostToolAnalysisAppliesToCustomRolesWithoutMutatingInstruction(t *testing.T) {
	local, err := utils.InferTool("probe", "test", func(context.Context, struct{}) (string, error) { return "ok", nil })
	if err != nil {
		t.Fatal(err)
	}
	mw := newPostToolAnalysisMiddleware()
	run := &adk.ChatModelAgentContext{Instruction: "custom role", Tools: []tool.BaseTool{local}}
	_, out, err := mw.BeforeAgent(context.Background(), run)
	if err != nil || run.Instruction != "custom role" || !strings.Contains(out.Instruction, postToolAnalysisInstruction) {
		t.Fatal("policy not appended safely")
	}
	_, again, _ := mw.BeforeAgent(context.Background(), out)
	if again.Instruction != out.Instruction {
		t.Fatal("duplicate instruction")
	}
	_, plain, _ := mw.BeforeAgent(context.Background(), &adk.ChatModelAgentContext{Instruction: "chat"})
	if plain.Instruction != "chat" {
		t.Fatal("tool-free model changed")
	}
}

// Real Eino typed agent + tool execution + streaming event drain + runtime
// restart. All tools are fixed local stubs: no network or real target scanning.
func TestPostToolReviewContinuesRealAgentLoop(t *testing.T) {
	for _, mode := range []string{"eino_single", "deep", "supervisor", "plan_execute", "eino_single_turn_loop"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			if mode == "eino_single_turn_loop" {
				ctx = WithAgentTurnLoopInterruptRegistrar(ctx, func(func(string) bool) func() { return func() {} })
			}
			trace := newModelFacingTraceHolder()
			toolCall := func(id string) *schema.AgenticMessage {
				return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant, ContentBlocks: []*schema.ContentBlock{
					schema.NewContentBlock(&schema.FunctionToolCall{CallID: id, Name: "local_probe", Arguments: `{}`}),
				}}
			}
			withUsage := func(msg *schema.AgenticMessage) *schema.AgenticMessage {
				msg.ResponseMeta = &schema.AgenticResponseMeta{TokenUsage: &schema.TokenUsage{PromptTokens: 99, CompletionTokens: 1, TotalTokens: 100}}
				return msg
			}
			fake := &capturingAgenticChatModel{outputs: []*schema.AgenticMessage{
				withUsage(toolCall("first")), withUsage(agenticAssistantTextMessage("扫描结果，尚未交叉验证")),
				withUsage(toolCall("verify")), withUsage(agenticAssistantTextMessage("已验证证据及边界")),
				withUsage(agenticAssistantTextMessage("最终：已完成验证，没有剩余缺口")),
			}}
			var toolCalls atomic.Int32
			local, err := utils.InferTool("local_probe", "fixed local evidence", func(context.Context, struct{}) (string, error) {
				return fmt.Sprintf("evidence-%d", toolCalls.Add(1)), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			lead, err := newEinoAgenticChatModelAgentAdapter(ctx, einoAgenticChatModelAgentConfig{
				Name: "lead", Description: "test", Instruction: "custom role", MaxIterations: 10,
				Model:       modelbudget.WrapAgentic(fake, "gpt-4o", 1024),
				ToolsConfig: adk.ToolsConfig{ToolsNodeConfig: compose.ToolsNodeConfig{Tools: []tool.BaseTool{local}}},
				Handlers:    appendEinoAgenticChatModelTailMiddlewares(nil, einoChatModelTailConfig{trace: trace}),
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx = modelbudget.WithContext(ctx, 100000)
			var reviews int
			result, err := runEinoADKAgentLoop(ctx, &einoADKRunLoopArgs{
				DA: lead, OrchMode: mode, OrchestratorName: "lead", ModelFacingTrace: trace,
				Progress: func(kind, _ string, data interface{}) {
					if m, ok := data.(map[string]interface{}); ok && kind == "progress" && m["source"] == "post_tool_review" {
						reviews++
					}
				},
			}, []adk.Message{schema.UserMessage("验证本地固定结果")})
			if err != nil {
				t.Fatal(err)
			}
			if result == nil || result.Response != "最终：已完成验证，没有剩余缺口" || toolCalls.Load() != 2 || reviews != 2 {
				t.Fatalf("result=%+v tools=%d reviews=%d", result, toolCalls.Load(), reviews)
			}
			inputs := fake.snapshotInputs()
			if len(inputs) != 5 {
				t.Fatalf("model calls=%d", len(inputs))
			}
			if got := modelbudget.FromContext(ctx).Snapshot(); got.Calls != 5 || got.Used != 500 {
				t.Fatalf("budget reset across review: %+v", got)
			}
			for _, call := range []int{2, 4} {
				var prompts int
				for _, msg := range inputs[call] {
					if strings.Contains(agenticMessageText(msg), postToolReviewPrompt) {
						prompts++
					}
				}
				if prompts != 1 {
					t.Fatalf("review input %d prompts=%d", call, prompts)
				}
			}
		})
	}
}
