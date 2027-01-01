package chat

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/internal/llm/toolloop"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/querybudget"
)

// Stream runs a multi-turn LLM conversation with tool calling, passing every
// piece of visible reply text to emit. It returns nil only for a turn that
// completed; the caller owns the terminal done/error signal.
func (s *Service) Stream(ctx context.Context, msgs []Message, pageContext string, emit func(string)) error {
	return s.StreamWithActions(ctx, msgs, pageContext, emit, nil)
}

// StreamWithActions additionally emits navigation actions derived from successful tools.
func (s *Service) StreamWithActions(ctx context.Context, msgs []Message, pageContext string, emit func(string), emitAction func(Action)) error {
	return s.streamWithDispositions(ctx, msgs, pageContext, emit, emitAction, nil)
}

func (s *Service) streamWithDispositions(ctx context.Context, msgs []Message, pageContext string, emit func(string), emitAction func(Action), emitDisposition func(Disposition)) error {
	return s.streamWithToolEvents(ctx, msgs, pageContext, emit, emitAction, emitDisposition, nil, nil)
}

func (s *Service) streamWithToolEvents(ctx context.Context, msgs []Message, pageContext string, emit func(string), emitAction func(Action), emitDisposition func(Disposition), start, done func(ToolEvent)) error {
	logger := log.FromContext(ctx)
	if len(pageContext) > s.limits.MaxContextBytes {
		return ErrContextTooLarge
	}

	history := toHistory(msgs)
	if len(history) == 0 {
		return ErrEmptyMessages
	}
	history, trimmed, err := trimHistory(history, s.limits)
	if err != nil {
		return fmt.Errorf("Stream: %w", err)
	}
	if trimmed {
		logger.Info().Int("sent", len(history)).Int("received", len(msgs)).Msg("chat: older turns dropped to fit the history caps")
	}

	// System blocks, built after validation so a rejected request reads no
	// overview: the shared prompt (cached, stable across every request) first,
	// then an optional per-request context block describing what the user is
	// looking at. The context block is NOT cached — it varies per request —
	// so keeping it separate preserves the prompt-cache hit on the first block.
	// Caching the first block also caches the tool schemas ahead of it: identical
	// across every turn of every request for a deploy, saving ~1k input tokens per
	// iteration on providers that cache. The estate overview, read once per turn,
	// follows it uncached, then the page context.
	system := []llm.SystemBlock{{Text: systemPrompt, Cache: true}}
	if block, ok := s.turnOverview(ctx); ok {
		system = append(system, block)
	}
	if pageContext != "" {
		system = append(system, pageContextBlock(pageContext))
	}

	emitted := false
	var pendingActions []Action
	var pendingDispositions []Disposition
	actions := newActionCollector(func(a Action) { pendingActions = append(pendingActions, a) })
	tr, err := toolloop.Run(ctx, s.client,
		llm.Request{System: system, Messages: history, MaxTokens: maxTokens},
		chatTools{s: s, tools: s.toolsFor(ctx)},
		s.limits.loopLimits(time.Now()),
		toolloop.Observer{Text: func(text string) {
			emitted = true
			emit(text)
		}, ToolStart: func(call llm.ToolCall) {
			if start != nil {
				start(toolStartEvent(call))
			}
		}, ToolDone: func(step toolloop.Step) {
			if done != nil {
				done(toolDoneEvent(step))
			}
		}, Tool: func(step toolloop.Step) {
			actions.observe(step)
			if step.Call.Name == "draft_disposition" && !step.IsError {
				var d Disposition
				if json.Unmarshal([]byte(step.Result), &d) == nil {
					pendingDispositions = append(pendingDispositions, d)
				}
			}
		}})
	if err != nil {
		return fmt.Errorf("Stream: %w", err)
	}
	switch tr.Stop {
	case toolloop.StopIterations, toolloop.StopToolCalls, toolloop.StopTokens, toolloop.StopDeadline:
		logger.Warn().Str("stop", string(tr.Stop)).Int("iterations", tr.Iterations).Int("tool_calls", tr.ToolCalls).
			Int64("tokens", tr.Usage.Total()).Msg("chat: turn hit a cap")
		emit(limitNote(tr.Stop))
	case toolloop.StopDone:
		if note := stopNote(tr.Last, emitted); note != "" {
			logger.Warn().Str("stop_reason", string(tr.Last.StopReason)).Str("refusal_category", tr.Last.Refusal.Category).Msg("chat: turn ended abnormally")
			emit(note)
		}
	}
	if emitDisposition != nil && tr.Stop == toolloop.StopDone && tr.Last.StopReason == llm.StopEnd && emitted {
		for _, disposition := range pendingDispositions {
			emitDisposition(disposition)
		}
	}
	if emitAction != nil {
		for _, action := range pendingActions {
			emitAction(action)
		}
	}
	return nil
}

// chatTools is one turn's Dispatcher: the tools this user may be offered
// (toolsFor), dispatched through callTool's allowlist and live gate.
type chatTools struct {
	s     *Service
	tools []llm.Tool
}

func (c chatTools) Tools() []llm.Tool { return c.tools }

func (c chatTools) Call(ctx context.Context, name string, input json.RawMessage) (string, bool) {
	return c.s.callTool(querybudget.With(ctx, toolQueryBudget), name, string(input))
}

// CallWithNotice keeps trusted pagination information separate from tool data.
func (c chatTools) CallWithNotice(ctx context.Context, name string, input json.RawMessage) (string, string, bool) {
	ctx = querybudget.With(ctx, toolQueryBudget)
	switch name {
	case "get_review_queue", "get_finding_belief", "list_notes", "search_knowledge", "list_drift_events":
		if readOnlyTools[name] && c.s.triage != nil {
			return c.s.triage.ChatRead(ctx, name, input)
		}
	}
	result, isErr := c.s.callTool(ctx, name, string(input))
	return result, "", isErr
}

// Serial keeps live tools out of parallel batches: each passes the live gate
// and writes its audit row in the order the model asked.
func (c chatTools) Serial(name string) bool { return liveTools[name] }
