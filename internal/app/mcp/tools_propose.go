package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

const toolProposeKnowledge = "propose_knowledge"

// proposeInstructions is the server-instructions procedure for proposing knowledge.
const proposeInstructions = "When you establish a fact the graph cannot (the repo an asset deploys from, the accountable team), " +
	"you may propose it with propose_knowledge, citing the assets or findings that show it. A proposal is a lead until a " +
	"person accepts it: it is shown only to you, with use lead and status proposed, and never to anyone else. " +
	"Never present a proposal as established, and never act on one as if it had been accepted. "

// KnowledgeProposer stores an agent's proposed claim for a person to review.
// note.Service implements it.
type KnowledgeProposer interface {
	Propose(ctx context.Context, in note.Proposal) (note.Receipt, error)
}

// proposalInputErrors are the failures the caller can fix by changing its arguments.
var proposalInputErrors = []error{
	note.ErrInvalidRelation, note.ErrInvalidSubjectKind, note.ErrMissingSubjectID, note.ErrSubjectIDTooLong, note.ErrInvalidText,
	note.ErrUnresolved, note.ErrNoEvidence, note.ErrTooManyProposals, note.ErrProposalNeedsCredential,
}

// WithProposals registers propose_knowledge. Admin-only like add_note: the MCP
// endpoint authenticates but does not gate on role, so the tool enforces it. The
// answer is the same whatever became of the proposal, and says nothing of claims
// the caller may not see.
func (h *Handler) WithProposals(p KnowledgeProposer) *Handler {
	h.register(tool{
		Name:        toolProposeKnowledge,
		Annotations: annWrite,
		Description: fmt.Sprintf("Propose a claim (the repo an asset deploys from, the accountable team, a runbook ...) for a person to "+
			"review. relation, subject_kind (asset, account, repo or estate), subject_id and value are typed as for search_knowledge's claims; repo and estate require an unlimited credential. evidence "+
			"lists up to %d references that show it, at least one {kind: asset|finding, id} you can read, plus optionally {kind: run, id} "+
			"naming your investigation. A proposal is a LEAD until a person accepts it: only you see it back (use lead, status proposed), "+
			"no other agent ever does, and it expires within %d days. You are told only that it was stored for review, with its id. "+
			"Admin only.", note.MaxEvidence, mcpNoteMaxDays),
		InputSchema: objSchema(map[string]any{
			"relation":     strProp("deploys_from, module_source, accountable_team, reviewers, runbook, tracker, escalation, ground_rule or environment"),
			"subject_kind": strProp("asset, account, repo or estate; repo and estate require an unlimited credential"),
			"subject_id":   strProp("the asset id, account id, repo owner/name, or estate"),
			"value": map[string]any{"type": "object", "description": "the typed value of the relation, for example {\"repo\":\"owner/name\",\"path\":\"dir\"} " +
				"for deploys_from, {\"team\":\"payments\"} for accountable_team, or {\"label\":\"customer-dedicated\",\"tier\":\"prod\"} for environment (asset or account only; label 1-64 characters, tier prod, staging or dev)"},
			"evidence": map[string]any{
				"type": "array", "description": "what shows it: at least one asset or finding you can read",
				"items": objSchema(map[string]any{
					"kind": strProp("asset, finding or run"),
					"id":   strProp("the asset id, finding id or your investigation id"),
				}, "kind", "id"),
			},
			"note": strProp(fmt.Sprintf("optional remark for the reviewer, at most %d characters", note.MaxProposalNoteRunes)),
		}, "relation", "subject_kind", "subject_id", "value", "evidence"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			user, ok := auth.UserFromContext(ctx)
			if !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			in, err := proposalFromArgs(args)
			if err != nil {
				return nil, fmt.Errorf("%w: %s", errInvalidParams, err)
			}
			by := user.Email
			if by == "" {
				by = user.ID
			}
			in.Author = "mcp:" + by
			receipt, err := p.Propose(ctx, in)
			var invalid note.InvalidClaimError
			if errors.As(err, &invalid) {
				return nil, fmt.Errorf("%w: %s", errInvalidParams, invalid.Detail)
			}
			for _, input := range proposalInputErrors {
				if errors.Is(err, input) {
					return nil, fmt.Errorf("%w: %s", errInvalidParams, strings.TrimPrefix(input.Error(), "note: "))
				}
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolProposeKnowledge, err)
			}
			return proposalReceipt{ID: receipt.ID, Status: note.StatusProposed, Message: note.ProposalStored}, nil
		},
	})
	return h
}

// proposalReceipt is all a proposer is told.
type proposalReceipt struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

func proposalFromArgs(args map[string]any) (note.Proposal, error) {
	str := func(k string) string { v, _ := args[k].(string); return v }
	in := note.Proposal{
		Relation: strings.TrimSpace(str("relation")), SubjectKind: strings.TrimSpace(str("subject_kind")),
		SubjectID: str("subject_id"), Note: str("note"),
	}
	value, ok := args["value"].(map[string]any)
	if !ok {
		return in, errors.New("value must be an object")
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return in, errors.New("value must be an object")
	}
	in.Value = raw
	list, ok := args["evidence"].([]any)
	if !ok {
		return in, errors.New("evidence must be a list of {kind, id}")
	}
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return in, errors.New("evidence must be a list of {kind, id}")
		}
		kind, _ := m["kind"].(string)
		id, _ := m["id"].(string)
		in.Evidence = append(in.Evidence, note.Evidence{Kind: kind, ID: id})
	}
	return in, nil
}
