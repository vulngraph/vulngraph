package note

import (
	"encoding/json"

	"github.com/vulngraph/vulngraph/internal/knowledge/contextfile"
)

// What a repo's .vulngraph/context.yaml may hold, and how much of it is read; the
// parsing itself is in the contextfile leaf, which asks this package what a valid claim is.
const (
	ContextFilePath     = contextfile.Path
	MaxContextFileBytes = contextfile.MaxBytes
	MaxContextClaims    = contextfile.MaxClaims
)

// ContextClaim is one claim a context file derives; ContextResult is what a file derived.
type (
	ContextClaim  = contextfile.Claim
	ContextResult = contextfile.Result
)

// contextValidator checks what a file declares exactly as a person's claim is checked.
var contextValidator = contextfile.Validator{
	Claim: func(relation, kind, id string, value json.RawMessage, audience []string) (ContextClaim, error) {
		n, err := normalize(NewNote{Relation: relation, SubjectKind: kind, SubjectID: id, Value: value, Audience: audience})
		if err != nil {
			return ContextClaim{}, err
		}
		return ContextClaim{Relation: n.Relation, SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Value: n.Value, Audience: n.Audience}, nil
	},
	Audience: normalizeAudience,
}

// ParseContextFile derives the claims repo (owner/name) declares in its context file.
func ParseContextFile(repo, text string) ContextResult {
	return contextfile.Parse(repo, text, contextValidator)
}
