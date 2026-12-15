package note

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/knowledge/contextfile"
)

// Limits on a YAML import.
const (
	// MaxImportBytes bounds the YAML a request may carry; an export of every claim fits well inside it.
	MaxImportBytes = 2 << 20
	// MaxImportClaims bounds the entries one import reads; the rest are not looked at.
	MaxImportClaims = 500
	// importExpiry is how long an imported claim waits for review, and then lasts if accepted.
	importExpiry   = 90 * 24 * time.Hour
	maxImportNodes = 40000
	// maxImportTokens bounds the bytes that start a YAML value, counted before the parser
	// allocates a node for each: a 2 MiB document of one-byte items would otherwise cost
	// hundreds of megabytes. An export of every claim holds about 15 for each.
	maxImportTokens  = 120000
	maxImportDepth   = 8
	exportVersion    = 1
	importCredential = "import:"
	importName       = "yaml import"
)

// InvalidImportError says why a YAML document cannot be read as an export.
type InvalidImportError struct{ Detail string }

func (e InvalidImportError) Error() string {
	return "note: the import is not a valid claims export: " + e.Detail
}

// exportDoc is the YAML shape of an export, and of what an import reads: claims
// grouped by subject.
type exportDoc struct {
	Version  int             `yaml:"version"`
	Subjects []exportSubject `yaml:"subjects"`
}

type exportSubject struct {
	Kind   string        `yaml:"kind"`
	ID     string        `yaml:"id"`
	Claims []exportClaim `yaml:"claims"`
}

type exportClaim struct {
	Relation string   `yaml:"relation"`
	Value    any      `yaml:"value"`
	Audience []string `yaml:"audience,omitempty"`
}

// ExportYAML returns every claim a person declared or accepted, grouped by
// subject. Plain notes, proposals and claims read from a repo's file are not in
// it: the file is their source.
func (s *Service) ExportYAML(ctx context.Context) ([]byte, error) {
	if viaAPIKey(ctx) {
		return nil, fmt.Errorf("ExportYAML: %w", ErrNeedsPerson)
	}
	rows, err := s.repo.ListDeclared(ctx, s.now(), MaxActiveClaims)
	if err != nil {
		return nil, fmt.Errorf("ExportYAML: %w", err)
	}
	doc := exportDoc{Version: exportVersion, Subjects: []exportSubject{}}
	for _, n := range rows {
		var value any
		if err := json.Unmarshal(n.Value, &value); err != nil {
			return nil, fmt.Errorf("ExportYAML: claim %s: %w", n.ID, err)
		}
		if last := len(doc.Subjects) - 1; last < 0 || doc.Subjects[last].Kind != n.SubjectKind || doc.Subjects[last].ID != n.SubjectID {
			doc.Subjects = append(doc.Subjects, exportSubject{Kind: n.SubjectKind, ID: n.SubjectID})
		}
		subject := &doc.Subjects[len(doc.Subjects)-1]
		subject.Claims = append(subject.Claims, exportClaim{Relation: n.Relation, Value: value, Audience: n.Audience})
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("ExportYAML: %w", err)
	}
	return out, nil
}

// ImportSkip is one entry an import did not turn into a proposal, and why.
type ImportSkip struct {
	SubjectKind string
	SubjectID   string
	Relation    string
	Reason      string
}

// ImportResult says what an import did: how many proposals it queued, and which
// entries it left out.
type ImportResult struct {
	Created int
	Skipped []ImportSkip
}

// ImportYAML reads an export and queues each claim in it as a proposal for
// review, authored by the signed-in person who imports it. Nothing it reads is
// declared: every entry waits for a person to accept it by its content hash, and
// the importer cannot accept their own import (the rule that keeps the owner of
// an agent's key from accepting its proposals, keyed on the user id). An entry
// that does not validate, says what a claim already says or finds no room in the
// review queue is skipped and listed.
func (s *Service) ImportYAML(ctx context.Context, data []byte, by string) (ImportResult, error) {
	user, ok := auth.UserFromContext(ctx)
	if viaAPIKey(ctx) || !ok || user.ID == "" {
		return ImportResult{}, fmt.Errorf("ImportYAML: %w", ErrNeedsPerson)
	}
	doc, err := parseExport(data)
	if err != nil {
		return ImportResult{}, fmt.Errorf("ImportYAML: %w", err)
	}
	var res ImportResult
	imp := importer{s: s, ctx: ctx, by: by, proposer: Proposer{CredentialID: importCredential + user.ID, CredentialName: importName, UserID: user.ID}, now: s.now()}
	read := 0
	for _, sub := range doc.Subjects {
		for _, c := range sub.Claims {
			skip := ImportSkip{SubjectKind: sub.Kind, SubjectID: sub.ID, Relation: c.Relation}
			if read++; read > MaxImportClaims {
				skip.Reason = fmt.Sprintf("an import reads at most %d claims", MaxImportClaims)
				res.Skipped = append(res.Skipped, skip)
				continue
			}
			reason, err := imp.propose(sub, c)
			switch {
			case err != nil:
				return res, fmt.Errorf("ImportYAML: %w", err)
			case reason != "":
				skip.Reason = reason
				res.Skipped = append(res.Skipped, skip)
			default:
				res.Created++
			}
		}
	}
	return res, nil
}

// parseExport reads the YAML of an export: one document, no anchors or aliases,
// within the size and shape bounds.
func parseExport(data []byte) (exportDoc, error) {
	if len(data) > MaxImportBytes {
		return exportDoc{}, InvalidImportError{Detail: fmt.Sprintf("larger than %d bytes", MaxImportBytes)}
	}
	if contextfile.StructureTokens(data) > maxImportTokens {
		return exportDoc{}, InvalidImportError{Detail: "too many values"}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return exportDoc{}, InvalidImportError{Detail: "not valid YAML"}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return exportDoc{}, InvalidImportError{Detail: "more than one YAML document"}
	}
	nodes := 0
	if reason := contextfile.CheckTree(&root, 0, &nodes, maxImportNodes, maxImportDepth); reason != "" {
		return exportDoc{}, InvalidImportError{Detail: reason}
	}
	var doc exportDoc
	if err := root.Decode(&doc); err != nil {
		return exportDoc{}, InvalidImportError{Detail: err.Error()}
	}
	if doc.Version != exportVersion {
		return exportDoc{}, InvalidImportError{Detail: fmt.Sprintf("version must be %d", exportVersion)}
	}
	return doc, nil
}

// importer queues proposals for one import.
type importer struct {
	s        *Service
	ctx      context.Context
	by       string
	proposer Proposer
	now      time.Time
}

// propose queues one claim, and returns why it did not when it was left out. An
// error is a store that could not be read or written.
func (i importer) propose(sub exportSubject, c exportClaim) (string, error) {
	if c.Relation == "" || c.Relation == RelationNote {
		return "a note is not a claim", nil
	}
	raw, err := json.Marshal(c.Value)
	if err != nil {
		return "the value is not a plain mapping", nil
	}
	norm, err := normalize(NewNote{
		Relation: c.Relation, SubjectKind: sub.Kind, SubjectID: sub.ID, Value: raw, Audience: c.Audience,
	})
	var invalid InvalidClaimError
	switch {
	case errors.As(err, &invalid):
		return invalid.Detail, nil
	case err != nil:
		return err.Error(), nil
	}
	existing, err := i.s.repo.ListClaims(i.ctx, []Subject{{norm.SubjectKind, norm.SubjectID}}, i.now, i.proposer.CredentialID)
	if err != nil {
		return "", fmt.Errorf("claims: %w", err)
	}
	want := hashValue(norm.Relation, norm.Value)
	for _, e := range existing {
		if e.Relation == norm.Relation && slices.Equal(hashValue(e.Relation, e.Value), want) {
			if e.Status == StatusProposed {
				return "already waiting for review", nil
			}
			return "already declared", nil
		}
	}
	expires := i.now.Add(importExpiry)
	n := Note{
		SubjectKind: norm.SubjectKind, SubjectID: norm.SubjectID, Author: i.by, AuthorKind: AuthorPerson,
		Status: StatusProposed, ExpiresAt: expires, VerifyBy: expires, Relation: norm.Relation, Value: norm.Value,
		Audience: norm.Audience, Proposer: i.proposer,
	}
	n.ContentHash = ContentHash(n.SubjectKind, n.SubjectID, n.Relation, n.Value, n.Audience)
	saved, err := i.s.repo.InsertIfRoom(i.ctx, n, i.now, DefaultCaps())
	if errors.Is(err, ErrTooManyProposals) {
		return "the review queue has no room for this proposal right now", nil
	}
	if err != nil {
		return "", err
	}
	i.s.recordAudit(i.ctx, AuditActionPropose, saved, i.by, map[string]any{
		"status": saved.Status, "author_kind": saved.AuthorKind, "expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339), "import": true,
	})
	return "", nil
}
