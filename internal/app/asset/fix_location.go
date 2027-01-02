package asset

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// MaxFixRepoCandidates bounds the repo candidates a FixLocation lists.
const MaxFixRepoCandidates = 5

// maxFixFieldRunes bounds each string a FixLocation carries: paths, patterns,
// teams and tag values come from repo content and tags, so their length is
// whatever their author chose.
const maxFixFieldRunes = 256

// CODEOWNERS states of a repo candidate. Unknown is not "no owner": the file
// may exist and have been dropped (oversized or truncated, ADR 089), or the
// repo may not have been read.
const (
	CodeownersMatched = "matched"  // a rule names the team
	CodeownersNoMatch = "no_match" // rules were read and none covers the path
	CodeownersAbsent  = "absent"   // the repo has no CODEOWNERS file
	CodeownersUnknown = "unknown"  // not read, or read and not stored
)

// FixLocation is where a team would fix an asset: every tier's candidate, not
// only the one ResolveOwnership routes on. Known false means the evidence could
// not be read — NOT that nothing claims the asset — and nothing else in the
// struct may be read as a finding.
type FixLocation struct {
	Known  bool   `json:"known"`
	Reason string `json:"reason,omitempty"`
	// TagOwner is the owner tag on the asset itself.
	TagOwner *FixTagOwner `json:"tag_owner,omitempty"`
	// Repos are the defined_in candidates, strongest first, at most
	// MaxFixRepoCandidates. Truncated means more claims were left out.
	Repos                   []FixRepo `json:"repos,omitempty"`
	Truncated               bool      `json:"truncated,omitempty"`
	Conflict                bool      `json:"conflict,omitempty"`
	ConflictReason          string    `json:"conflict_reason,omitempty"`
	OwnershipConflictReason string    `json:"ownership_conflict_reason,omitempty"`
	LocationConflict        bool      `json:"location_conflict,omitempty"`
	LocationConflictReason  string    `json:"location_conflict_reason,omitempty"`
	// Winner is the ResolveOwnership answer: the single source of truth for
	// routing. Source "none" is an affirmative "no tier named an owner".
	Winner *FixWinner `json:"winner,omitempty"`
}

// FixTagOwner is an owner tag: the operator's own label and the key it sat under.
type FixTagOwner struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Team  string `json:"team"`
}

// FixRepo is one repo claiming to declare the asset.
type FixRepo struct {
	Repo         string `json:"repo"`
	Path         string `json:"path,omitempty"` // declaring file, when the edge knows it
	Address      string `json:"address,omitempty"`
	ModulePath   string `json:"module_path,omitempty"`
	ModuleSource string `json:"module_source,omitempty"`
	Confidence   string `json:"confidence"`       // the defined_in edge's confidence
	Source       string `json:"source,omitempty"` // the correlator rule that drew the edge
	InInventory  bool   `json:"in_inventory"`     // false: the repo's CODEOWNERS could not be consulted
	Codeowners   string `json:"codeowners"`       // one of the Codeowners* states
	// Team is the CODEOWNERS owner as it is reached (OwnerContact): an email
	// stays an email, so whoever reads the plan can contact it.
	Team    string `json:"codeowners_team,omitempty"`
	Pattern string `json:"codeowners_pattern,omitempty"`
}

// FixWinner is the routed owner.
type FixWinner struct {
	Team string `json:"team,omitempty"`
	// Contact is Team as it is reached: an owner written as an email keeps
	// its address here, while Team is the canonical key it is routed on.
	Contact    string      `json:"contact,omitempty"`
	Source     OwnerSource `json:"source"`
	Confidence string      `json:"confidence,omitempty"`
	Evidence   string      `json:"evidence,omitempty"`
}

// ResolveFixLocation lays out every tier's claim on a beside the ResolveOwnership
// winner. Pure: the caller fetches the evidence (Service.FixLocation), and ev
// should hold the CODEOWNERS of every repo in ev.DefinedIn it could read.
func ResolveFixLocation(a Asset, ev OwnershipEvidence, tagKeys []string) FixLocation {
	w := ResolveOwnership(a, ev, tagKeys)
	fl := FixLocation{Known: true, Winner: &FixWinner{Team: w.Team, Contact: w.Contact, Source: w.Source, Confidence: w.Confidence, Evidence: w.Evidence}}

	var tagTeam string
	if v, k := TagOwner(a, tagKeys); v != "" {
		tagTeam = NormalizeOwner(v)
		fl.TagOwner = &FixTagOwner{Key: clipFix(k), Value: clipFix(v), Team: clipFix(tagTeam)}
	}

	edges, truncated := fixCandidateEdges(ev.DefinedIn)
	fl.Truncated = truncated

	var reasons []string
	for _, e := range edges {
		path := e.Properties["path"]
		r := FixRepo{
			Repo: clipFix(e.DstID), Path: clipFix(path), Confidence: edgeConfidence(e),
			Address: clipFix(e.Properties["address"]), ModulePath: clipFix(e.Properties["module_path"]), ModuleSource: clipFix(e.Properties["module_source"]),
			Source: clipFix(e.Properties["rule"]), Codeowners: CodeownersUnknown,
		}
		if repo, ok := ev.Repos[e.DstID]; ok {
			r.InInventory = true
			r.Codeowners, r.Team, r.Pattern = codeownersFor(repo, path)
		}
		// Only the strongest claims can contradict the tag: a weaker claim (a
		// shared module, say) naming another team is context, not a conflict.
		strongest := EdgeConfidenceRank(e) == EdgeConfidenceRank(edges[0])
		if strongest && tagTeam != "" && r.Team != "" && NormalizeOwner(r.Team) != tagTeam {
			reasons = append(reasons, fmt.Sprintf("tag %s names %q but CODEOWNERS in %s names %q", fl.TagOwner.Key, fl.TagOwner.Team, r.Repo, r.Team))
		}
		fl.Repos = append(fl.Repos, r)
	}
	fl.OwnershipConflictReason = strings.Join(reasons, "; ")
	if _, equal := StrongestEdge(ev.DefinedIn, DefiningRepo); equal > 1 {
		fl.LocationConflict = true
		fl.LocationConflictReason = fmt.Sprintf("%d repos hold equal-strength defined_in claims", equal)
		reasons = append(reasons, fl.LocationConflictReason)
	}
	if len(reasons) > 0 {
		fl.Conflict, fl.ConflictReason = true, strings.Join(reasons, "; ")
	}
	return fl
}

// codeownersFor reads repo's CODEOWNERS state for path: the team and pattern
// when a rule matches, and which of the Codeowners* states holds.
func codeownersFor(repo Asset, path string) (state, team, pattern string) {
	if rules := repo.Metadata[MetaCodeowners]; rules != "" {
		if owner, pat, found := ParseCodeowners(rules).Owner(path); found {
			return CodeownersMatched, clipFix(OwnerContact(owner)), clipFix(pat)
		}
		return CodeownersNoMatch, "", ""
	}
	if repo.Metadata[MetaCodeownersFile] == "absent" {
		return CodeownersAbsent, "", ""
	}
	return CodeownersUnknown, "", ""
}

// clipFix bounds one FixLocation string to maxFixFieldRunes.
func clipFix(v string) string {
	if utf8.RuneCountInString(v) <= maxFixFieldRunes {
		return v
	}
	r := []rune(v)
	return string(r[:maxFixFieldRunes]) + "…"
}

// unknownFixLocation is the answer when the evidence could not be read.
func unknownFixLocation(reason string) FixLocation {
	return FixLocation{Known: false, Reason: reason}
}

// FixLocation fetches the evidence for a and resolves it with ResolveFixLocation.
// A failed read returns an unknown FixLocation (Known false, with a reason that
// leaks no error text) and the error: never an empty candidate list, which would
// read as "nothing claims this asset". tagKeys nil means DefaultOwnerTagKeys.
func (s *Service) FixLocation(ctx context.Context, a Asset, tagKeys []string) (FixLocation, error) {
	if a.ID == "" {
		return unknownFixLocation("no asset id"), fmt.Errorf("FixLocation: %w", ErrNotFound)
	}
	edges, err := s.repo.EdgesOut(ctx, a.ID, EdgeTypeDefinedIn)
	if err != nil {
		return unknownFixLocation("the defined_in evidence could not be read"), fmt.Errorf("FixLocation: defined_in: %w", err)
	}
	ev := OwnershipEvidence{DefinedIn: edges, Repos: map[string]Asset{}}
	listed, _ := fixCandidateEdges(edges)
	for _, e := range listed {
		id := e.DstID
		repo, err := s.repo.GetAsset(ctx, id)
		switch {
		case err == nil:
			ev.Repos[id] = repo
		case errors.Is(err, ErrNotFound):
			// Not in inventory: the claim stands, with no CODEOWNERS to refine it.
		default:
			return unknownFixLocation("a defining repo could not be read"), fmt.Errorf("FixLocation: defining repo: %w", err)
		}
	}
	cfg, err := s.OwnerConfig(ctx)
	if err != nil {
		return unknownFixLocation("the owner configuration could not be read"), fmt.Errorf("FixLocation: %w", err)
	}
	fl := ResolveFixLocation(a, ev, cfg.Keys(tagKeys))
	if fl.Winner != nil {
		fl.Winner.Team = cfg.Aliases.Canonical(fl.Winner.Team)
	}
	return fl, nil
}

// fixCandidateEdges are the defined_in claims ResolveFixLocation lists:
// strongest first, at most MaxFixRepoCandidates, and whether any were left out.
func fixCandidateEdges(all []Edge) (kept []Edge, truncated bool) {
	for _, e := range all {
		if DefiningRepo(e) != "" { // a mention declares nothing: no candidate, no conflict
			kept = append(kept, e)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool {
		ri, rj := EdgeConfidenceRank(kept[i]), EdgeConfidenceRank(kept[j])
		if ri != rj {
			return ri > rj
		}
		return kept[i].DstID < kept[j].DstID
	})
	if len(kept) > MaxFixRepoCandidates {
		return kept[:MaxFixRepoCandidates], true
	}
	return kept, false
}

// CodeownersFor reads repo's CODEOWNERS state for path: which of the
// Codeowners* states holds, and the team and pattern when a rule matches.
//
// Rules carried forward from an earlier sweep because this one could not read
// the file are not current: whether they cover the path is unknown, so a
// stale "no_match" cannot stand in for a file that may have changed since.
func CodeownersFor(repo Asset, path string) (state, team, pattern string) {
	if repo.Metadata[MetaCodeownersFile] == CodeownersFileCarried {
		return CodeownersUnknown, "", ""
	}
	return codeownersFor(repo, path)
}
