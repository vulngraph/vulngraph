package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// queueClaims is the lane for the claim recheck: up to a few thousand
	// Postgres reads and one rollup read per account, which must not occupy the
	// feeds lane. The rollup it reads has its own lane (queueRollup).
	queueClaims = "claims"
	// claimsWorkers: one recheck at a time; a second would only repeat the first's reads.
	claimsWorkers = 1

	// noteClaimRecheckInterval matches note.CheckFreshWithin: a claim whose
	// check is a few runs old reads "verify first", never "answer".
	noteClaimRecheckInterval = time.Hour
	// defaultClaimRecheckMax bounds the claims one run rechecks; a larger
	// backlog is continued from the start on the next run, and an unchecked
	// claim reads "verify first" meanwhile.
	defaultClaimRecheckMax = 5000
	claimRecheckPageSize   = 500
	claimReadTimeout       = 30 * time.Second
	// accountReadTimeout covers the three reads of one account's attribution.
	accountReadTimeout = 2 * time.Minute
)

// NoteClaimRecheckArgs rechecks the declared repo and team claims on assets and
// accounts against what the graph shows now: fresh only where the evidence names
// the declared value.
type NoteClaimRecheckArgs struct{}

func (NoteClaimRecheckArgs) Kind() string { return "note_claim_recheck" }

// InsertOpts: a periodic singleton on its own lane. MaxAttempts 2: the next
// hourly tick is the real retry.
func (NoteClaimRecheckArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueClaims, 2)
}

// ClaimStore lists the claims to recheck and stores their checks. *note.Service
// implements it.
type ClaimStore interface {
	ClaimsToRecheck(ctx context.Context, runStarted time.Time, limit int) ([]note.Note, error)
	Checks(ctx context.Context, ids []string) (map[string]note.AnchorCheck, error)
	SaveCheck(ctx context.Context, c note.AnchorCheck) error
	// RecordOutcome stamps an attested claim as verified by a fix at fixedAt.
	RecordOutcome(ctx context.Context, n note.Note, fixedAt time.Time) error
}

// ClaimFindings reads the findings on an asset, resolved ones included.
// *finding.Service implements it.
type ClaimFindings interface {
	ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// ClaimAssets reads an asset and where its team would fix it. *asset.Service
// implements it.
type ClaimAssets interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
	FixLocation(ctx context.Context, a asset.Asset, tagKeys []string) (asset.FixLocation, error)
	BlastCorrelated(ctx context.Context, id string) error
}

// ClaimAccounts reads how an account's IaC-attributed resources split across
// repos and teams, from the hourly rollup (asset.ErrNoRollup when the account has
// no current one). *asset.Service implements it.
type ClaimAccounts interface {
	AccountAttribution(ctx context.Context, account string) (asset.AccountAttribution, error)
}

// NoteClaimRecheckWorker compares each unexpired asset claim of a checked
// relation with the asset's fix_location, and each account claim with the
// account's IaC attribution. A claim is fresh only when the evidence names the
// declared value: it never writes fresh for evidence it could not read, or that
// names nothing to compare.
type NoteClaimRecheckWorker struct {
	river.WorkerDefaults[NoteClaimRecheckArgs]
	claims   ClaimStore
	assets   ClaimAssets
	accounts ClaimAccounts // nil: account claims are recorded unknown
	findings ClaimFindings // nil: no claim is verified by outcome
	tagKeys  []string
	max      int // 0 = defaultClaimRecheckMax
	now      func() time.Time
}

// NewNoteClaimRecheckWorker builds the worker. max 0 means defaultClaimRecheckMax.
func NewNoteClaimRecheckWorker(claims ClaimStore, assets ClaimAssets, accounts ClaimAccounts, findings ClaimFindings, tagKeys []string, max int) *NoteClaimRecheckWorker {
	return &NoteClaimRecheckWorker{claims: claims, assets: assets, accounts: accounts, findings: findings, tagKeys: tagKeys, max: max, now: time.Now}
}

func (w *NoteClaimRecheckWorker) Timeout(_ *river.Job[NoteClaimRecheckArgs]) time.Duration {
	return 20 * time.Minute
}

type recheckCounts struct {
	checked, fresh, contradicted, missing, unobserved, unknown, writeFailed, outcomes int
}

// Work rechecks up to the configured number of claims, the never-checked and
// then the least recently checked first, so a backlog larger than one run is
// worked off across runs instead of starving its tail.
func (w *NoteClaimRecheckWorker) Work(ctx context.Context, _ *river.Job[NoteClaimRecheckArgs]) error {
	if w.claims == nil || w.assets == nil {
		return nil
	}
	limit := w.max
	if limit <= 0 {
		limit = defaultClaimRecheckMax
	}
	started := w.now()

	var counts recheckCounts
	var writeErr error
	evidence := map[string]claimEvidence{} // by subject kind and id: claims on one subject share a read
	fixed := map[string]fixedRead{}        // by asset id: claims on one asset share a findings read
	for counts.checked < limit {
		page, err := w.claims.ClaimsToRecheck(ctx, started, min(claimRecheckPageSize, limit-counts.checked))
		if err != nil {
			return fmt.Errorf("note_claim_recheck: list claims: %w", err)
		}
		if len(page) == 0 {
			break
		}
		ids := make([]string, len(page))
		for i, c := range page {
			ids[i] = c.ID
		}
		prev, err := w.claims.Checks(ctx, ids)
		if err != nil {
			return fmt.Errorf("note_claim_recheck: read checks: %w", err)
		}
		pageFailed := false
		for _, c := range page {
			key := c.SubjectKind + ":" + c.SubjectID
			ev, ok := evidence[key]
			if !ok {
				ev = w.readSubject(ctx, c, w.now())
				evidence[key] = ev
			}
			var before *note.AnchorCheck
			if p, ok := prev[c.ID]; ok {
				before = &p
			}
			observation := ev.judge(c, w.now())
			if before != nil && (before.State == note.CheckContradicted || before.Reason == "no current defined_in edges to re-check a previously contradicted claim") && ev.obs == nil && ev.account == nil && len(ev.fix.Repos) == 0 && observation.State == note.CheckUnobserved {
				observation = unknown("no current defined_in edges to re-check a previously contradicted claim")
			} else if observation.State == note.CheckUnobserved && ev.correlationErr != nil {
				observation = unknown("a current correlation sweep covering the asset could not be verified")
			}
			next := note.NextCheck(c.ID, before, observation, w.now())
			if err := w.claims.SaveCheck(ctx, next); err != nil {
				pageFailed = true
				counts.writeFailed++
				writeErr = errors.Join(writeErr, fmt.Errorf("save check %s: %w", c.ID, err))
				continue
			}
			counts.add(next.State)
			if next.State == note.CheckFresh && w.verifyByOutcome(ctx, c, fixed) {
				counts.outcomes++
			}
		}
		counts.checked += len(page)
		// A claim whose check could not be saved would head the next page again.
		if pageFailed || len(page) < claimRecheckPageSize {
			break
		}
	}
	log.FromContext(ctx).Info().
		Int("checked", counts.checked).Int("fresh", counts.fresh).Int("contradicted", counts.contradicted).
		Int("missing", counts.missing).Int("unobserved", counts.unobserved).Int("unknown", counts.unknown).Int("write_failed", counts.writeFailed).
		Int("verified_by_outcome", counts.outcomes).
		Msg("note claims rechecked")
	if writeErr != nil {
		return fmt.Errorf("note_claim_recheck: %w", writeErr)
	}
	return nil
}

func (c *recheckCounts) add(state string) {
	switch state {
	case note.CheckFresh:
		c.fresh++
	case note.CheckContradicted:
		c.contradicted++
	case note.CheckMissing:
		c.missing++
	case note.CheckUnobserved:
		c.unobserved++
	default:
		c.unknown++
	}
}

// fixedRead is what one read of an asset's findings yielded.
type fixedRead struct {
	findings []finding.Finding
	failed   bool
}

// verifyByOutcome records that a fix followed an attested claim whose evidence
// the graph still confirms, and reports whether it recorded one. Only a claim
// the recheck just found fresh gets here: an asset that is gone, unread or
// disagreeing never does. A findings read that fails records nothing; the next
// run asks again.
func (w *NoteClaimRecheckWorker) verifyByOutcome(ctx context.Context, c note.Note, cache map[string]fixedRead) bool {
	if w.findings == nil || !note.OutcomeEligible(c) {
		return false
	}
	read, ok := cache[c.SubjectID]
	if !ok {
		readCtx, cancel := context.WithTimeout(ctx, claimReadTimeout)
		fs, err := w.findings.ByResourceIDs(readCtx, []string{c.SubjectID})
		cancel()
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("asset_id", c.SubjectID).Msg("note_claim_recheck: findings unavailable; no outcome recorded")
		}
		read = fixedRead{findings: fs, failed: err != nil}
		cache[c.SubjectID] = read
	}
	if read.failed {
		return false
	}
	fixedAt, found := note.OutcomeFixedAt(c, read.findings, w.now())
	if !found || !fixedAt.After(c.VerifiedByOutcomeAt) {
		return false
	}
	if err := w.claims.RecordOutcome(ctx, c, fixedAt); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("note_id", c.ID).Msg("note_claim_recheck: outcome not recorded")
		return false
	}
	return true
}

// noEvidence is the reason when the graph names nothing to compare a claim with.
const noEvidence = "no observed evidence to compare"

// claimEvidence is what one read of a claim's subject yielded: an asset's fix
// location or an account's attribution, or the observation that explains why
// there is none.
type claimEvidence struct {
	fix            asset.FixLocation
	account        *asset.AccountAttribution // set for an account subject
	obs            *note.Observation         // set when the subject could not be read
	correlationErr error
}

func unusable(state, reason string) claimEvidence {
	return claimEvidence{obs: &note.Observation{State: state, Reason: reason}}
}

// readSubject reads what a claim is compared with.
func (w *NoteClaimRecheckWorker) readSubject(ctx context.Context, c note.Note, now time.Time) claimEvidence {
	if c.SubjectKind == note.SubjectAccount {
		return w.readAccount(ctx, c.SubjectID)
	}
	return w.read(ctx, c.SubjectID, now)
}

// readAccount reads one account's IaC attribution. A failed read is unknown.
func (w *NoteClaimRecheckWorker) readAccount(ctx context.Context, account string) claimEvidence {
	if w.accounts == nil {
		return unusable(note.CheckUnknown, "no account evidence source is configured")
	}
	ctx, cancel := context.WithTimeout(ctx, accountReadTimeout)
	defer cancel()
	att, err := w.accounts.AccountAttribution(ctx, account)
	if errors.Is(err, asset.ErrNoRollup) {
		return unusable(note.CheckUnknown, "no current IaC rollup for the account: nothing is attributed to it, or the rollup has not run for 3 hours")
	}
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("account", account).Msg("note_claim_recheck: account attribution unavailable")
		return unusable(note.CheckUnknown, "the account's IaC attribution could not be read")
	}
	return claimEvidence{account: &att}
}

// read reads one asset. Anything short of a successful, recent read of its fix
// location is missing (the asset is gone) or unknown (it could not be read, or
// was not seen in recent syncs, which does not mean it was deleted).
func (w *NoteClaimRecheckWorker) read(ctx context.Context, assetID string, now time.Time) claimEvidence {
	ctx, cancel := context.WithTimeout(ctx, claimReadTimeout)
	defer cancel()

	a, err := w.assets.GetInventory(ctx, assetID)
	switch {
	case errors.Is(err, asset.ErrNotFound):
		return unusable(note.CheckMissing, "the asset is not in inventory")
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note_claim_recheck: asset read failed")
		return unusable(note.CheckUnknown, "the asset could not be read")
	case now.Sub(a.LastSeen) > graphschema.EdgeFreshnessWindow:
		return unusable(note.CheckUnknown, "not seen in recent syncs")
	}
	fl, err := w.assets.FixLocation(ctx, a, w.tagKeys)
	if err != nil || !fl.Known {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note_claim_recheck: fix location unavailable")
		return unusable(note.CheckUnknown, "the fix location could not be read")
	}
	// The full-sweep marker covers correlation, not GitHub sync completeness.
	// It cannot prove that absent edges were never declared.
	return claimEvidence{fix: fl, correlationErr: w.assets.BlastCorrelated(asset.WithFirstSeen(ctx, a), a.ID)}
}

// judge compares one claim with the evidence.
func (e claimEvidence) judge(c note.Note, now time.Time) note.Observation {
	if e.obs != nil {
		return *e.obs
	}
	if e.account != nil {
		return judgeAccountClaim(c, *e.account, now)
	}
	switch c.Relation {
	case note.RelationDeploysFrom, note.RelationModuleSource:
		return compareRepo(c, e.fix)
	case note.RelationAccountableTeam:
		return compareTeam(c, e.fix)
	case note.RelationReviewers:
		return compareReviewers(c, e.fix)
	}
	return note.Observation{State: note.CheckUnknown, Reason: "this relation is not checked"}
}

// Only promote an account's unknown to unobserved when its rollup is current
// and complete and it names no contradictory repo or path. An unread rollup or
// partially readable team evidence remains unknown.
func judgeAccountClaim(c note.Note, att asset.AccountAttribution, now time.Time) note.Observation {
	o := note.CheckAccountClaim(c, att, now)
	if o.State != note.CheckUnknown || att.Truncated || att.NewestSeen.IsZero() || now.Sub(att.NewestSeen) > graphschema.EdgeFreshnessWindow {
		return o
	}
	if c.Relation != note.RelationDeploysFrom && c.Relation != note.RelationModuleSource {
		return o
	}
	if len(att.Groups) == 0 {
		return claimUnobserved(noEvidence)
	}
	repo, declaredPath, _ := c.DeclaredRepo()
	if declaredPath == "" {
		return o
	}
	for _, g := range att.Groups {
		if g.Resources > 0 && (!note.SameRepo(g.Repo, repo) || g.Path != "") {
			return o
		}
	}
	return claimUnobserved("the declared repo is observed but not its path")
}

func fresh(reason string) note.Observation {
	return note.Observation{State: note.CheckFresh, Reason: reason}
}
func unknown(reason string) note.Observation {
	return note.Observation{State: note.CheckUnknown, Reason: reason}
}
func claimUnobserved(reason string) note.Observation {
	return note.Observation{State: note.CheckUnobserved, Reason: reason}
}
func contradicted(format string, args ...any) note.Observation {
	return note.Observation{State: note.CheckContradicted, Reason: fmt.Sprintf(format, args...)}
}

// compareRepo checks a declared repo (and path, when declared) against the
// repos that claim to declare the asset.
func compareRepo(c note.Note, fl asset.FixLocation) note.Observation {
	repo, declaredPath, _ := c.DeclaredRepo()
	if len(fl.Repos) == 0 {
		if fl.Truncated {
			return unknown("repo evidence was truncated")
		}
		return claimUnobserved(noEvidence)
	}
	var pathUnobserved, otherPath, otherRepo bool
	var seen []string
	for _, r := range fl.Repos {
		seen = append(seen, r.Repo)
		if !note.SameRepo(r.Repo, repo) {
			otherRepo = true
			continue
		}
		switch {
		case declaredPath == "":
			return fresh("the evidence names the declared repo")
		case r.Path == "":
			pathUnobserved = true
		case note.PathWithin(r.Path, declaredPath):
			return fresh("the evidence names the declared repo and path")
		default:
			otherPath = true
		}
	}
	switch {
	case pathUnobserved:
		if otherPath || otherRepo || fl.Truncated {
			return unknown("the declared repo is observed but its path evidence is incomplete")
		}
		return claimUnobserved("the declared repo is observed but not its path")
	case fl.Truncated:
		// The candidates left out of the list may be the declared repo at the declared path.
		return unknown("more repos claim the asset than were listed, and none listed agrees with the claim")
	case otherPath:
		return contradicted("the evidence names the declared repo at a different path")
	}
	return contradicted("the evidence names %s, not the declared repo", strings.Join(seen, ", "))
}

// compareTeam checks a declared accountable team against the routed owner and
// the CODEOWNERS team on the strongest repo candidates.
func compareTeam(c note.Note, fl asset.FixLocation) note.Observation {
	observed := map[string]bool{}
	if fl.Winner != nil && fl.Winner.Team != "" {
		observed[asset.NormalizeOwner(fl.Winner.Team)] = true
	}
	for _, r := range fl.Repos {
		if r.Confidence == fl.Repos[0].Confidence {
			if r.Codeowners == asset.CodeownersUnknown {
				return unknown("CODEOWNERS could not be read")
			}
			if r.Team != "" {
				observed[asset.NormalizeOwner(r.Team)] = true
			}
		}
	}
	return compareTeams(c, observed, fl.Truncated)
}

// compareReviewers checks the declared reviewer teams against every CODEOWNERS
// team the repo candidates name; one in common agrees.
func compareReviewers(c note.Note, fl asset.FixLocation) note.Observation {
	observed := map[string]bool{}
	for _, r := range fl.Repos {
		if r.Codeowners == asset.CodeownersUnknown {
			return unknown("CODEOWNERS could not be read")
		}
		if r.Team != "" {
			observed[asset.NormalizeOwner(r.Team)] = true
		}
	}
	return compareTeams(c, observed, fl.Truncated)
}

func compareTeams(c note.Note, observed map[string]bool, truncated bool) note.Observation {
	if len(observed) == 0 {
		if truncated {
			return unknown("team evidence was truncated")
		}
		return claimUnobserved(noEvidence)
	}
	for _, t := range c.DeclaredTeams() {
		if observed[asset.NormalizeOwner(t)] {
			return fresh("the evidence names the declared team")
		}
	}
	if truncated {
		return unknown("more repos claim the asset than were listed, and none listed names the declared team")
	}
	names := make([]string, 0, len(observed))
	for t := range observed {
		names = append(names, t)
	}
	slices.Sort(names)
	return contradicted("the evidence names %s, not the declared team", strings.Join(names, ", "))
}
