package github

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"reflect"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/repocache"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// derivationVersion is part of every stored derivation's identity. Bump it in
// the same commit as ANY change that can make the collector derive different
// rows from the same repository content, otherwise unchanged repositories keep
// serving the old rows until their tree next changes:
//   - a parser or projector in internal/collect/iac, or a rule in
//     internal/scanner/iac;
//   - which files are read (extensions, skip paths, per-repo caps, the 1 MiB
//     file cap) or how a failed read is classified;
//   - the harvest patterns, purl parsing, or any asset/finding ID or field the
//     derived rows carry, including helpers outside this package
//     (asset.NormalizeImageRef);
//   - the shape of sourceDerivation, tfStateInputs or pkgCoords.
//
// TestDerivationInputsPinned fails when one of the files that hold these
// changes without the pin beside this version being reviewed.
const derivationVersion = 35

const (
	derivationSources = "sources"
	derivationSBOM    = "sbom"

	// derivationMaxBytes bounds one stored payload. A larger derivation is not
	// stored, so that repository is read in full every sync.
	derivationMaxBytes = 8 << 20

	// A dependency-graph SBOM is not a function of the tree alone: GitHub
	// builds it some time after a push, and dependency submissions change it
	// with no push at all. So an SBOM read within sbomSettleWindow of the
	// repository's last push is never stored, and a stored one is read again
	// once it is older than sbomMaxAge.
	sbomSettleWindow = time.Hour
	sbomMaxAge       = 24 * time.Hour
)

// DerivationStore keeps one entry per (connector, repository, kind).
// repocache.PGRepo implements it.
type DerivationStore interface {
	Get(ctx context.Context, connectorID, repo, kind string) (repocache.Entry, bool, error)
	Put(ctx context.Context, e repocache.Entry) error
	// ReconcileListing takes one complete repository listing. It drops the
	// entries of every repository the listing no longer holds and returns the
	// repositories that left within the retention period ending at
	// departedBefore.
	ReconcileListing(ctx context.Context, connectorID string, listed []string, departedBefore time.Time) ([]string, error)
}

// departedRetention is how long a repository that left the installation keeps
// being reported as departed. Retirement of its declared rows needs a sweep
// that is not partial, and for a large set a second one a confirmation window
// later; a month leaves room for both without keeping a marker forever.
const departedRetention = 30 * 24 * time.Hour

// SetDerivationStore lets Collect skip the file and SBOM reads of a repository
// whose default-branch tree is unchanged (cmd/graph/worker.go passes a
// repocache.PGRepo). Without it every repository is read in full every sync.
func (c *Collector) SetDerivationStore(s DerivationStore) {
	c.derivations = s
}

// sourceDerivation is what a complete read of one tree's files produced.
// Everything in it is a function of the file contents alone; whatever also
// depends on state outside the repository (the App installation index,
// Terraform state objects) is recomputed from it every sync.
type sourceDerivation struct {
	// Assets are the declared_k8s_workload, declared_cloud_identity and
	// declared_image_build rows; Findings are the Terraform misconfigurations.
	Assets    []asset.Asset
	Findings  []finding.Finding
	Workflows []iac.WorkflowSupplyChain
	// TFStateKnown is false when the read ran without TF-state ingest wired,
	// so TFState was never parsed and must not be read as "declares nothing".
	TFStateKnown bool
	TFState      tfStateInputs
	// Coverage is each declared kind's coverage as the file reads left it. A
	// derivation is stored only when no read failed, so what it can record
	// short of complete is what every read of the same tree does the same
	// way: a file skipped for its size, and a read stopped by the Terraform,
	// manifest or harvest file cap. Those kinds stay partial in the stored
	// derivation, exactly as the read left them. (A workflow listing over its
	// cap is incomplete, and that read is not stored.)
	Coverage map[string]string
	// IaCPosture is what the IaC scan of the tree could evaluate.
	IaCPosture iacPosture
}

// UnmarshalJSON restores what the workflow encoding drops: the parser always
// sets a token's Permissions map, and JSON omits an empty one. storeDerivation
// refuses a derivation this does not restore exactly.
func (d *sourceDerivation) UnmarshalJSON(b []byte) error {
	type plain sourceDerivation
	if err := json.Unmarshal(b, (*plain)(d)); err != nil {
		return err
	}
	for i := range d.Workflows {
		for j := range d.Workflows[i].Tokens {
			if d.Workflows[i].Tokens[j].Permissions == nil {
				d.Workflows[i].Tokens[j].Permissions = map[string]string{}
			}
		}
	}
	return nil
}

// derivationCache is one Collect call's view of the store. The zero value
// stores and loads nothing.
type derivationCache struct {
	store       DerivationStore
	connectorID string
	// heads is the tree SHA each repository's default branch points at, as
	// collectRepoHeads read it this sweep; a repository not read is absent.
	heads map[string]string
}

func (d derivationCache) enabled() bool { return d.store != nil && d.connectorID != "" }

// load fills out from the stored derivation of exactly this tree, default
// branch and derivationVersion. It reports false, leaving the caller to read
// the repository, when there is no such entry or it cannot be loaded.
func (d derivationCache) load(ctx context.Context, r repo, kind, treeSHA string, maxAge time.Duration, out any) bool {
	if !d.enabled() || treeSHA == "" {
		return false
	}
	if ctx.Err() != nil {
		return false // the sweep is over: nothing is read, in full or otherwise
	}
	e, found, err := d.store.Get(ctx, d.connectorID, r.FullName, kind)
	if err != nil {
		if ctx.Err() == nil {
			log.FromContext(ctx).Warn().Err(err).Str("repo", r.FullName).Str("kind", kind).
				Msg("github: stored derivation unreadable — reading the repository in full")
		}
		return false
	}
	if !found || e.TreeSHA != treeSHA || e.DefaultBranch != r.DefaultBranch || e.Version != derivationVersion {
		return false
	}
	if maxAge > 0 && time.Since(e.StoredAt) > maxAge {
		return false
	}
	if err := json.Unmarshal(e.Payload, out); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("repo", r.FullName).Str("kind", kind).
			Msg("github: stored derivation undecodable — reading the repository in full")
		return false
	}
	return true
}

// departed returns the repositories that were in an earlier complete listing
// of this connector and are not in this one, which the caller has established
// is complete too. The store forgets their derivations in the same call. With
// no store, or a store that fails, nothing is known to have left.
func (d derivationCache) departed(ctx context.Context, repos []repo) []string {
	if !d.enabled() {
		return nil
	}
	listed := make([]string, 0, len(repos))
	inListing := make(map[string]bool, len(repos))
	for _, r := range repos {
		listed = append(listed, r.FullName)
		inListing[r.FullName] = true
	}
	gone, err := d.store.ReconcileListing(ctx, d.connectorID, listed, time.Now().Add(-departedRetention))
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("github: departed repositories unknown — their declared rows are kept")
		return nil
	}
	out := gone[:0:0]
	for _, name := range gone {
		if !inListing[name] {
			out = append(out, name)
		}
	}
	return out
}

// storeDerivation stores v as the derivation of treeSHA, unless v does not
// decode back to itself: JSON rewrites invalid UTF-8, and a stored row must be
// exactly the row a fresh read returns. Best-effort: a failure only means the
// next sync reads this repository again.
func storeDerivation[T any](ctx context.Context, d derivationCache, r repo, kind, treeSHA string, v T) {
	if !d.enabled() || treeSHA == "" {
		return
	}
	logger := log.FromContext(ctx).With().Str("repo", r.FullName).Str("kind", kind).Logger()
	payload, err := json.Marshal(v)
	if err != nil {
		logger.Warn().Err(err).Msg("github: derivation not encodable — repository will be read in full every sync")
		return
	}
	var decoded T
	if err := json.Unmarshal(payload, &decoded); err != nil || !reflect.DeepEqual(v, decoded) {
		logger.Warn().Msg("github: derivation does not survive encoding — repository will be read in full every sync")
		return
	}
	if len(payload) > derivationMaxBytes {
		logger.Warn().Int("bytes", len(payload)).Msg("github: derivation too large to store — repository will be read in full every sync")
		return
	}
	err = d.store.Put(ctx, repocache.Entry{
		ConnectorID: d.connectorID, Repo: r.FullName, Kind: kind,
		TreeSHA: treeSHA, DefaultBranch: r.DefaultBranch, Version: derivationVersion, Payload: payload,
	})
	if err != nil {
		logger.Warn().Err(err).Msg("github: storing derivation failed — repository will be read in full next sync")
	}
}

// withoutObservationTimes returns d with every row's observation timestamps
// cleared. They are stamped again whenever the rows are emitted.
func withoutObservationTimes(d sourceDerivation) sourceDerivation {
	d.Assets = append([]asset.Asset(nil), d.Assets...)
	for i := range d.Assets {
		d.Assets[i].DiscoveredAt, d.Assets[i].LastSeen = time.Time{}, time.Time{}
	}
	d.Findings = append([]finding.Finding(nil), d.Findings...)
	for i := range d.Findings {
		d.Findings[i].DetectedAt = time.Time{}
	}
	return d
}

// sbomSettled reports whether the repository's last push is old enough for
// its SBOM to be stored. An absent or unparseable pushed_at is not settled.
func sbomSettled(r repo, now time.Time) bool {
	pushed, err := time.Parse(time.RFC3339, r.PushedAt)
	return err == nil && now.Sub(pushed) >= sbomSettleWindow
}

// sbomMaxAgeFor spreads the re-read of stored SBOMs over the day after
// sbomMaxAge, by repository name, so a connector's SBOMs do not all expire in
// the same sync.
func sbomMaxAgeFor(r repo) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(r.FullName))
	return sbomMaxAge + time.Duration(h.Sum32()%uint32(sbomMaxAge/time.Minute))*time.Minute
}
