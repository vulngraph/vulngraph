package correctness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// FindingContextReader is the finding page's read. *findingctx.Service
// implements it.
type FindingContextReader interface {
	Context(ctx context.Context, id string) (findingctx.FindingContext, error)
}

// AssetReader is the asset reads the probes use. *asset.Service implements it.
type AssetReader interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
	ExposureAssess(ctx context.Context, a asset.Asset) (string, asset.ExposureUnknown, error)
	BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
	EdgesOut(ctx context.Context, srcID, edgeType string) ([]asset.Edge, error)
	CorrelationCurrent(ctx context.Context) (bool, error)
}

// BeliefReader reads a finding's belief. *belief.Service implements it.
type BeliefReader interface {
	Get(ctx context.Context, findingID string) (belief.Belief, error)
}

// Sources are the instance's own read services the probes run against. A nil
// source makes its probes read unknown.
type Sources struct {
	Findings FindingContextReader
	Assets   AssetReader
	Beliefs  BeliefReader
	// Connectors proves an edge's absence was observed; nil makes every
	// absence unknown.
	Connectors ConnectorReader
}

// ConnectorReader is the connector sync records edge absence is judged on.
// *connector.Service implements it.
type ConnectorReader interface {
	List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
	AccountsByConnector(ctx context.Context) (map[string]string, error)
}

// errUnwired: this process has no read service for the probe.
var errUnwired = errors.New("this process has no read service for the probe")

// readDetail says why a probe could not read, without the read's own error
// text, which stays in the log.
func readDetail(err error) string {
	switch {
	case errors.Is(err, errEdgeAbsenceUnobserved):
		return "the probe could not read: " + errEdgeAbsenceUnobserved.Error()
	case errors.Is(err, errUnwired):
		return "the probe could not read: " + errUnwired.Error()
	case errors.Is(err, asset.ErrNotFound), errors.Is(err, finding.ErrNotFound):
		return "the probe could not read: the subject was not found"
	case errors.Is(err, context.DeadlineExceeded):
		return "the probe could not read: it timed out"
	}
	return "the probe could not read the subject"
}

// probe is one entry of the allowlist: the subject kind it reads, the fields
// it answers (nil: any dotted path into its document), and the read. Adding a
// probe is adding one entry to probes.
type probe struct {
	subject string
	fields  []string
	about   string
	read    func(ctx context.Context, src Sources, subjectID string) (map[string]any, error)
	// checkSubject, when set, refuses a subject id at pin time.
	checkSubject func(subjectID string) error
}

var probes = map[string]probe{
	"finding_context": {
		subject: SubjectFinding,
		about:   "any field path into the finding context, in the shape of GET /api/findings/{id} (for example exposure.internet_facing or blast.blast_radius)",
		read:    readFindingContext,
	},
	"finding_dependents": {
		subject: SubjectFinding,
		fields:  []string{"dependents", "dependents_known", "dependents_lower_bound"},
		about:   "what depends on the finding's resource (the finding context's impact)",
		read:    readFindingDependents,
	},
	"asset_exposure_tier": {
		subject: SubjectAsset,
		fields:  []string{"exposure_tier"},
		about:   "the asset's internet exposure tier; the tier unknown is observed as unknown",
		read:    readExposureTier,
	},
	"asset_blast_radius": {
		subject: SubjectAsset,
		fields:  []string{"blast_radius", "blast_radius_known", "blast_radius_lower_bound", "blast_radius_truncated"},
		about:   "the asset's blast radius at its seed's depth; an unmeasured radius is unknown, never 0",
		read:    readBlastRadius,
	},
	"belief_claim": {
		subject: SubjectFinding,
		fields:  []string{"present", "claim", "severity", "status", "confidence", "provenance"},
		about:   "the finding's belief (true-severity verdict); present false when it has none",
		read:    readBelief,
	},
	"asset_present": {
		subject: SubjectAsset,
		fields:  []string{"present"},
		about:   "whether the asset is in the live inventory (false once it is deleted)",
		read:    readAssetPresent,
	},
	"edge_present": {
		subject: SubjectEdge,
		fields:  []string{"present"},
		about: "whether a fresh edge of the type runs between the two assets; subject_id is <src_id>|<edge_type>|<dst_id>, " +
			"the edge type one the graph schema registers; false only when each endpoint maps to exactly one connector (today an AWS account) " +
			"whose latest sync completed in full within the edge freshness window and a full correlation sweep is current, else unknown",
		read:         readEdgePresent,
		checkSubject: checkEdgeType,
	},
}

// ProbeInfo describes one probe for callers choosing one.
type ProbeInfo struct {
	Name    string
	Subject string
	Fields  []string // nil: any field path
	About   string
}

// Probes lists the allowlist, by name.
func Probes() []ProbeInfo {
	out := make([]ProbeInfo, 0, len(probes))
	for name, p := range probes {
		out = append(out, ProbeInfo{Name: name, Subject: p.subject, Fields: slices.Clone(p.fields), About: p.about})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// checkProbe resolves a probe and field.
func checkProbe(name, field string) (probe, string, error) {
	p, ok := probes[strings.TrimSpace(name)]
	if !ok {
		names := make([]string, 0, len(probes))
		for n := range probes {
			names = append(names, n)
		}
		sort.Strings(names)
		return probe{}, "", fmt.Errorf("%w: probe must be one of %s", ErrInvalid, strings.Join(names, ", "))
	}
	field = strings.TrimSpace(field)
	switch {
	case field == "" || len(field) > MaxFieldBytes || strings.IndexFunc(field, isHidden) >= 0:
		return probe{}, "", fmt.Errorf("%w: field is required, at most %d bytes", ErrInvalid, MaxFieldBytes)
	case p.fields != nil && !slices.Contains(p.fields, field):
		return probe{}, "", fmt.Errorf("%w: %s answers the fields %s", ErrInvalid, name, strings.Join(p.fields, ", "))
	case slices.Contains(strings.Split(field, "."), ""):
		return probe{}, "", fmt.Errorf("%w: field is a dotted path with no empty part", ErrInvalid)
	}
	return p, field, nil
}

// observe runs a probe and reads one field. err is the read's failure.
func observe(ctx context.Context, src Sources, c TruthCase) (Observation, error) {
	p, ok := probes[c.Probe]
	if !ok {
		return Observation{}, fmt.Errorf("probe %q is no longer in the allowlist", c.Probe)
	}
	doc, err := p.read(ctx, src, c.SubjectID)
	if err != nil {
		return Observation{}, err
	}
	return Lookup(doc, c.Field), nil
}

func findingDoc(ctx context.Context, src Sources, id string) (map[string]any, error) {
	if src.Findings == nil {
		return nil, errUnwired
	}
	fc, err := src.Findings.Context(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("finding context: %w", err)
	}
	b, err := json.Marshal(findingctx.ToResponse(fc))
	if err != nil {
		return nil, fmt.Errorf("finding context: encode: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("finding context: decode: %w", err)
	}
	return doc, nil
}

func readFindingContext(ctx context.Context, src Sources, id string) (map[string]any, error) {
	return findingDoc(ctx, src, id)
}

func readFindingDependents(ctx context.Context, src Sources, id string) (map[string]any, error) {
	doc, err := findingDoc(ctx, src, id)
	if err != nil {
		return nil, err
	}
	impact, ok := doc["impact"].(map[string]any)
	if !ok {
		return nil, errors.New("finding context has no impact section")
	}
	return impact, nil
}

func readExposureTier(ctx context.Context, src Sources, id string) (map[string]any, error) {
	if src.Assets == nil {
		return nil, errUnwired
	}
	a, err := src.Assets.GetInventory(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("asset: %w", err)
	}
	tier, _, err := src.Assets.ExposureAssess(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("exposure tier: %w", err)
	}
	if tier == "" || tier == asset.ExposureTierUnknown {
		return map[string]any{"exposure_tier": nil}, nil
	}
	return map[string]any{"exposure_tier": tier}, nil
}

func readBlastRadius(ctx context.Context, src Sources, id string) (map[string]any, error) {
	if src.Assets == nil {
		return nil, errUnwired
	}
	br, err := src.Assets.BlastRadius(ctx, id, graphschema.BlastDepthBySeed)
	if asset.BlastUnmeasuredReason(err) != "" {
		return map[string]any{"blast_radius_known": false}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("blast radius: %w", err)
	}
	return map[string]any{
		"blast_radius_known": true, "blast_radius": float64(br.ReachableCount()),
		"blast_radius_lower_bound": br.LowerBound != "", "blast_radius_truncated": br.Truncated,
	}, nil
}

func readBelief(ctx context.Context, src Sources, id string) (map[string]any, error) {
	if src.Beliefs == nil {
		return nil, errUnwired
	}
	b, err := src.Beliefs.Get(ctx, id)
	if errors.Is(err, belief.ErrNotFound) {
		return map[string]any{"present": false}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("belief: %w", err)
	}
	return map[string]any{
		"present": true, "claim": b.Claim, "severity": string(b.Severity), "status": b.Status,
		"confidence": b.Confidence, "provenance": b.Provenance,
	}, nil
}

func readAssetPresent(ctx context.Context, src Sources, id string) (map[string]any, error) {
	if src.Assets == nil {
		return nil, errUnwired
	}
	_, err := src.Assets.GetInventory(ctx, id)
	if errors.Is(err, asset.ErrNotFound) {
		return map[string]any{"present": false}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("asset: %w", err)
	}
	return map[string]any{"present": true}, nil
}

func readEdgePresent(ctx context.Context, src Sources, id string) (map[string]any, error) {
	if src.Assets == nil {
		return nil, errUnwired
	}
	from, edgeType, to, ok := SplitEdge(id)
	if !ok {
		return nil, errors.New("the edge subject is not <src_id>|<edge_type>|<dst_id>")
	}
	edges, err := src.Assets.EdgesOut(ctx, from, edgeType)
	if err != nil {
		return nil, fmt.Errorf("edges: %w", err)
	}
	for _, e := range edges {
		if e.DstID == to {
			return map[string]any{"present": true}, nil
		}
	}
	// Not found is an observed absence only when the latest sync of each
	// endpoint's connector completed without being partial, within the edge
	// freshness window, and a full sweep stands behind the edges. An asset's
	// last_seen proves nothing here: a collector stamps it even when that
	// sweep's edge read failed.
	for _, end := range []string{from, to} {
		a, err := src.Assets.GetInventory(ctx, end)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errEdgeAbsenceUnobserved, end, err)
		}
		if err := completeSyncOf(ctx, src.Connectors, a); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errEdgeAbsenceUnobserved, end, err)
		}
	}
	current, err := src.Assets.CorrelationCurrent(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: sweep: %w", errEdgeAbsenceUnobserved, err)
	}
	if !current {
		return nil, errEdgeAbsenceUnobserved
	}
	return map[string]any{"present": false}, nil
}

// errEdgeAbsenceUnobserved: the edge was not found, but nothing vouches that it
// would have been. An endpoint is out of inventory, maps to no single
// connector, or that connector's latest sync was partial, failed or older than
// the edge freshness window (its edges age out of every reader through
// EdgeFreshnessCond), or no full correlation sweep is current.
var errEdgeAbsenceUnobserved = errors.New("the edge's absence is not observed: an endpoint maps to no connector whose latest sync completed in full, or no correlation sweep is current")

// completeSyncOf proves that the latest sync of the one connector that reads
// a's account completed without being partial, within the edge freshness
// window. Only an AWS asset maps to a connector, by its account (the
// connector's configured account); any other provider, an account no
// enabled connector reads, and an account two read are not proof.
func completeSyncOf(ctx context.Context, conns ConnectorReader, a asset.Asset) error {
	if conns == nil {
		return errUnwired
	}
	if a.Provider != asset.ProviderAWS || a.AccountID == "" {
		return fmt.Errorf("a %s asset maps to no connector", a.Provider)
	}
	byConnector, err := conns.AccountsByConnector(ctx)
	if err != nil {
		return fmt.Errorf("connector accounts: %w", err)
	}
	var ids []string
	for id, account := range byConnector {
		if account == a.AccountID {
			ids = append(ids, id)
		}
	}
	if len(ids) != 1 {
		return fmt.Errorf("account %s is read by %d enabled connectors, not exactly one", a.AccountID, len(ids))
	}
	list, err := conns.List(ctx, true)
	if err != nil {
		return fmt.Errorf("connectors: %w", err)
	}
	for _, c := range list {
		if c.ID == ids[0] {
			return SyncCompleteWithin(c, time.Now(), graphschema.EdgeFreshnessWindow)
		}
	}
	return fmt.Errorf("connector %s is not listed", ids[0])
}

// SyncCompleteWithin says whether c's latest sync completed in full: it
// succeeded (status ok, no note), was not partial (PartialStreak 0, reset
// only by a non-partial completion), and succeeded within window.
func SyncCompleteWithin(c connector.Connector, now time.Time, window time.Duration) error {
	switch {
	case !c.Enabled:
		return errors.New("its connector is disabled")
	case c.SyncStatus != connector.SyncOK || c.SyncError != "":
		return fmt.Errorf("its connector's latest sync is %s, not complete", c.SyncStatus)
	case c.PartialStreak > 0:
		return errors.New("its connector's latest sync was partial")
	case c.LastSuccessAt == nil || now.Sub(*c.LastSuccessAt) > window:
		return errors.New("its connector has not completed a sync within the edge freshness window")
	case c.LastSyncedAt != nil && c.LastSyncedAt.After(*c.LastSuccessAt):
		return errors.New("its connector's latest attempt came after its last success")
	}
	return nil
}

// checkEdgeType refuses an edge subject whose type the graph schema does not
// register: no reader returns such an edge, so its absence would always pass.
func checkEdgeType(id string) error {
	_, edgeType, _, ok := SplitEdge(id)
	if !ok {
		return fmt.Errorf("%w: an edge's subject_id is <src_id>|<edge_type>|<dst_id>", ErrInvalid)
	}
	for _, e := range graphschema.EdgeTypes {
		if e.Type == edgeType {
			return nil
		}
	}
	return fmt.Errorf("%w: edge type %q is not in the graph schema", ErrInvalid, edgeType)
}
