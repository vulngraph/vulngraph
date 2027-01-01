package enrich

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// WithPeerScoring wires the three sources that need current finding identities.
// Reach is optional topology evidence; open finding evidence has one authority
// regardless of graph availability. The sources reuse the same peer evidence for a resource throughout the batch.
func WithPeerScoring(repo *SignalCHRepo, reach ReachProvider) Option {
	return func(s *Service) {
		s.readPeers = repo.openPeers
		s.workflowPeers = repo.openPeers
		s.peerReach = reach
	}
}

func (s *Service) scoringSources(ctx context.Context, rows []finding.Finding) []Source {
	if s.readPeers == nil {
		return s.sources
	}
	return s.sourcesWithPeers(s.loadPeers(ctx, rows))
}

func (s *Service) loadPeers(ctx context.Context, rows []finding.Finding) peerSnapshot {
	resources := make([]string, 0, len(rows))
	for _, f := range rows {
		if f.ResourceID != "" {
			resources = append(resources, f.ResourceID)
		}
	}
	slices.Sort(resources)
	resources = slices.Compact(resources)
	peers := s.peerSnapshot(ctx, resources)
	for _, id := range resources {
		pageKeep(ctx, s.safety, "workflow_peer", id, peerSnapshot{resources: map[string]*peerWitnesses{id: peers.resources[id]}, err: peers.err})
	}
	return peers
}

func (s *Service) peerSnapshot(ctx context.Context, resources []string) peerSnapshot {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	peers, err := s.readPeers(ctx, resources)
	return peerSnapshot{resources: peers, err: err}
}

func (s *Service) sourcesWithPeers(evidence peerSnapshot) []Source {
	return append(slices.Clone(s.sources), ThreatFloor{Findings: evidence},
		AttackPaths{Findings: evidence}, ToxicCombo{Findings: evidence, Reach: s.peerReach})
}

// BatchScorer evaluates the findings for which its evidence was prepared.
type BatchScorer interface {
	Enrich(context.Context, finding.Finding) (Score, error)
	EnrichBatch(context.Context, []finding.Finding) ([]Score, error)
}

// PreparePeerScoring returns the peer inputs for the cache gate and a scorer
// bound to the same evidence. Use the scorer only for rows from this batch.
func (s *Service) PreparePeerScoring(ctx context.Context, rows []finding.Finding) (BatchScorer, map[string]string) {
	if s.readPeers == nil {
		return s, nil
	}
	page := withPageMemo(ctx)
	peers := s.loadPeers(page, rows)
	s.preloadWorkflowRisk(page, rows)
	prepared := *s
	prepared.preparedWorkflow = make(map[string]workflowEvidence)
	for _, f := range rows {
		if workflowRiskCheck(f.CheckID) || f.CheckID == "aws-iam-github-oidc-unscoped-subject" || f.CheckID == "aws-iam-github-oidc-wildcard-repo" {
			ev, ok := pageCached[workflowEvidence](page, s.safety, "workflow_risk", f.ResourceID)
			if !ok {
				ev.incomplete = true
			}
			prepared.preparedWorkflow[f.ResourceID] = ev
		}
	}
	prepared.sources = s.sourcesWithPeers(peers)
	prepared.readPeers = nil
	inputs := make(map[string]string, len(rows))
	for _, f := range rows {
		if f.ResourceID != "" {
			inputs[f.ID] = peers.input(f) + s.workflowFingerprint(page, f)
		}
	}
	return &prepared, inputs
}

// PeerInputsForChecks reads each resource once per drift page even when its
// findings span several cache batches. Keep at most one bounded group's
// witnesses, and return only the per-finding fingerprint material.
func (s *Service) PeerInputsForChecks(ctx context.Context, rows []finding.EnrichmentCheck) map[string]string {
	if s == nil || s.readPeers == nil {
		return nil
	}
	byResource := make(map[string][]int)
	for i, row := range rows {
		if row.ResourceID != "" {
			byResource[row.ResourceID] = append(byResource[row.ResourceID], i)
		}
	}
	inputs := make(map[string]string, len(rows))
	for resources := range slices.Chunk(slices.Sorted(maps.Keys(byResource)), finding.EnrichmentCheckLimit) {
		if ctx.Err() != nil {
			break // caller checks cancellation before publishing the page
		}
		peers := s.peerSnapshot(ctx, resources)
		page := withPageMemo(ctx)
		var chunk []finding.Finding
		for _, resource := range resources {
			pageKeep(page, s.safety, "workflow_peer", resource, peerSnapshot{resources: map[string]*peerWitnesses{resource: peers.resources[resource]}, err: peers.err})
			for _, i := range byResource[resource] {
				row := rows[i]
				if workflowEvidenceCheck(row.CheckID) {
					chunk = append(chunk, finding.Finding{ID: row.ID, ResourceID: resource, CheckID: row.CheckID, Source: row.Source, Type: row.Type})
					break
				}
			}
		}
		s.preloadWorkflowRisk(page, chunk)
		for _, resource := range resources {
			for _, i := range byResource[resource] {
				row := rows[i]
				f := finding.Finding{ID: row.ID, ResourceID: resource, Source: row.Source, Type: row.Type, CheckID: row.CheckID, Severity: row.Severity}
				inputs[f.ID] = peers.input(f) + s.workflowFingerprint(page, f)
			}
		}
	}
	return inputs
}

type peerSnapshot struct {
	resources map[string]*peerWitnesses
	err       error
}

func (s peerSnapshot) Peers(_ context.Context, id string) ([]finding.Finding, error) {
	if s.err != nil || s.resources[id] == nil {
		return nil, s.err
	}
	return s.resources[id].rows, nil
}

// Hash the scorer's predicates, not the sampled witness IDs: at saturation a
// different row order can select different witnesses with identical meaning.
func (s peerSnapshot) input(f finding.Finding) string {
	if s.err != nil {
		// The sources report the read failure as unmeasured, which gives this
		// cache entry the shorter retry interval. Recovery changes this key.
		return "unmeasured"
	}
	w := s.resources[f.ResourceID]
	if w == nil {
		return "0/false/false/false"
	}
	corroborated := isThreatFinding(f) && isDNSObservationFamily(f.CheckID) && hasCorroboratingThreat(f, w.rows)
	return fmt.Sprintf("%d/%t/%t/%t", otherTechniques(f.ID, w.rows), len(w.techniques) != 0, w.exposure, corroborated)
}

type peerContribution struct {
	resource, technique string
	exposure, threat    bool
}

func contributionOf(f finding.Finding) peerContribution {
	if f.ResourceID == "" {
		return peerContribution{}
	}
	c := peerContribution{}
	if f.Type == "ciem_privesc" {
		c.technique = techniqueKey(f)
	} else {
		c.exposure = isExposure(f)
	}
	c.threat = isThreatFinding(f) && threatFloor(f) > 0
	if c.technique != "" || c.exposure || c.threat {
		c.resource = f.ResourceID
	}
	return c
}

// ChangedPeerResources names the resources on which this finding gained,
// lost or changed a scoring contribution. An empty finding means absent.
func ChangedPeerResources(before, after finding.Finding) (string, string) {
	old, next := contributionOf(before), contributionOf(after)
	if old == next {
		return "", ""
	}
	return old.resource, next.resource
}

// Four other techniques saturate AttackPaths. Keep five to allow exclusion of
// the subject, and two distinct witnesses per technique so a duplicate check
// still counts after excluding self. Two independently floored threats suffice
// for the same reason: a DNS observation cannot itself earn an independent floor.
type peerWitnesses struct {
	techniques map[string]int
	threats    int
	exposure   bool
	rows       []finding.Finding
}

func (w *peerWitnesses) add(f finding.Finding) {
	keep := false
	c := contributionOf(f)
	if key := c.technique; key != "" {
		if w.techniques == nil {
			w.techniques = make(map[string]int)
		}
		n := w.techniques[key]
		if (n > 0 || len(w.techniques) < 5) && n < 2 {
			w.techniques[key]++
			keep = true
		}
	} else if !w.exposure && c.exposure {
		w.exposure = true
		keep = true
	}
	if w.threats < 2 && c.threat {
		w.threats++
		keep = true
	}
	if keep {
		w.rows = append(w.rows, f)
	}
}

// Discover candidate identities by resource and evidence type first. Resolve
// their latest global version before checking membership, eligibility and
// closure. Old versions on this host must never resurrect moved or closed peers.
const openPeersSQL = `WITH (t,s) -> (t IN ('ciem_privesc','threat') OR (s='cspm' AND t='exposure')
 OR s IN ('aws_guardduty','gcp_scc')) AS relevant
SELECT id, v.1, v.2, v.3, v.4, v.5, v.7 FROM (
 SELECT id, argMax(tuple(resource_id,type,check_id,source,severity,resolved_at,if(check_id='gcp-gke-public-endpoint',tags['` + finding.GKEOpenEndpointKey + `'],'')), synced_at) AS v
 FROM findings
 WHERE ` + finding.NotAlertOnlyCond + ` AND id IN (SELECT id FROM findings WHERE resource_id IN (%s)
   AND relevant(type,source) AND ` + finding.NotAlertOnlyCond + `)
 GROUP BY id)
 WHERE v.1 IN (%s) AND toYear(v.6)<=2000
 AND relevant(v.2,v.4)`

func (r *SignalCHRepo) openPeers(ctx context.Context, resources []string) (map[string]*peerWitnesses, error) {
	out := make(map[string]*peerWitnesses, len(resources))
	batches, err := dbutil.CHStringBatches(resources)
	if err != nil {
		return nil, err
	}
	for _, batch := range batches {
		keys, args := dbutil.CHIn(batch)
		query := fmt.Sprintf(openPeersSQL, keys, keys)
		err := r.ch.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				var f finding.Finding
				var severity, verified string
				if err := rows.Scan(&f.ID, &f.ResourceID, &f.Type, &f.CheckID, &f.Source, &severity, &verified); err != nil {
					return err
				}
				if verified == "true" {
					f.Metadata = map[string]string{finding.GKEOpenEndpointKey: verified}
				}
				f.Severity = finding.Severity(severity)
				w := out[f.ResourceID]
				if w == nil {
					w = &peerWitnesses{}
					out[f.ResourceID] = w
				}
				w.add(f)
			}
			return rows.Err()
		}, query, append(args, args...)...)
		if err != nil {
			return nil, fmt.Errorf("read open scoring peers: %w", err)
		}
	}
	return out, nil
}
