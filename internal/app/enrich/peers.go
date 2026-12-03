package enrich

import (
	"context"
	"fmt"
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
		s.peerReach = reach
	}
}

func (s *Service) scoringSources(ctx context.Context, rows []finding.Finding) []Source {
	if s.readPeers == nil {
		return s.sources
	}
	resources := make([]string, 0, len(rows))
	for _, f := range rows {
		if f.ResourceID != "" {
			resources = append(resources, f.ResourceID)
		}
	}
	slices.Sort(resources)
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	peers, err := s.readPeers(ctx, slices.Compact(resources))
	evidence := peerSnapshot{resources: peers, err: err}
	return append(slices.Clone(s.sources), ThreatFloor{Findings: evidence},
		AttackPaths{Findings: evidence}, ToxicCombo{Findings: evidence, Reach: s.peerReach})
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
	if f.Type == "ciem_privesc" {
		key := f.CheckID
		if key == "" {
			key = "\x00id:" + f.ID
		}
		if w.techniques == nil {
			w.techniques = make(map[string]int)
		}
		n := w.techniques[key]
		if (n > 0 || len(w.techniques) < 5) && n < 2 {
			w.techniques[key]++
			keep = true
		}
	} else if !w.exposure && isExposure(f) {
		w.exposure = true
		keep = true
	}
	if w.threats < 2 && isThreatFinding(f) && threatFloor(f) > 0 {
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
const openPeersSQL = `WITH (t,c,s) -> (t IN ('ciem_privesc','exposure','threat')
 OR position(c,'public')>0 OR s IN ('aws_guardduty','gcp_scc')) AS relevant
SELECT id, v.1, v.2, v.3, v.4, v.5 FROM (
 SELECT id, argMax(tuple(resource_id,type,check_id,source,severity,resolved_at), synced_at) AS v
 FROM findings
 WHERE id IN (SELECT id FROM findings WHERE resource_id IN (%s)
   AND relevant(type,check_id,source))
 GROUP BY id)
 WHERE v.1 IN (%s) AND toYear(v.6)<=2000
 AND relevant(v.2,v.3,v.4)`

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
				var severity string
				if err := rows.Scan(&f.ID, &f.ResourceID, &f.Type, &f.CheckID, &f.Source, &severity); err != nil {
					return err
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
