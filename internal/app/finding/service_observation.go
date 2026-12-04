package finding

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
)

// The storage implementation can project observation dates without hydrating
// payloads. Repositories without that projection retain the full-read path.
type observationHistoryReader interface {
	FirstObservationsByIDs(context.Context, []string) (map[string]time.Time, error)
}

func (s *Service) firstObservationTimes(ctx context.Context, ids []string) (map[string]time.Time, error) {
	if reader, ok := s.repo.(observationHistoryReader); ok {
		return reader.FirstObservationsByIDs(ctx, ids)
	}
	existing, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	dates := make(map[string]time.Time, len(existing))
	for _, row := range existing {
		dates[row.ID] = earliest(row.FirstDetectedAt, row.DetectedAt)
	}
	return dates, nil
}

// StoredObservation is what a re-observation needs from a finding's stored
// latest version: when it was first seen, and the producer-written inputs the
// enrichment change-gate reads (EnrichmentCheck's columns).
type StoredObservation struct {
	Source, Type, ResourceID, CheckID string
	Severity                          Severity
	FirstSeen                         time.Time
	Resolved                          bool
	Metadata                          map[string]string
	// LastObserved is when the stored row was last stamped by an observation.
	// Zero means unknown, which is treated as due for a stamp.
	LastObserved time.Time
	// Region and ResourceType, with Metadata[ProvenanceConnectorKey], are what
	// the lifecycle reconciles read to decide whose listing may close a
	// finding. They are not enrichment inputs. See sameListing.
	Region, ResourceType string
}

// sameListing reports whether the stored row already names the listing and
// placement this observation carries. A provider finding is closed for its
// absence only by the listing its stored row names, in the region it names, so
// a finding now emitted by another connector, or in another region, must be
// rewritten even though nothing that scores it changed: left as it was, the
// former connector's next complete listing would close a finding that is
// still being reported.
func sameListing(stored StoredObservation, observed Finding) bool {
	return stored.Source == observed.Source && stored.Region == observed.Region && stored.ResourceType == observed.ResourceType &&
		stored.Metadata[ProvenanceConnectorKey] == observed.Metadata[ProvenanceConnectorKey]
}

// observationRestampAfter is how old a stored observation stamp may get before
// a re-observation that changed nothing is written anyway.
//
// A producer that re-observes a finding with the same inputs has nothing new
// to store except the stamp, and rewriting every row on every sync is most of
// what an unchanged sync of a large connector does. The stamp
// (last_observed_at) is read with coarse horizons only: the dark-source alert
// at 7 days, package and image departure at 30 days, the table TTL at 365.
// One day keeps every one of them true.
//
// What it costs: a change to a field that is neither an enrichment input nor
// part of sameListing (title, description, remediation, resource name, the
// producer's detected_at, other metadata) on an otherwise identical finding is
// stored with the next stamp. That is up to this long plus one observation
// interval after it was observed, since a re-observation just short of the
// limit is left out and the next one writes.
//
// A finding resolved by another writer between this call's read and its write
// used to be reopened by the unconditional write. It is now reopened by the
// next observation, which reads it as resolved.
const observationRestampAfter = 24 * time.Hour

// ObservedRef names one observed finding without its payload.
type ObservedRef struct{ ID, Source string }

// ObservedChanges is what one observation did to the stored findings. A
// finding re-observed with the same inputs is in neither list.
type ObservedChanges struct {
	// New findings had no stored version. They are unenriched, so the
	// never-enriched backfill also finds them.
	New []ObservedRef
	// Changed findings had a stored version that was resolved, or whose inputs
	// differ. They keep their previous score until re-enriched, so only a
	// drift check can find them again.
	Changed []ObservedRef
	// PeerResources are the distinct old and new locations of changed scoring evidence.
	PeerResources map[string]bool
}

// Append retains the changes from an additional committed observation chunk.
func (c *ObservedChanges) Append(other ObservedChanges) {
	c.New = append(c.New, other.New...)
	c.Changed = append(c.Changed, other.Changed...)
	if c.PeerResources == nil {
		c.PeerResources = other.PeerResources
	} else {
		maps.Copy(c.PeerResources, other.PeerResources)
	}
}

func (c *ObservedChanges) addPeerResource(id string) {
	if id == "" {
		return
	}
	if c.PeerResources == nil {
		c.PeerResources = make(map[string]bool)
	}
	c.PeerResources[id] = true
}

// ObservationDiff decides which re-observed findings changed. Unchanged
// compares the stored inputs with the observed finding; MetadataKeys are the
// metadata keys it reads, the only ones loaded from storage.
type ObservationDiff struct {
	MetadataKeys  []string
	Unchanged     func(stored, observed Finding) bool
	PeerResources func(storedOpen, observed Finding) (oldResource, newResource string)
}

type storedObservationReader interface {
	StoredObservationsByIDs(context.Context, []string, []string) (map[string]StoredObservation, error)
}

func (s *Service) storedObservations(ctx context.Context, ids, metadataKeys []string) (map[string]StoredObservation, error) {
	if reader, ok := s.repo.(storedObservationReader); ok {
		return reader.StoredObservationsByIDs(ctx, ids, metadataKeys)
	}
	existing, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	stored := make(map[string]StoredObservation, len(existing))
	for _, row := range existing {
		stored[row.ID] = StoredObservation{Source: row.Source, Type: row.Type, ResourceID: row.ResourceID, CheckID: row.CheckID,
			Severity: row.Severity, FirstSeen: earliest(row.FirstDetectedAt, row.DetectedAt), Resolved: row.Resolved(), Metadata: row.Metadata,
			LastObserved: row.LastObservedAt, Region: row.Region, ResourceType: row.ResourceType}
	}
	return stored, nil
}

// RecordObservedChanges is RecordObserved that also reports which findings
// the observation created or changed, from the stored versions it already
// reads to pin FirstDetectedAt. Stored versions are read in bounded batches
// and released; only identifiers are retained.
//
// A read failure writes nothing, as in RecordObserved. A comparison is never
// skipped: a finding whose stored inputs could not be compared is not
// reported unchanged, because the read failed the whole call.
//
// A finding re-observed unchanged, still open, under the same listing and
// placement (sameListing), and stamped within observationRestampAfter is not
// written: its stored row already says everything this observation would.
// Everything else is written in full.
func (s *Service) RecordObservedChanges(ctx context.Context, findings []Finding, diff ObservationDiff) (ObservedChanges, error) {
	if diff.Unchanged == nil {
		return ObservedChanges{}, fmt.Errorf("RecordObservedChanges: comparison required")
	}
	var changes ObservedChanges
	now := time.Now()
	current := make([]bool, len(findings))
	var skip int
	keys := diff.MetadataKeys
	if !slices.Contains(keys, ProvenanceConnectorKey) {
		keys = append(slices.Clone(keys), ProvenanceConnectorKey)
	}
	for start := 0; start < len(findings); start += observationHistoryBatchRows {
		chunk := findings[start:min(start+observationHistoryBatchRows, len(findings))]
		ids := make([]string, len(chunk))
		for i, f := range chunk {
			ids[i] = f.ID
		}
		stored, err := s.storedObservations(ctx, ids, keys)
		if err != nil {
			return ObservedChanges{}, fmt.Errorf("RecordObservedChanges: %w", err)
		}
		for i, f := range chunk {
			ref := ObservedRef{ID: f.ID, Source: f.Source}
			prev, ok := stored[f.ID]
			var before Finding
			if ok {
				before = Finding{ID: f.ID, Source: prev.Source, Type: prev.Type, Severity: prev.Severity,
					ResourceID: prev.ResourceID, CheckID: prev.CheckID, Metadata: prev.Metadata}
			}
			if diff.PeerResources != nil {
				open := before
				if prev.Resolved {
					open = Finding{}
				}
				old, next := diff.PeerResources(open, f)
				changes.addPeerResource(old)
				changes.addPeerResource(next)
			}
			if !ok {
				changes.New = append(changes.New, ref)
				continue
			}
			chunk[i].FirstDetectedAt = earliest(prev.FirstSeen, f.FirstDetectedAt, f.DetectedAt)
			if prev.Resolved || !diff.Unchanged(before, f) {
				changes.Changed = append(changes.Changed, ref)
				continue
			}
			if sameListing(prev, f) && !prev.LastObserved.IsZero() && now.Sub(prev.LastObserved) < observationRestampAfter {
				current[start+i] = true
				skip++
			}
		}
	}
	due := findings
	if skip > 0 {
		// Copied, not compacted in place: callers read the identifiers of the
		// slice they passed after this returns.
		due = make([]Finding, 0, len(findings)-skip)
		for i, f := range findings {
			if !current[i] {
				due = append(due, f)
			}
		}
	}
	if len(due) == 0 {
		return changes, nil
	}
	if err := s.writeObserved(ctx, due); err != nil {
		return ObservedChanges{}, fmt.Errorf("RecordObservedChanges: %w", err)
	}
	return changes, nil
}

type findingChangeRepo interface {
	RecordChanges(context.Context, string, []ObservedRef) error
	ChangesPage(context.Context, string, string, int) ([]ObservedRef, error)
}

// RecordFindingChanges stores a batch of changed findings for enrichment to
// page. The batch name is the caller's and must be unique per observation.
func (s *Service) RecordFindingChanges(ctx context.Context, batch string, refs []ObservedRef) error {
	r, ok := s.repo.(findingChangeRepo)
	if !ok {
		return fmt.Errorf("RecordFindingChanges: change batches unavailable")
	}
	return r.RecordChanges(ctx, batch, refs)
}

// RecordPeerChanges records the current open siblings on affected resources
// as one change batch without transferring their payloads to the worker.
func (s *Service) RecordPeerChanges(ctx context.Context, batch string, resources []string) error {
	r, ok := s.repo.(interface {
		RecordPeerChanges(context.Context, string, []string) error
	})
	if !ok {
		return fmt.Errorf("RecordPeerChanges: resource change batches unavailable")
	}
	return r.RecordPeerChanges(ctx, batch, resources)
}

// ChangedFindingsPage returns up to limit findings of a batch after a cursor,
// in id order. A short page is the end of the batch.
func (s *Service) ChangedFindingsPage(ctx context.Context, batch, after string, limit int) ([]ObservedRef, error) {
	r, ok := s.repo.(findingChangeRepo)
	if !ok {
		return nil, fmt.Errorf("ChangedFindingsPage: change batches unavailable")
	}
	return r.ChangesPage(ctx, batch, after, limit)
}
