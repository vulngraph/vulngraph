package diskscan

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// ContentSet is what a disk scan found in one volume's files: the latest per
// (asset, volume), stored with the snapshot it was read from. Hits carry rules,
// paths, lines and fingerprints, never a value. Complete is false when a bound
// stopped the walk (Reason says which), so an empty Hits list is "none found"
// only when Complete is true.
type ContentSet struct {
	AssetID    string
	VolumeRef  string
	RunID      string
	SnapshotID string
	Hits       []contentscan.Hit
	Complete   bool
	Reason     string
	Files      int
	// Packages are the language packages the same walk read; PackageGap is why
	// some were not ("" when none were missed).
	Packages   []pkginventory.InstalledPackage
	PackageGap string
	ObservedAt time.Time
}

// contentStore is the optional repo capability behind RecordContents.
type contentStore interface {
	PutContents(ctx context.Context, set ContentSet) error
	ListContents(ctx context.Context, assetIDs []string) ([]ContentSet, error)
}

// RecordContents stores a volume's content-scan result. An incomplete walk is
// stored as incomplete, so a reader can never take it for a clean disk.
func (s *Service) RecordContents(ctx context.Context, set ContentSet) error {
	if set.AssetID == "" || set.VolumeRef == "" || set.RunID == "" || set.SnapshotID == "" {
		return fmt.Errorf("RecordContents: asset, volume, run and snapshot are required: %w", ErrInvalid)
	}
	if !set.Complete && set.Reason == "" {
		return fmt.Errorf("RecordContents: an incomplete walk needs a reason: %w", ErrInvalid)
	}
	store, ok := s.repo.(contentStore)
	if !ok {
		return fmt.Errorf("RecordContents: repository stores no contents: %w", ErrInvalid)
	}
	if set.ObservedAt.IsZero() {
		set.ObservedAt = s.utcNow()
	}
	if err := store.PutContents(ctx, set); err != nil {
		return fmt.Errorf("RecordContents: %w", err)
	}
	return nil
}

// Contents returns the stored content-scan results of the assets' volumes.
func (s *Service) Contents(ctx context.Context, assetIDs []string) ([]ContentSet, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	store, ok := s.repo.(contentStore)
	if !ok {
		return nil, fmt.Errorf("Contents: repository stores no contents: %w", ErrInvalid)
	}
	sets, err := store.ListContents(ctx, assetIDs)
	if err != nil {
		return nil, fmt.Errorf("Contents: %w", err)
	}
	return sets, nil
}

func (r *PGRepo) PutContents(ctx context.Context, set ContentSet) error {
	hits := set.Hits
	if hits == nil {
		hits = []contentscan.Hit{}
	}
	raw, err := json.Marshal(hits)
	if err != nil {
		return fmt.Errorf("PutContents: marshal: %w", err)
	}
	pkgs := set.Packages
	if pkgs == nil {
		pkgs = []pkginventory.InstalledPackage{}
	}
	pkgRaw, err := json.Marshal(pkgs)
	if err != nil {
		return fmt.Errorf("PutContents: marshal packages: %w", err)
	}
	err = r.q.UpsertDiskScanContents(ctx, sqlcgen.UpsertDiskScanContentsParams{
		AssetID: set.AssetID, VolumeRef: set.VolumeRef, RunID: set.RunID, SnapshotID: set.SnapshotID,
		Hits: raw, Complete: set.Complete, Reason: set.Reason, Files: int32(set.Files),
		Packages: pkgRaw, PackageGap: set.PackageGap, ObservedAt: set.ObservedAt,
	})
	if err != nil {
		return fmt.Errorf("PutContents: %w", err)
	}
	return nil
}

func (r *PGRepo) ListContents(ctx context.Context, assetIDs []string) ([]ContentSet, error) {
	rows, err := r.q.ListDiskScanContents(ctx, assetIDs)
	if err != nil {
		return nil, fmt.Errorf("ListContents: %w", err)
	}
	out := make([]ContentSet, 0, len(rows))
	for _, row := range rows {
		var hits []contentscan.Hit
		if err := json.Unmarshal(row.Hits, &hits); err != nil {
			return nil, fmt.Errorf("ListContents: %s: %w", row.AssetID, err)
		}
		var pkgs []pkginventory.InstalledPackage
		if err := json.Unmarshal(row.Packages, &pkgs); err != nil {
			return nil, fmt.Errorf("ListContents: %s: packages: %w", row.AssetID, err)
		}
		out = append(out, ContentSet{
			AssetID: row.AssetID, VolumeRef: row.VolumeRef, RunID: row.RunID, SnapshotID: row.SnapshotID,
			Hits: hits, Complete: row.Complete, Reason: row.Reason, Files: int(row.Files),
			Packages: pkgs, PackageGap: row.PackageGap, ObservedAt: row.ObservedAt,
		})
	}
	return out, nil
}
