package graphstore

// snapshot.go — fast graph startup via a serialised topology cache on the PVC.
//
// the graph engine's native OpenDatabase(path) requires mmap(MAP_SHARED), which some
// container runtimes' default seccomp profiles block. This file provides an alternative: after
// each full topology rebuild, write the asset+edge data to a gob+gzip file on
// the PVC via regular os.Open/os.Create (no mmap, so unaffected by the seccomp
// block). On startup, load from the snapshot instead of ClickHouse if the
// schema version matches.
//
// The snapshot does NOT replace ClickHouse as the source of truth — it is a
// disposable cache. Delete it and the next correlate sweep rebuilds from CH.
// A SnapshotMirror (repo_snapshot_s3.go) copies it off the task, so a
// replacement task without the PVC still warm-starts.

import (
	"compress/gzip"
	"context"
	"encoding/gob"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// GraphSnapshot is the on-disk representation of a topology snapshot.
// Only topology (assets + edges) is stored — signals are re-queried from CH
// on load because they change frequently and are cheap to read.
type GraphSnapshot struct {
	SchemaVersion string
	// TopoDigest is the Topo half of the load digest the writing sync computed
	// over exactly these assets/edges. Persisting it lets a worker restart seed
	// the no-op-rebuild gate from disk instead of starting cold every time.
	// LoadFromSnapshot re-verifies it against a fresh recompute before seeding
	// the gate, so a digest-algorithm change between binaries can only fail open
	// into a rebuild. Zero means "no baseline" (old snapshot, or the writer's
	// digest failed).
	TopoDigest uint64
	BuiltAt    time.Time
	Assets     []asset.Asset
	Edges      []asset.Edge
	// ReachComplete records whether the writing build fetched every
	// attacker-movement edge type and all assets untruncated; a replay must degrade
	// internet_hops to ReachUnknown exactly like the original build did.
	ReachComplete bool
	// TargetGates are the writing build's blast target gates, computed over
	// its load before filterEngineAssets dropped the target groups the
	// assets above no longer hold (asset.TargetGates).
	TargetGates map[string]asset.TargetGate
	// ExposureView is the writing build's asset.EdgeSyncResult.ExposureView, so
	// a replay reads the same assets as not yet correlated. Zero (an older
	// snapshot) holds no asset: every node the walk does not reach is unknown
	// until the next sync rebuilds.
	ExposureView time.Time
	// ExposureSweptAt is the writing build's asset.EdgeSyncResult.ExposureSweptAt,
	// so a replay serves "not reached" only while that sweep is fresh. Zero (an
	// older snapshot) vouches for nothing.
	ExposureSweptAt time.Time
	// EdgeFetchComplete is the writing build's asset.EdgeSyncResult.FetchComplete.
	// Not implied by publication: a cold pod can publish a partial fetch.
	EdgeFetchComplete bool
	// AssetFetchComplete is the writing build's !asset.AssetSyncResult.Truncated, for
	// the same reason.
	AssetFetchComplete bool
}

// snapshotMaxAge is the oldest snapshot LoadFromSnapshot will warm-start from.
// Older than this, a cold ClickHouse rebuild is preferred over serving a stale
// topology that LastBuiltAt would (correctly) report as days old.
const snapshotMaxAge = 24 * time.Hour

// Where a warm start's snapshot came from, logged as snapshot_source. The
// worker logs "rebuild" for a cold start from ClickHouse.
const (
	snapshotSourceS3    = "s3"
	snapshotSourceLocal = "local"
)

// SnapshotMirror keeps the snapshot file somewhere a replacement task can read
// it (S3, GRAPH_SNAPSHOT_S3_BUCKET). The local file stays the working copy: a
// build writes it and then publishes it, and a boot restores it before
// LoadFromSnapshot reads it, so every acceptance check applies to a restored
// file exactly as to a local one.
type SnapshotMirror interface {
	// Restore writes the latest published snapshot to localPath, verified
	// against its checksum, and returns snapshotSourceS3, or snapshotSourceLocal
	// when localPath already held it. ErrSnapshotMissing when none is published.
	Restore(ctx context.Context, localPath string) (string, error)
	// Publish makes the snapshot file at localPath the latest published one,
	// unless a newer build is already published.
	Publish(ctx context.Context, localPath string, info SnapshotInfo) error
}

// SnapshotInfo describes a written snapshot for its manifest.
type SnapshotInfo struct {
	SchemaVersion string
	BuiltAt       time.Time
	Assets        int
	Edges         int
}

// Bounds on the mirror calls. A restore longer than a cold rebuild is not worth
// waiting for; a publish holds the writer lock, so it must not stall the next build.
const (
	snapshotRestoreTimeout = 2 * time.Minute
	snapshotPublishTimeout = 2 * time.Minute
)

// WriteSnapshot serialises snap to path as gob+gzip. Writes to a temp file in
// the same directory then renames atomically so a partial write never corrupts.
func WriteSnapshot(path string, snap GraphSnapshot) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("WriteSnapshot: mkdir: %w", err)
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("WriteSnapshot: create: %w", err)
	}
	gz := gzip.NewWriter(f)
	if err := gob.NewEncoder(gz).Encode(snap); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("WriteSnapshot: encode: %w", err)
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("WriteSnapshot: gzip close: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("WriteSnapshot: close: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("WriteSnapshot: rename: %w", err)
	}
	return nil
}

// ReadSnapshot deserialises a snapshot from path. Returns ErrSnapshotMissing
// when the file doesn't exist (not an error — just means cold start from CH).
// Returns ErrSnapshotStale when the schema version doesn't match.
func ReadSnapshot(path, schemaVersion string) (GraphSnapshot, error) {
	snap, err := decodeSnapshotFile(path)
	if err != nil {
		return GraphSnapshot{}, err
	}
	if snap.SchemaVersion != schemaVersion {
		return GraphSnapshot{}, ErrSnapshotStale
	}
	return snap, nil
}

// ReadSnapshotShapeAnyVersion decodes the on-disk snapshot's asset/edge counts
// WITHOUT checking SchemaVersion, for exactly one purpose: arming the fidelity
// gate's Layer-2 baseline (fidelity.go, case 1) across a version bump. It must
// never seed the served GRAPH — that still goes through ReadSnapshot, whose
// version check stands: there is no in-place the graph engine migration.
//
// The old shape is projected onto the current loading set before comparison.
// Deliberately moved inventory does not count as missing resident topology.
//
// Returns (_, false) on anything that stops it being a trustworthy shape: no
// file, or a decode error (a gob-incompatible struct change between
// binaries).
func ReadSnapshotShapeAnyVersion(path string) (fidelityShape, bool) {
	snap, err := decodeSnapshotFile(path)
	if err != nil {
		return fidelityShape{}, false
	}
	// Compare the resident projection across loading-set upgrades. Inventory
	// memberships intentionally moved out of the graph engine must not look like a
	// failed fetch, while the remaining topology still arms the fidelity gate.
	coreEdges := snap.Edges[:0]
	for _, e := range snap.Edges {
		if !graphschema.IsOnDemandEdge(e.EdgeType) {
			coreEdges = append(coreEdges, e)
		}
	}
	coreAssets := snap.Assets[:0]
	for _, a := range snap.Assets {
		if !neverKeepTypes[a.Type] {
			coreAssets = append(coreAssets, a)
		}
	}
	return shapeOf(coreAssets, coreEdges), true
}

// decodeSnapshotFile does the gzip+gob decode shared by ReadSnapshot (which then
// checks SchemaVersion) and ReadSnapshotShapeAnyVersion (which deliberately does not).
func decodeSnapshotFile(path string) (GraphSnapshot, error) {
	if path == "" {
		return GraphSnapshot{}, ErrSnapshotMissing
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return GraphSnapshot{}, ErrSnapshotMissing
		}
		return GraphSnapshot{}, fmt.Errorf("decodeSnapshotFile: open: %w", err)
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return GraphSnapshot{}, fmt.Errorf("decodeSnapshotFile: gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	var snap GraphSnapshot
	if err := gob.NewDecoder(gz).Decode(&snap); err != nil {
		return GraphSnapshot{}, fmt.Errorf("decodeSnapshotFile: decode: %w", err)
	}
	return snap, nil
}
