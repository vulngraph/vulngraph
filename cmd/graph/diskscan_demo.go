package main

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/collect/demo"
	"github.com/vulngraph/vulngraph/internal/jobs"
	engine "github.com/vulngraph/vulngraph/internal/scanner/diskscan"
)

// demoDiskCloud is the disk-scan cloud of the demo connector, and the only one
// built for that type: it serves the bundled disk images and holds no
// credential or client. It cannot create a snapshot, so a demo connector reads
// existing snapshots only.
type demoDiskCloud struct{}

var _ jobs.DiskCloud = demoDiskCloud{}

func (demoDiskCloud) Provider(jobs.DiskOptIns) engine.Provider { return demo.NewDiskProvider() }

func (demoDiskCloud) Snapshotter(engine.OptIn) (engine.Snapshotter, error) {
	return nil, engine.ErrNotAuthorized
}

func (demoDiskCloud) WaitCompleted(context.Context, engine.Snapshot) error { return nil }

func (demoDiskCloud) Release(context.Context, jobs.DiskOptIns, engine.Snapshot) error { return nil }
