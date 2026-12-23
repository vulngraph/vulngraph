package db

import "context"

type readOwnWritesKey struct{}

// ReadOwnWrites marks ctx so the ClickHouse client runs every query issued with
// it under select_sequential_consistency. On ClickHouse Cloud each pooled
// connection may reach a different replica, so a plain read can miss rows a
// previous connection just inserted. Use it only where a stale result changes a
// decision; each consistent read costs one Keeper round trip. On a single-node
// MergeTree the setting is a no-op.
func ReadOwnWrites(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOwnWritesKey{}, true)
}

// WantsReadOwnWrites reports whether ctx was marked by ReadOwnWrites.
func WantsReadOwnWrites(ctx context.Context) bool {
	v, _ := ctx.Value(readOwnWritesKey{}).(bool)
	return v
}
