package asset

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// MetaExecRole is the metadata key a workload declares the identity it runs
// as in (graphschema.ExecRoleKey).
const MetaExecRole = graphschema.ExecRoleKey

// missingExecRoleFloor is why an outward walk holding assets counts only a
// floor because one of them runs as an identity the inventory does not hold,
// or "". correlate draws executes_as only to an inventoried principal, so a
// Lambda whose execution role was not collected walks to nothing: its 0 reads
// as "touches nothing" while whatever the role grants is unknown. A declared
// identity the walk does not hold is read, so one held in the inventory (the
// walk stopped short of it, or an annotation its trust policy refuses) is no
// floor. Under WithExecRoleMemo an identity is read once for every walk.
func (s *Service) missingExecRoleFloor(ctx context.Context, assets []Asset) (string, error) {
	held := make(map[string]bool, len(assets))
	for _, a := range assets {
		held[a.ID] = true
	}
	var declared []string
	for _, a := range assets {
		if role := a.Metadata[MetaExecRole]; role != "" && role != a.ID && !held[role] && !slices.Contains(declared, role) {
			declared = append(declared, role)
		}
	}
	if len(declared) == 0 {
		return "", nil
	}
	memo, _ := ctx.Value(execRoleMemoKey{}).(*execRoleMemo)
	inInventory, unread := memo.lookup(declared)
	if len(unread) > 0 {
		rows, err := s.repo.ByIDs(ctx, unread)
		if err != nil {
			return "", fmt.Errorf("missingExecRoleFloor: %d identities: %w", len(unread), err)
		}
		found := make(map[string]bool, len(rows))
		for _, r := range rows {
			found[r.ID] = true
		}
		for _, id := range unread {
			inInventory[id] = found[id]
		}
		memo.store(unread, found)
	}
	var missing []string
	for _, id := range declared {
		if !inInventory[id] {
			missing = append(missing, id)
		}
	}
	return graphschema.BlastExecRoleMissingReason(missing), nil
}

type execRoleMemoKey struct{}

// execRoleMemo remembers which declared identities the inventory holds,
// across the walks of one request: a workload's pods run as one role, and
// each pod's walk would read it again.
type execRoleMemo struct {
	mu    sync.Mutex
	known map[string]bool
}

// WithExecRoleMemo shares the declared-identity reads across the walks made
// under ctx (a workload's pod walks): each identity is read once.
func WithExecRoleMemo(ctx context.Context) context.Context {
	if _, ok := ctx.Value(execRoleMemoKey{}).(*execRoleMemo); ok {
		return ctx
	}
	return context.WithValue(ctx, execRoleMemoKey{}, &execRoleMemo{known: map[string]bool{}})
}

// lookup splits ids into those remembered (with whether the inventory holds
// them) and those still to read. A nil memo remembers nothing.
func (m *execRoleMemo) lookup(ids []string) (known map[string]bool, unread []string) {
	known = make(map[string]bool, len(ids))
	if m == nil {
		return known, ids
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		if v, ok := m.known[id]; ok {
			known[id] = v
		} else {
			unread = append(unread, id)
		}
	}
	return known, unread
}

func (m *execRoleMemo) store(ids []string, found map[string]bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		m.known[id] = found[id]
	}
}
