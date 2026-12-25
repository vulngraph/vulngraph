package govern

import (
	"context"
	"fmt"
	"strings"
)

// ClusterFindingIDs returns the findings of the pending queue cluster named
// by key (check_id|action_class), as the queue card counts them, so a link
// from the card opens exactly those findings by a short key rather than a URL
// of ids or a wider check search. complete is false when the queue scan did
// not read every pending decision, so the cluster may hold more. No pending
// cluster with the key returns no ids and no error.
func (s *Service) ClusterFindingIDs(ctx context.Context, key string) (ids []string, complete bool, err error) {
	sep := strings.LastIndex(key, "|")
	if sep < 0 {
		return nil, false, nil
	}
	q, err := s.Queue(ctx, key[sep+1:])
	if err != nil {
		return nil, false, fmt.Errorf("ClusterFindingIDs: %w", err)
	}
	for _, it := range q.Items {
		if it.ClusterKey == key {
			return it.FindingIDs, !q.Truncated(), nil
		}
	}
	return nil, false, nil
}
