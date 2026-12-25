package govern

import (
	"context"
	"fmt"
	"strings"
)

// ClusterFindingIDs returns the findings of the pending queue cluster named
// by key (check_id|action_class), so a link from a queue card opens that
// cluster by a short key rather than a URL of ids or a wider check search.
// The cluster is read again, from a queue scan of its action class alone, so
// it can differ from the card the link was on: decisions resolved or added
// since, or a card from an unfiltered queue whose scan was cut before the
// class (this scan reads further into it). complete is false when this scan
// did not read every pending decision of the class, so the cluster may hold
// more. No pending cluster with the key returns no ids and no error.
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
