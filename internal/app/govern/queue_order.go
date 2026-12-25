package govern

import (
	"encoding/base64"
	"encoding/json"
)

// queueRank is a cluster's place in the queue's order: every value the sort
// compares, so a page boundary can be named by value rather than by cluster.
// Teaching says which order ranked it: the teaching-value order when a
// confidence reader is wired, worst score first otherwise.
type queueRank struct {
	Teaching bool    `json:"t,omitempty"`
	Known    bool    `json:"k,omitempty"`
	High     bool    `json:"h,omitempty"`
	Gap      float64 `json:"g,omitempty"`
	Count    int     `json:"c,omitempty"`
	Score    uint8   `json:"s,omitempty"`
	Key      string  `json:"key"`
}

func rankOf(it QueueItem, teaching bool) queueRank {
	return queueRank{Teaching: teaching, Known: it.ConfidenceKnown, High: it.confidenceHigh,
		Gap: it.ConfidenceGap, Count: it.Count, Score: it.WorstScore, Key: it.ClusterKey}
}

// before reports whether a sorts ahead of b. The teaching-value order puts
// known confidence first (an unmeasured gap of 0 is not the smallest gap),
// non-high before high (nothing left to learn there), then the smallest
// gap, the most findings and the worst score; worst score first is the
// order without a confidence reader. The cluster key ends both, so the order
// is total.
func (a queueRank) before(b queueRank) bool {
	if a.Teaching {
		if a.Known != b.Known {
			return a.Known
		}
		if a.High != b.High {
			return b.High
		}
		if a.Gap != b.Gap {
			return a.Gap < b.Gap
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return a.Key < b.Key
}

// queueCursor is a page boundary: the rank of the page's last cluster and
// the position after it.
type queueCursor struct {
	Pos  int       `json:"p"`
	Rank queueRank `json:"r"`
}

func encodeQueueCursor(pos int, r queueRank) string {
	b, _ := json.Marshal(queueCursor{Pos: pos, Rank: r})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeQueueCursor(s string) (queueCursor, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return queueCursor{}, false
	}
	var c queueCursor
	if json.Unmarshal(raw, &c) != nil || c.Rank.Key == "" || c.Pos < 1 {
		return queueCursor{}, false
	}
	return c, true
}

// resumeAt is where the page after cursor starts in items: the first cluster
// that sorts strictly after the cursor's rank. A cluster that moved since
// is then read again rather than any skipped. stale is true when the cursor
// is not one this queue can place (garbled, or ranked by the other order),
// and the page resumes at its position or the start.
func resumeAt(items []QueueItem, teaching bool, cursor string) (start int, stale bool) {
	c, ok := decodeQueueCursor(cursor)
	if !ok {
		return 0, true
	}
	if c.Rank.Teaching != teaching {
		return min(c.Pos, len(items)), true
	}
	for i, it := range items {
		if c.Rank.before(rankOf(it, teaching)) {
			return i, false
		}
	}
	return len(items), false
}
