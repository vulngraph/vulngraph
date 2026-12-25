package asset

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// A ranked order (risk, findings) lists the resources the finding store
// ranked, worst first, and then its tail: every other asset matching the
// filters, with its risk read per row. The risk order's tail is ordered by
// the stored risk, highest first and unknown last (SortStoredRisk), so a
// truncated ranking does not fall back to id order among scored rows; the
// findings order's tail is newest first. So the default risk
// order puts the unscored assets last instead of leaving them out. A finding
// selection (KEV, must-fix, a band, a score floor) has no tail: an asset with
// no finding cannot match it.

// tailCursorVersion marks a cursor into a ranked order's tail:
// "t|<order>|<keyset cursor>", the keyset cursor empty for the tail's first
// page.
const tailCursorVersion = "t"

func encodeTailCursor(order RankedSort, inner string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(tailCursorVersion + "|" + string(order) + "|" + inner))
}

// decodeTailCursor parses a tail cursor cut in order; false for any other
// token, which the ranked order then reads as its own.
func decodeTailCursor(order RankedSort, token string) (string, bool) {
	if token == "" {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", false
	}
	fields := strings.SplitN(string(raw), "|", 3)
	if len(fields) != 3 || fields[0] != tailCursorVersion || fields[1] != string(order) {
		return "", false
	}
	return fields[2], true
}

// hasTail reports whether a ranked order continues past its ranking.
func hasTail(req ListRequest) bool { return !req.Risk.Any() }

// tailOr is the tail's first page when the ranked order has one, and page,
// emptied, when it does not.
func (l *Lister) tailOr(ctx context.Context, req ListRequest, f Filter, page Page) (Page, error) {
	if hasTail(req) {
		return l.tail(ctx, req, f, "")
	}
	page.Items = []ListedAsset{}
	return page, nil
}

// tail reads a page of a ranked order's tail: the assets matching f that the
// ranking did not include, in tailSort order, resuming after inner.
func (l *Lister) tail(ctx context.Context, req ListRequest, f Filter, inner string) (Page, error) {
	ranked, err := l.rank(ctx, req.Risk, req.Rank)
	if err != nil {
		return Page{}, err
	}
	truncated := len(ranked) > rankWindow
	ranked = ranked[:min(len(ranked), rankWindow)]
	f.Cursor, f.Sort, f.IDNotIn = inner, tailSort(req.Rank), rankedIDs(ranked)
	var digest string
	if f.Sort == SortStoredRisk {
		if digest, err = l.repo.ActiveFindingRiskDigest(ctx); err != nil {
			return Page{}, fmt.Errorf("Page: %w", err)
		}
		// The tail excludes the ranking window (IDNotIn), so a window that
		// changed shifts every offset as much as a new risk generation does.
		digest += "." + windowDigest(f.IDNotIn)
		if f.Cursor, err = resumeStoredRisk(inner, digest); err != nil {
			return Page{}, fmt.Errorf("Page: %w", err)
		}
		if _, err = decodeOffsetCursor(f.Cursor); err != nil {
			return Page{}, fmt.Errorf("Page: %w", err)
		}
	}
	page, err := l.keyset(ctx, f, req.Environment)
	if err != nil {
		return Page{}, err
	}
	if page.NextCursor != "" && f.Sort == SortStoredRisk {
		page.NextCursor = encodeStoredRiskCursor(digest, page.NextCursor)
	}
	if page.NextCursor != "" {
		page.NextCursor = encodeTailCursor(req.Rank, page.NextCursor)
	}
	page.RankWindow, page.RankTruncated = len(ranked), truncated
	return page, nil
}

// windowDigest names a ranking window by the ids it holds, in order.
func windowDigest(ids []string) string {
	h := sha256.New()
	for _, id := range ids {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(id), id)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// tailSort is the order of a ranked order's tail.
func tailSort(rank RankedSort) ListSort {
	if rank == RankByRisk {
		return SortStoredRisk
	}
	return SortLastSeen
}

// fillFromTail completes the last page of a ranking from the tail's first
// rows, so a short ranking is followed by the unscored assets on the same
// page rather than behind a "load more".
func (l *Lister) fillFromTail(ctx context.Context, req ListRequest, f Filter, page Page, limit int) (Page, error) {
	if len(page.Items) >= limit {
		page.NextCursor = encodeTailCursor(req.Rank, "")
		return page, nil
	}
	f.Limit = limit - len(page.Items)
	rest, err := l.tail(ctx, req, f, "")
	if err != nil {
		return Page{}, err
	}
	page.Items = append(page.Items, rest.Items...)
	page.NextCursor, page.ScanPartial = rest.NextCursor, rest.ScanPartial
	return page, nil
}
