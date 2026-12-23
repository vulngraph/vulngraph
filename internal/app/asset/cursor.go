package asset

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

// Assets are listed newest first, then by id ascending: (last_seen DESC,
// id ASC). The cursor is that seek key, opaque base64 of
// "<version>|<last_seen unixnano>|<id>", id last so a "|" in the id survives
// SplitN.
//
// cursorVersion names the order a cursor was cut in. Version 2 is id ASC;
// the unversioned cursor before it was cut in id DESC order, and resuming one
// under the new order would skip or repeat rows, so it is refused as
// ErrBadCursor: a 400 from GET /api/assets, on which the web list restarts
// from its first page (useAssets), and invalid params from MCP search_assets.
const cursorVersion = "2"

// EncodeCursor returns a resume token for the last asset on a page.
func EncodeCursor(a Asset) string {
	return base64.RawURLEncoding.EncodeToString(
		[]byte(cursorVersion + "|" + strconv.FormatInt(a.LastSeen.UnixNano(), 10) + "|" + a.ID))
}

// decodeCursor parses a token from EncodeCursor, or ErrBadCursor.
func decodeCursor(token string) (lastSeen time.Time, id string, err error) {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil {
		return time.Time{}, "", ErrBadCursor
	}
	parts := strings.SplitN(string(raw), "|", 3)
	if len(parts) != 3 || parts[0] != cursorVersion {
		return time.Time{}, "", ErrBadCursor
	}
	ns, e := strconv.ParseInt(parts[1], 10, 64)
	if e != nil {
		return time.Time{}, "", ErrBadCursor
	}
	return time.Unix(0, ns).UTC(), parts[2], nil
}
