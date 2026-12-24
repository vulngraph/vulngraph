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

// nameCursorVersion marks a cursor cut in name order (name ASC, id ASC):
// "n|<base64 name>|<id>". The name is encoded because it may hold "|". A
// cursor of one order is ErrBadCursor in the other.
const nameCursorVersion = "n"

// EncodeNameCursor returns a resume token for the last asset on a page
// sorted by name.
func EncodeNameCursor(a Asset) string {
	return base64.RawURLEncoding.EncodeToString([]byte(nameCursorVersion + "|" +
		base64.RawURLEncoding.EncodeToString([]byte(a.Name)) + "|" + a.ID))
}

func decodeNameCursor(token string) (name, id string, err error) {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil {
		return "", "", ErrBadCursor
	}
	fields := strings.SplitN(string(raw), "|", 3)
	if len(fields) != 3 || fields[0] != nameCursorVersion {
		return "", "", ErrBadCursor
	}
	n, e := base64.RawURLEncoding.DecodeString(fields[1])
	if e != nil {
		return "", "", ErrBadCursor
	}
	return string(n), fields[2], nil
}

// rankCursorVersion marks a cursor into a ranked order (risk, findings): the
// offset of the next row in the ranking, "r|<order>|<offset>". The ranking is
// read again for every page, so a page boundary shifts when the ranking does.
const rankCursorVersion = "r"

// EncodeRankCursor returns a resume token for a ranked order at offset.
func EncodeRankCursor(order RankedSort, offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(rankCursorVersion + "|" + string(order) + "|" + strconv.Itoa(offset)))
}

// DecodeRankCursor parses a token from EncodeRankCursor cut in order, or
// ErrBadCursor.
func DecodeRankCursor(order RankedSort, token string) (int, error) {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil {
		return 0, ErrBadCursor
	}
	fields := strings.SplitN(string(raw), "|", 3)
	if len(fields) != 3 || fields[0] != rankCursorVersion || fields[1] != string(order) {
		return 0, ErrBadCursor
	}
	n, e := strconv.Atoi(fields[2])
	if e != nil || n < 0 {
		return 0, ErrBadCursor
	}
	return n, nil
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
