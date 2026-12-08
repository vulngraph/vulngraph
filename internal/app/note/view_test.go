package note

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestViews_ShapeAndEmpty(t *testing.T) {
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	views := Views([]Note{{
		ID: "n1", SubjectKind: SubjectAsset, SubjectID: "a-1", Body: "b", Author: "ana", AuthorKind: AuthorPerson,
		Status: StatusConfirmed, CreatedAt: at, ExpiresAt: at.Add(time.Hour), ConfirmedBy: "boss", ConfirmedAt: at,
	}})
	b, err := json.Marshal(views)
	require.NoError(t, err)
	require.JSONEq(t, `[{"id":"n1","body":"b","author":"ana","author_kind":"person","status":"confirmed","created_at":"2026-10-01T00:00:00Z","expires_at":"2026-10-01T01:00:00Z"}]`, string(b))

	b, err = json.Marshal(Views(nil))
	require.NoError(t, err)
	require.JSONEq(t, `[]`, string(b), "no notes encodes as [], never null")
}
