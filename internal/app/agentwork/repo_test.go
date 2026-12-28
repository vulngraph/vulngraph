package agentwork

import (
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"
)

func TestProposalReviewUUIDArrayEncodes(t *testing.T) {
	var b pgx.ExtendedQueryBuilder
	err := b.Build(pgtype.NewMap(), &pgconn.StatementDescription{ParamOIDs: []uint32{pgtype.UUIDArrayOID}}, []any{[]string{"6f1c9e1a-1b2c-4d5e-8f90-000000000001"}})
	require.NoError(t, err)
	require.Equal(t, []int16{pgtype.TextFormatCode}, b.ParamFormats)
}
