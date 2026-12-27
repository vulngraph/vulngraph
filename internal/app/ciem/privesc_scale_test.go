package ciem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// scaleSweep is one account of roles, every assumers-th of which may
// sts:AssumeRole any role in the account, each other role trusting a single
// named principal: the shape of the largest production account, where every
// such holder reaches every role.
func scaleSweep(t testing.TB, roles, assumers int) []asset.Asset {
	const acct = "111111111111"
	arn := func(i int) string { return fmt.Sprintf("arn:aws:iam::%s:role/r%04d", acct, i) }
	in := make([]asset.Asset, 0, roles+1)
	for i := range roles {
		policies := identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`)
		if i%assumers == 0 {
			policies = identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"*\"},{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`)
		}
		a := roleAsset(arn(i), trustNaming(arn((i+1)%roles), ""), policies)
		a.AccountID = acct
		a.Metadata["permission_boundary_complete"] = "true"
		a.Metadata[MetaAWSRoleListingComplete] = "true"
		in = append(in, a)
	}
	evidence := AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true, ObservedAt: time.Now()}
	raw, err := json.Marshal(evidence)
	require.NoError(t, err)
	return append(in, asset.Asset{ID: "aws_scp:" + acct, Type: "aws_scp_set", Provider: asset.ProviderAWS, AccountID: acct,
		Metadata: map[string]string{MetaAWSOrganization: string(raw)}})
}

// An account of 2,400 roles, 600 of them holding sts:AssumeRole on "*", is
// analysed in well under a sync's write window. Decoding the target's trust
// policy once per (holder, target) ask instead of once per policy took this
// shape past a minute here and, on the production account it mirrors, past
// two hours: the window ran out every sweep and the connector never synced.
// The 30 s window is loose enough for the race detector on a loaded runner,
// and far below what the per-ask decoding needs (over 90 s here); the analysis
// stops at it and fails, rather than running on.
func TestAnalyze_LargeAccountFitsTheWriteWindow(t *testing.T) {
	in := scaleSweep(t, 2400, 4)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, err := AnalyzeIAMAssetsWithin(ctx, in, ExternalReads{})
	require.NoError(t, err, "the analysis outran its window")
	require.NotEmpty(t, res.Findings, "every holder reaches roles it does not grant itself")
	// Each distinct trust document is decoded once.
	require.Len(t, res.proof.trust, 2400)
}

// An analysis whose context ends stops between principals and returns an
// error naming the cause, never a result that grades the unread principals
// as holding no escalation.
func TestAnalyzeWithin_StopsWhenItsContextEnds(t *testing.T) {
	in := scaleSweep(t, 200, 8)
	window := errors.New("the write window ran out")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(window)
	res, err := AnalyzeIAMAssetsWithin(ctx, in, ExternalReads{})
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, window)
	require.Empty(t, res.Findings)
	require.Empty(t, res.Tiers)

	// The context-free form still runs to the end on the same context.
	require.NotEmpty(t, AnalyzeIAMAssetsWith(ctx, in, ExternalReads{}).Findings)
}

func BenchmarkAnalyze_AssumeAnyRole(b *testing.B) {
	in := scaleSweep(b, 1000, 10)
	for b.Loop() {
		AnalyzeIAMAssets(b.Context(), in)
	}
}
