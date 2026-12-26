package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

type fakeAccountLookup struct {
	accounts map[string]string
	err      error
	asked    []string
}

func (f *fakeAccountLookup) AccountsByIDs(_ context.Context, ids []string) (map[string]string, error) {
	f.asked = append(f.asked, ids...)
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]string{}
	for _, id := range ids {
		if a, ok := f.accounts[id]; ok {
			out[id] = a
		}
	}
	return out, nil
}

type fakeAccountWriter struct{ written map[string]string }

func (f *fakeAccountWriter) SetAssetHashAccounts(_ context.Context, _ string, accounts map[string]string) error {
	f.written = accounts
	return nil
}

// An asset deleted before migration 00055 kept a hash with no account, and an
// AWS claim covers only its own account's rows, so it was never retired. Its
// asset row names the account; with that, the complete listing of its account
// and region retires it. Rows that are not proven gone by such a listing
// (another account, no asset row, no account on the row) stay.
func TestRepairHashAccounts_PreMigrationHashRetiresUnderItsAccountsClaim(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"i-gone":          {AssetType: "ec2_instance", Region: "eu-west-1"},
		"i-other-account": {AssetType: "ec2_instance", Region: "eu-west-1"},
		"i-no-row":        {AssetType: "ec2_instance", Region: "eu-west-1"},
		"i-accountless":   {AssetType: "ec2_instance", Region: "eu-west-1"},
		"i-other-region":  {AssetType: "ec2_instance", Region: "eu-west-2"},
		"i-live":          {AssetType: "ec2_instance", Region: "eu-west-1"},
	}
	lookup := &fakeAccountLookup{accounts: map[string]string{
		"i-gone": "222222222222", "i-other-account": "111111111111", "i-accountless": "",
		"i-other-region": "222222222222", "i-live": "222222222222",
	}}
	writer := &fakeAccountWriter{}
	res := collect.Result{Assets: []asset.Asset{{ID: "i-live", Type: "ec2_instance", Region: "eu-west-1", AccountID: "222222222222"}}}
	res.MarkCompleteFor("222222222222", "eu-west-1/ec2:instances", []string{"ec2_instance"}, 1)

	repairHashAccounts(t.Context(), lookup, writer, "conn", res, stored)
	store := &delStore{}
	reconcileDeletions(t.Context(), store, &resolveRecorder{}, "conn", connector.TypeAWS, res, stored, time.Now(), false)

	assert.Equal(t, []string{"i-gone"}, store.recorded)
	assert.Equal(t, map[string]string{"i-gone": "222222222222", "i-other-account": "111111111111", "i-other-region": "222222222222"}, writer.written)
	assert.NotContains(t, lookup.asked, "i-live", "a collected asset's account is written by hashEntries")
	assert.Empty(t, stored["i-no-row"].AccountID)
	assert.Empty(t, stored["i-accountless"].AccountID)
}

// A failed account read repairs nothing: the rows stay unknown, never retired.
func TestRepairHashAccounts_FailedReadRetiresNothing(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{"i-gone": {AssetType: "ec2_instance", Region: "eu-west-1"}}
	writer := &fakeAccountWriter{}
	var res collect.Result
	res.MarkCompleteFor("222222222222", "eu-west-1/ec2:instances", []string{"ec2_instance"}, 0)

	repairHashAccounts(t.Context(), &fakeAccountLookup{err: errors.New("clickhouse down")}, writer, "conn", res, stored)
	store := &delStore{}
	reconcileDeletions(t.Context(), store, &resolveRecorder{}, "conn", connector.TypeAWS, res, stored, time.Now(), false)

	assert.Empty(t, store.recorded)
	assert.Nil(t, writer.written)
}

// A stored account is never replaced, and a sweep with no account-scoped
// claim reads nothing: an account-less claim covers rows of any account.
func TestRepairHashAccounts_OnlyUnknownAccountsUnderAccountClaims(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"i-known": {AssetType: "ec2_instance", Region: "eu-west-1", AccountID: "111111111111"},
	}
	lookup := &fakeAccountLookup{accounts: map[string]string{"i-known": "222222222222"}}
	var res collect.Result
	res.MarkCompleteFor("222222222222", "eu-west-1/ec2:instances", []string{"ec2_instance"}, 0)
	repairHashAccounts(t.Context(), lookup, &fakeAccountWriter{}, "conn", res, stored)
	assert.Empty(t, lookup.asked)
	assert.Equal(t, "111111111111", stored["i-known"].AccountID)

	pods := map[string]connector.StoredAssetHash{"p": {AssetType: "k8s_pod", Region: "c"}}
	res = collect.Result{}
	res.MarkComplete("c/kubernetes:pods", []string{"k8s_pod"}, 0)
	repairHashAccounts(t.Context(), lookup, &fakeAccountWriter{}, "conn", res, pods)
	assert.Empty(t, lookup.asked)
}

// A security-group rule event rewrites the group's hash row; written without
// the account, it made a live row unknown again, so a group deleted before the
// next sweep could never retire.
func TestSecurityGroupHashEntry_KeepsTheAccount(t *testing.T) {
	e := securityGroupHashEntry(asset.Asset{ID: "sg-1", Type: "security_group", Region: "eu-west-1", AccountID: "222222222222", PublicIP: "203.0.113.1"})
	require.Equal(t, "222222222222", e.AccountID)
	require.True(t, e.PubIPUnread)
	require.Empty(t, e.PubIP)
	require.Equal(t, "security_group", e.AssetType)
}
