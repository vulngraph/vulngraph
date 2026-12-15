package aws

import (
	"context"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	backuptypes "github.com/aws/aws-sdk-go-v2/service/backup/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	smtypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/stretchr/testify/require"
)

func TestLastPage(t *testing.T) {
	tests := []struct {
		name string
		tok  *string
		want bool
	}{
		{"nil", nil, true},
		{"empty", awssdk.String(""), true},
		{"more", awssdk.String("t"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, lastPage(tc.tok))
		})
	}
}

func TestCheckTokenAdvanced(t *testing.T) {
	require.NoError(t, checkTokenAdvanced(nil, awssdk.String("a")))
	require.NoError(t, checkTokenAdvanced(awssdk.String("a"), awssdk.String("b")))
	require.ErrorIs(t, checkTokenAdvanced(awssdk.String("a"), awssdk.String("a")), errRepeatedPageToken)
}

// scriptedSSMDocuments answers ListDocuments with the next scripted page and
// counts calls; past the script it repeats the last page.
type scriptedSSMDocuments struct {
	ssmDocumentsAPI
	pages []*ssm.ListDocumentsOutput
	calls int
}

func (f *scriptedSSMDocuments) ListDocuments(context.Context, *ssm.ListDocumentsInput, ...func(*ssm.Options)) (*ssm.ListDocumentsOutput, error) {
	i := min(f.calls, len(f.pages)-1)
	f.calls++
	return f.pages[i], nil
}

func ssmDocPage(name string, next *string) *ssm.ListDocumentsOutput {
	return &ssm.ListDocumentsOutput{
		DocumentIdentifiers: []ssmtypes.DocumentIdentifier{{Name: awssdk.String(name)}},
		NextToken:           next,
	}
}

func TestListOwnedDocuments_EmptyTokenEndsListing(t *testing.T) {
	f := &scriptedSSMDocuments{pages: []*ssm.ListDocumentsOutput{
		ssmDocPage("a", awssdk.String("t1")),
		ssmDocPage("b", awssdk.String("")),
	}}
	docs, err := listOwnedDocuments(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, docs, 2)
	require.Equal(t, 2, f.calls)
}

func TestListOwnedDocuments_RepeatedTokenErrors(t *testing.T) {
	f := &scriptedSSMDocuments{pages: []*ssm.ListDocumentsOutput{
		ssmDocPage("a", awssdk.String("t1")),
		ssmDocPage("b", awssdk.String("t1")),
	}}
	docs, err := listOwnedDocuments(context.Background(), f)
	require.ErrorIs(t, err, errRepeatedPageToken)
	require.Nil(t, docs)
	require.Equal(t, 2, f.calls)
}

type scriptedRecoveryPoints struct {
	backupAPI
	pages []*backup.ListRecoveryPointsByBackupVaultOutput
	calls int
}

func (f *scriptedRecoveryPoints) ListRecoveryPointsByBackupVault(context.Context, *backup.ListRecoveryPointsByBackupVaultInput, ...func(*backup.Options)) (*backup.ListRecoveryPointsByBackupVaultOutput, error) {
	i := min(f.calls, len(f.pages)-1)
	f.calls++
	return f.pages[i], nil
}

func recoveryPointPage(encrypted bool, next *string) *backup.ListRecoveryPointsByBackupVaultOutput {
	return &backup.ListRecoveryPointsByBackupVaultOutput{
		RecoveryPoints: []backuptypes.RecoveryPointByBackupVault{{IsEncrypted: encrypted}},
		NextToken:      next,
	}
}

func TestUnencryptedRecoveryPoints_Pagination(t *testing.T) {
	vault := backuptypes.BackupVaultListMember{NumberOfRecoveryPoints: 2}

	t.Run("empty token ends listing", func(t *testing.T) {
		f := &scriptedRecoveryPoints{pages: []*backup.ListRecoveryPointsByBackupVaultOutput{
			recoveryPointPage(false, awssdk.String("t1")),
			recoveryPointPage(false, awssdk.String("")),
		}}
		n, ok := unencryptedRecoveryPoints(context.Background(), f, vault)
		require.True(t, ok)
		require.Equal(t, 2, n)
		require.Equal(t, 2, f.calls)
	})

	t.Run("repeated token is incomplete, not clean", func(t *testing.T) {
		f := &scriptedRecoveryPoints{pages: []*backup.ListRecoveryPointsByBackupVaultOutput{
			recoveryPointPage(false, awssdk.String("t1")),
			recoveryPointPage(false, awssdk.String("t1")),
		}}
		_, ok := unencryptedRecoveryPoints(context.Background(), f, vault)
		require.False(t, ok)
		require.Equal(t, 2, f.calls)
	})
}

func scriptedJobDefinitions(tokens ...*string) (monitoringJobType, *int) {
	calls := new(int)
	return monitoringJobType{
		list: func(context.Context, *string) ([]smtypes.MonitoringJobDefinitionSummary, *string, error) {
			i := min(*calls, len(tokens)-1)
			*calls++
			return []smtypes.MonitoringJobDefinitionSummary{{MonitoringJobDefinitionName: awssdk.String("d")}}, tokens[i], nil
		},
	}, calls
}

func TestListJobDefinitions_Pagination(t *testing.T) {
	t.Run("empty token ends listing", func(t *testing.T) {
		jt, calls := scriptedJobDefinitions(awssdk.String("t1"), awssdk.String(""))
		got, err := listJobDefinitions(context.Background(), jt)
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.Equal(t, 2, *calls)
	})
	t.Run("repeated token errors", func(t *testing.T) {
		jt, calls := scriptedJobDefinitions(awssdk.String("t1"), awssdk.String("t1"))
		_, err := listJobDefinitions(context.Background(), jt)
		require.ErrorIs(t, err, errRepeatedPageToken)
		require.Equal(t, 2, *calls)
	})
}

type scriptedGroup struct {
	iamAccountWideAPI
	pages []*iam.GetGroupOutput
	calls int
}

func (f *scriptedGroup) GetGroup(context.Context, *iam.GetGroupInput, ...func(*iam.Options)) (*iam.GetGroupOutput, error) {
	i := min(f.calls, len(f.pages)-1)
	f.calls++
	return f.pages[i], nil
}

func TestGroupMemberCount_TruncatedMarker(t *testing.T) {
	page := func(truncated bool, marker string) *iam.GetGroupOutput {
		out := &iam.GetGroupOutput{Users: []iamtypes.User{{}}, IsTruncated: truncated}
		if marker != "" {
			out.Marker = awssdk.String(marker)
		}
		return out
	}
	tests := []struct {
		name    string
		pages   []*iam.GetGroupOutput
		want    int
		wantErr error
	}{
		{"advances then ends", []*iam.GetGroupOutput{page(true, "m1"), page(false, "")}, 2, nil},
		{"repeated marker", []*iam.GetGroupOutput{page(true, "m1"), page(true, "m1")}, 0, errRepeatedPageToken},
		{"truncated without marker", []*iam.GetGroupOutput{page(true, "")}, 0, errTruncatedWithoutMarker},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &scriptedGroup{pages: tc.pages}
			n, err := groupMemberCount(context.Background(), f, "g")
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, n)
		})
	}
}
