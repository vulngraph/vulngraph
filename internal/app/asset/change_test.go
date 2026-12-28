package asset

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The change log never stores a credential key (it is kept 7 years and no
// response serves the key) nor the alert-read coverage, which describes a
// sweep, not the resource; every other metadata change is logged.
func TestDiffFields_SkipsUnloggedMetadata(t *testing.T) {
	old := Asset{ID: "i-1", Metadata: map[string]string{}}
	next := Asset{ID: "i-1", Metadata: map[string]string{"instance_type": "t3.micro"}}
	for _, k := range unloggedMetadataKeys {
		old.Metadata[k] = "before"
		next.Metadata[k] = "after"
	}
	changes := DiffFields(old, next)
	require.Len(t, changes, 1)
	require.Equal(t, "meta:instance_type", changes[0].Field)
	for _, k := range CredentialMetadataKeys {
		require.Contains(t, unloggedMetadataKeys, k)
	}
	require.Contains(t, unloggedMetadataKeys, MetaSecretScanningAlerts)
}

// An organization observation re-stamped by an unchanged sweep differs only in
// observed_at: that is a sighting, never a change-log row. A real change to the
// same document is one.
func TestDiffFields_ObservationRestampIsNoChange(t *testing.T) {
	const membership = `{"observed_at":"2026-11-25T10:00:00Z","account_id":"123","management_account_id":"456"}`
	restamped := strings.Replace(membership, "10:00:00", "11:00:00", 1)
	moved := strings.Replace(restamped, `"456"`, `"789"`, 1)
	old := Asset{ID: "acct", Metadata: map[string]string{"organization_membership": membership}}

	next := Asset{ID: "acct", Metadata: map[string]string{"organization_membership": restamped}}
	require.Empty(t, DiffFields(old, next))

	next.Metadata["organization_membership"] = moved
	changes := DiffFields(old, next)
	require.Len(t, changes, 1)
	require.Equal(t, "meta:organization_membership", changes[0].Field)

	require.False(t, ObservationOnlyChange("meta:instance_type", `{"observed_at":"a"}`, `{"observed_at":"b"}`),
		"only the observation-stamped keys ignore observed_at")
}

type changeLogRepo struct {
	*fakeRepo
	changes []FieldChange
}

func (r changeLogRepo) ChangeLog(context.Context, string, int) ([]FieldChange, error) {
	return r.changes, nil
}

// Rows an earlier version wrote for a re-stamp are left out when served.
func TestChangeLog_DropsStoredObservationRestamps(t *testing.T) {
	const membership = `{"observed_at":"2026-11-25T10:00:00Z","account_id":"123"}`
	repo := changeLogRepo{fakeRepo: newFakeRepo(), changes: []FieldChange{
		{Field: "meta:organization_membership", OldValue: membership, NewValue: strings.Replace(membership, "10:00", "11:00", 1)},
		{Field: "name", OldValue: "a", NewValue: "b"},
	}}
	got, err := NewService(repo).ChangeLog(t.Context(), "acct", 100)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "name", got[0].Field)
}

func TestChangeLogPage_TruncationIncludesFilteredRows(t *testing.T) {
	changes := make([]FieldChange, 101)
	for i := range changes {
		changes[i] = FieldChange{Field: "name", OldValue: "a", NewValue: "b"}
	}
	changes[0] = FieldChange{Field: "meta:created_days", OldValue: "1", NewValue: "2"}
	svc := NewService(changeLogRepo{fakeRepo: newFakeRepo(), changes: changes})
	page, truncated, err := svc.ChangeLogPage(t.Context(), "asset", 100)
	require.NoError(t, err)
	require.True(t, truncated)
	require.Len(t, page, 99)
}

// An IAM user's history showed "Created (days ago) 454 -> 455": a clock
// counter that only rose is the day passing, never a change, whether diffed
// now or stored by an earlier version. A counter that fell, or left the -1
// never sentinel, is an event.
func TestClockCounterTickIsNoChange(t *testing.T) {
	for _, tc := range []struct {
		field, ov, nv string
		tick          bool
	}{
		{"meta:created_days", "454", "455", true},
		{"meta:last_used_days", "3", "10", true},
		{"meta:last_used_days", "30", "0", false},            // used again
		{"meta:access_key_last_used_days", "-1", "0", false}, // first use
		{"meta:access_key_age_days", "", "12", false},        // a key appeared
		{"meta:created_days", "455", "2", false},             // recreated
		{"meta:backup_retention_days", "7", "14", false},     // configured, not a counter
		{"tag:created_days", "1", "2", false},                // the operator's own tag
		{"meta:created_days", "unknown", "4", false},
	} {
		require.Equal(t, tc.tick, ClockTickChange(tc.field, tc.ov, tc.nv), "%s %q -> %q", tc.field, tc.ov, tc.nv)
	}

	old := Asset{ID: "u", Metadata: map[string]string{"created_days": "454", "mfa_enabled": "false"}}
	next := Asset{ID: "u", Metadata: map[string]string{"created_days": "455", "mfa_enabled": "true"}}
	changes := DiffFields(old, next)
	require.Len(t, changes, 1)
	require.Equal(t, "meta:mfa_enabled", changes[0].Field)

	repo := changeLogRepo{fakeRepo: newFakeRepo(), changes: []FieldChange{
		{Field: "meta:created_days", OldValue: "454", NewValue: "455"},
		{Field: "name", OldValue: "a", NewValue: "b"},
	}}
	got, err := NewService(repo).ChangeLog(t.Context(), "u", 100)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "name", got[0].Field)
}

// Rows an earlier version wrote for a credential key are left out by the
// change-log query itself, so a page of 100 is 100 served rows; a tag of the
// same name is the operator's own and stays.
func TestUnloggedChangeFields_AreTheMetadataKeysOnly(t *testing.T) {
	fields := unloggedChangeFields()
	require.Contains(t, fields, "meta:"+MetaUserDataSecrets)
	require.Contains(t, fields, "meta:"+MetaDiskSecrets)
	require.Contains(t, fields, "meta:"+MetaSecretScanningAlertsReadAt)
	require.NotContains(t, fields, "tag:"+MetaDiskSecrets)
	require.NotContains(t, fields, "meta:instance_type")
	require.Len(t, fields, len(unloggedMetadataKeys))
}

// TestCapChangeValue covers the truncation contract: values at or under the cap are
// byte-identical, and oversized ones keep a readable prefix plus their true length and
// a digest.
func TestCapChangeValue(t *testing.T) {
	t.Run("under the cap is untouched", func(t *testing.T) {
		for _, n := range []int{0, 1, changeValueCap - 1, changeValueCap} {
			v := strings.Repeat("x", n)
			require.Equal(t, v, capChangeValue(v), "a %d-byte value must not be rewritten", n)
		}
	})

	t.Run("over the cap keeps a prefix plus length and digest", func(t *testing.T) {
		v := strings.Repeat("x", changeValueCap+1)
		got := capChangeValue(v)
		require.NotEqual(t, v, got)
		require.True(t, strings.HasPrefix(got, v[:changeValueCap]),
			"the prefix must stay readable for a responder scanning the timeline")
		require.Contains(t, got, "1025B", "the marker must carry the TRUE length, not the truncated one")
		require.Contains(t, got, "sha256:")
		require.Less(t, len(got), changeValueCap+64, "the marker must be small and bounded")
	})

	// The reason the digest exists. Without it, two different oversized values that
	// share a prefix would store identically, so old_value == new_value in the log and
	// a real change would read as "nothing happened".
	t.Run("different oversized values stay distinguishable", func(t *testing.T) {
		a := strings.Repeat("x", changeValueCap) + "AAA"
		b := strings.Repeat("x", changeValueCap) + "BBB"
		require.NotEqual(t, capChangeValue(a), capChangeValue(b))
	})

	// Same length, different content — the length alone cannot separate these, so this
	// pins that the digest (not just the length) is doing the work.
	t.Run("same length different content stay distinguishable", func(t *testing.T) {
		a := strings.Repeat("a", changeValueCap+10)
		b := strings.Repeat("b", changeValueCap+10)
		require.NotEqual(t, capChangeValue(a), capChangeValue(b))
	})
}

// TestDiffFields_DetectsChangesBeyondTheCap pins that capping does not cost detection:
// two values differing only past the 1 KiB boundary still produce a change, and the
// stored (capped) forms still show that something changed.
//
// Scope note, because it is easy to over-claim here: this does NOT prove that comparing
// before capping is required. It was written expecting that, and capping first still
// passes — the digest keeps capped values distinct. DiffFields compares uncapped anyway
// (see capChangeValue's comment), but that is a robustness preference, not something
// this test enforces.
func TestDiffFields_DetectsChangesBeyondTheCap(t *testing.T) {
	// Identical 1 KiB prefix, different tails — indistinguishable if capped too early.
	oldVal := strings.Repeat("p", changeValueCap) + "-OLD"
	newVal := strings.Repeat("p", changeValueCap) + "-NEW"

	old := Asset{ID: "i-1", Metadata: map[string]string{"permissions": oldVal}}
	next := Asset{ID: "i-1", Metadata: map[string]string{"permissions": newVal}}

	got := DiffFields(old, next)

	require.Len(t, got, 1, "a change beyond the cap boundary must still be detected")
	require.Equal(t, "meta:permissions", got[0].Field)
	require.LessOrEqual(t, len(got[0].OldValue), changeValueCap+64, "stored value must be capped")
	require.LessOrEqual(t, len(got[0].NewValue), changeValueCap+64, "stored value must be capped")
	require.NotEqual(t, got[0].OldValue, got[0].NewValue,
		"a capped row must still show that the value changed")
}

// A change entirely under the cap must round-trip byte-for-byte — the common case, and
// the one the timeline actually renders.
func TestDiffFields_SmallValuesRoundTrip(t *testing.T) {
	old := Asset{ID: "i-1", PublicIP: "1.2.3.4"}
	next := Asset{ID: "i-1", PublicIP: "5.6.7.8"}

	got := DiffFields(old, next)

	require.Len(t, got, 1)
	require.Equal(t, "public_ip", got[0].Field)
	require.Equal(t, "1.2.3.4", got[0].OldValue)
	require.Equal(t, "5.6.7.8", got[0].NewValue)
}

// Tags read for the first time by a new collector call counted as changes;
// a first observation of any tag or metadata key is first recorded. A core
// field from no value is a change (a public IP assigned).
func TestFirstRecorded(t *testing.T) {
	require.True(t, FirstRecorded(FieldChange{Field: "tag:Environment", NewValue: "prod"}))
	require.True(t, FirstRecorded(FieldChange{Field: "meta:created_at", NewValue: "2026-12-10"}))
	require.False(t, FirstRecorded(FieldChange{Field: "tag:Environment", OldValue: "dev", NewValue: "prod"}))
	require.False(t, FirstRecorded(FieldChange{Field: "public_ip", NewValue: "203.0.113.7"}))
	require.False(t, FirstRecorded(HistoryGap("a", "not diffed")))
}

// A name replacing a placeholder (none, the id, or the id's last ':' part) is
// the first name recorded, as a tag from no value is; a real rename is not.
func TestFirstRecorded_Name(t *testing.T) {
	for _, tc := range []struct {
		name, id, old string
		want          bool
	}{
		{"instance known by its id", "i-0abc1234", "i-0abc1234", true},
		{"account known by its number", "aws:123456789012", "123456789012", true},
		{"no name before", "lb-1", "", true},
		{"a real rename", "i-0abc1234", "web-1", false},
		{"a name that is only part of the id's number", "aws:123456789012", "9012", false},
		{"volume known by its id", "vol-0abc1234", "vol-0abc1234", true},
		{"EFS known by its file system id", "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-0abc1234", "fs-0abc1234", true},
		{"FSx known by its file system id", "arn:aws:fsx:us-east-1:123456789012:file-system/fs-0abc1234def", "fs-0abc1234def", true},
		{"EFS with another file system's id as its name", "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-0abc1234", "fs-0fff0000", false},
		// An id that embeds the real name is no placeholder: the name equal
		// to its tail is the resource's name, and a change to it is a rename.
		{"a role named as its ARN's tail", "arn:aws:iam::123456789012:role/deploy", "deploy", false},
		{"a function named as its ARN's tail", "arn:aws:lambda:us-east-1:123456789012:function:api", "api", false},
		{"an asset of a type with no id fallback named its id", "lb-1", "lb-1", false},
		{"a GCP project named by its number", "gcp:123456789012", "123456789012", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := FieldChange{AssetID: tc.id, Field: "name", OldValue: tc.old, NewValue: "web-2"}
			require.Equal(t, tc.want, FirstRecorded(c))
		})
	}
}

// A GitHub repo setting the collector writes only when read is unknown when a
// cut-short sync left it out, never removed; a key no such contract covers,
// and the same key on another asset type, still logs its removal.
func TestDiffFields_UnreadSettingIsNotRemoved(t *testing.T) {
	old := Asset{ID: "acme/app", Type: "github_repo", Metadata: map[string]string{
		"dependabot_alerts": "enabled", "has_security_policy": "true", "deploy_keys_write": "0", "default_branch": "main",
	}}
	for _, tc := range []struct {
		name string
		next Asset
		want []string
	}{
		{"unread settings are not changes", Asset{ID: "acme/app", Type: "github_repo", Metadata: map[string]string{"default_branch": "main"}}, nil},
		{"an ordinary key removed is still a change", Asset{ID: "acme/app", Type: "github_repo", Metadata: map[string]string{
			"dependabot_alerts": "enabled", "has_security_policy": "true", "deploy_keys_write": "0"}}, []string{"meta:default_branch"}},
		{"a read setting that changed is a change", Asset{ID: "acme/app", Type: "github_repo", Metadata: map[string]string{
			"dependabot_alerts": "disabled", "has_security_policy": "true", "deploy_keys_write": "0", "default_branch": "main"}}, []string{"meta:dependabot_alerts"}},
		{"the key on another type has no such contract", Asset{ID: "acme/app", Type: "gitlab_project", Metadata: map[string]string{"default_branch": "main"}},
			[]string{"meta:dependabot_alerts", "meta:deploy_keys_write", "meta:has_security_policy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, c := range DiffFields(old, tc.next) {
				got = append(got, c.Field)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// A history with a gap row is not complete.
func TestHistoryComplete(t *testing.T) {
	require.True(t, HistoryComplete([]FieldChange{{Field: "name"}}))
	require.False(t, HistoryComplete([]FieldChange{{Field: "name"}, HistoryGap("a", "not diffed")}))
}
