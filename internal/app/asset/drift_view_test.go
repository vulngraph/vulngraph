package asset

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var viewNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// viewWindow is a window of churn plus the changes that matter: 30 volumes
// (one with findings), 20 autoscaler nodes in another account, one new
// exposure and one changed asset.
func viewWindow() DriftWindow {
	var es []DriftEvent
	for i := range 30 {
		e := driftEv(DriftKindNewAsset, "ebs_volume", fmt.Sprintf("vol-0%016x", i+1), viewNow.Add(-time.Duration(i)*time.Minute))
		if i == 0 {
			e.FindingsCount, e.MaxScore = 3, 40
		}
		es = append(es, e)
	}
	for i := range 20 {
		e := driftEv(DriftKindNewAsset, "ec2_instance", fmt.Sprintf("ip-10-0-%d-%d.us-east-2.compute.internal", i, i+7), viewNow.Add(-time.Duration(i)*time.Second))
		e.AccountID = "222222222222"
		es = append(es, e)
	}
	unread := driftEv(DriftKindNewAsset, "lambda_function", "acme-handler", viewNow)
	unread.FindingsKnown, unread.ScoreKnown = false, false
	es = append(es, unread)
	exposed := driftEv(DriftKindNewExposure, "ec2_instance", "bastion", viewNow)
	exposed.PublicIP = "203.0.113.7"
	changed := driftEv(DriftKindChanged, "load_balancer", "acme-public", viewNow)
	changed.Region = "eu-west-1"
	return DriftWindow{Events: append(es, exposed, changed), Complete: true, Since: 24 * time.Hour}
}

func facetCount(fs []DriftFacet, v string) int {
	for _, f := range fs {
		if f.Value == v {
			return f.Count
		}
	}
	return 0
}

func TestBuildDriftView_GroupsChurnAndCountsExactly(t *testing.T) {
	v := buildDriftView(viewWindow(), nil, DriftViewQuery{}, viewNow)
	require.True(t, v.Complete)
	require.Equal(t, 53, v.Scanned)
	require.Equal(t, 53, v.Total)
	require.Equal(t, 0, v.Hidden)
	require.Equal(t, 5, v.GroupsTotal, "53 changes read as 5 rows")
	require.Equal(t, DriftKindNewExposure, v.Groups[0].Kind)
	require.Equal(t, 51, facetCount(v.ByKind, string(DriftKindNewAsset)))
	require.Equal(t, 31, facetCount(v.AssetTypes, "ebs_volume")+facetCount(v.AssetTypes, "load_balancer"))
	require.Equal(t, 20, facetCount(v.Accounts, "222222222222"))
}

// A facet counts with every other filter applied but its own, so choosing a
// value shows the count it promised and the other values stay choosable.
func TestBuildDriftView_FacetsIgnoreTheirOwnFilter(t *testing.T) {
	v := buildDriftView(viewWindow(), nil, DriftViewQuery{AssetTypes: []string{"ebs_volume"}}, viewNow)
	require.Equal(t, 30, v.Total)
	require.Equal(t, 30, facetCount(v.AssetTypes, "ebs_volume"))
	require.Equal(t, 21, facetCount(v.AssetTypes, "ec2_instance"), "the type facet still offers the other types")
	require.Equal(t, 0, facetCount(v.Accounts, "222222222222"), "the account facet counts only volumes")
	require.Equal(t, 30, facetCount(v.ByKind, string(DriftKindNewAsset)))

	v = buildDriftView(viewWindow(), nil, DriftViewQuery{Kind: DriftKindNewExposure}, viewNow)
	require.Equal(t, 1, v.Total)
	require.Equal(t, 51, facetCount(v.ByKind, string(DriftKindNewAsset)), "by_kind ignores the kind filter")
}

func TestBuildDriftView_Filters(t *testing.T) {
	w := viewWindow()
	for name, tc := range map[string]struct {
		q    DriftViewQuery
		want int
	}{
		"has findings":     {DriftViewQuery{HasFindings: true}, 2},
		"exposed":          {DriftViewQuery{Exposed: true}, 1},
		"search name":      {DriftViewQuery{Search: "BASTION"}, 1},
		"search ip":        {DriftViewQuery{Search: "203.0.113"}, 1},
		"region":           {DriftViewQuery{Regions: []string{"eu-west-1"}}, 1},
		"provider":         {DriftViewQuery{Providers: []string{"gcp"}}, 0},
		"account any of":   {DriftViewQuery{Accounts: []string{"222222222222", "333333333333"}}, 20},
		"types any of":     {DriftViewQuery{AssetTypes: []string{"ec2_instance", "load_balancer"}}, 22},
		"scope":            {DriftViewQuery{InScope: func(a string) bool { return a == "222222222222" }}, 20},
		"kind and account": {DriftViewQuery{Kind: DriftKindNewExposure, Accounts: []string{"222222222222"}}, 0},
	} {
		v := buildDriftView(w, nil, tc.q, viewNow)
		require.Equal(t, tc.want, v.Total, name)
	}
	scoped := buildDriftView(w, nil, DriftViewQuery{InScope: func(a string) bool { return a == "222222222222" }}, viewNow)
	require.Equal(t, 20, scoped.Scanned, "a change outside the scope is not even scanned")
	require.Len(t, scoped.Accounts, 1)
}

// A mute hides from the view and is counted: hidden says how many matching
// changes it hides, show_hidden lists them marked, and mute_hits says what
// each rule hides over the window.
func TestBuildDriftView_MutesHideAndAreCounted(t *testing.T) {
	future := viewNow.Add(time.Hour)
	past := viewNow.Add(-time.Hour)
	mutes := []DriftMute{
		{ID: "m-vol", AssetType: "ebs_volume", NameMask: "vol-#", ExpiresAt: future},
		{ID: "m-old", AssetType: "ec2_instance", ExpiresAt: past},
	}
	v := buildDriftView(viewWindow(), mutes, DriftViewQuery{}, viewNow)
	require.Equal(t, 23, v.Total)
	require.Equal(t, 30, v.Hidden)
	require.Equal(t, 53, v.Scanned)
	require.Equal(t, []DriftMuteHit{{ID: "m-vol", Hidden: 30}}, v.MuteHits, "an expired mute hides nothing and is not counted")
	require.Equal(t, 0, facetCount(v.AssetTypes, "ebs_volume"))

	v = buildDriftView(viewWindow(), mutes, DriftViewQuery{Regions: []string{"eu-west-1"}}, viewNow)
	require.Equal(t, 0, v.Hidden, "hidden counts only the changes the filters match")
	require.Equal(t, []DriftMuteHit{{ID: "m-vol", Hidden: 0}}, v.MuteHits, "mute_hits uses the header's filters, so it sums to hidden")

	// A scoped caller is told how many changes have no known account.
	w := viewWindow()
	w.Events = append(w.Events, DriftEvent{Kind: DriftKindNewAsset, AssetID: "orphan", AssetType: ""})
	v = buildDriftView(w, nil, DriftViewQuery{InScope: func(string) bool { return true }}, viewNow)
	require.Equal(t, 1, v.UnknownAccount)
	require.Equal(t, 53, v.Total)

	// Showing the hidden ones lists them; total and hidden never overlap.
	v = buildDriftView(viewWindow(), mutes, DriftViewQuery{ShowHidden: true, Flat: true, Limit: 500}, viewNow)
	require.Equal(t, 23, v.Total)
	require.Equal(t, 30, v.Hidden)
	require.Equal(t, 53, v.EventsTotal)
	require.Equal(t, 30, facetCount(v.AssetTypes, "ebs_volume"))
	marked := 0
	for _, e := range v.Events {
		if e.HiddenBy == "m-vol" {
			marked++
		}
	}
	require.Equal(t, 30, marked)

	v = buildDriftView(viewWindow(), mutes, DriftViewQuery{ShowHidden: true}, viewNow)
	for _, g := range v.Groups {
		if g.AssetType == "ebs_volume" {
			require.Equal(t, g.Count, g.Hidden)
		}
	}
}

func TestDriftMuteMatches(t *testing.T) {
	vol := driftEv(DriftKindNewAsset, "ebs_volume", "vol-0abc123def", viewNow)
	exposed := driftEv(DriftKindNewExposure, "ebs_volume", "vol-0abc123def", viewNow)
	for name, tc := range map[string]struct {
		m    DriftMute
		e    DriftEvent
		want bool
	}{
		"whole type":                    {DriftMute{AssetType: "ebs_volume"}, vol, true},
		"other type":                    {DriftMute{AssetType: "iam_role"}, vol, false},
		"mask":                          {DriftMute{AssetType: "ebs_volume", NameMask: "vol-#"}, vol, true},
		"exact name":                    {DriftMute{AssetType: "ebs_volume", Name: "vol-0abc123def"}, vol, true},
		"exact name miss":               {DriftMute{AssetType: "ebs_volume", Name: "vol-0abc123dee"}, vol, false},
		"glob":                          {DriftMute{AssetType: "ebs_volume", NameGlob: "vol-*"}, vol, true},
		"mask miss":                     {DriftMute{AssetType: "ebs_volume", NameMask: "snap-#"}, vol, false},
		"account":                       {DriftMute{AssetType: "ebs_volume", AccountID: "111111111111"}, vol, true},
		"other account":                 {DriftMute{AssetType: "ebs_volume", AccountID: "999999999999"}, vol, false},
		"region":                        {DriftMute{AssetType: "ebs_volume", Region: "eu-west-1"}, vol, false},
		"provider":                      {DriftMute{AssetType: "ebs_volume", Provider: "aws"}, vol, true},
		"kind":                          {DriftMute{AssetType: "ebs_volume", Kind: DriftKindChanged}, vol, false},
		"no kind never hides exposure":  {DriftMute{AssetType: "ebs_volume"}, exposed, false},
		"exposure only when named":      {DriftMute{AssetType: "ebs_volume", Kind: DriftKindNewExposure}, exposed, true},
		"nameless asset matches its id": {DriftMute{AssetType: "ebs_volume", NameMask: "id-#"}, DriftEvent{Kind: DriftKindNewAsset, AssetType: "ebs_volume", AssetID: "id-1"}, true},
	} {
		require.Equal(t, tc.want, tc.m.Matches(tc.e), name)
	}
}

func TestBuildDriftView_GroupMembersAndPaging(t *testing.T) {
	w := viewWindow()
	v := buildDriftView(w, nil, DriftViewQuery{}, viewNow)
	var volKey string
	for _, g := range v.Groups {
		if g.AssetType == "ebs_volume" {
			volKey = g.Key
		}
	}
	require.NotEmpty(t, volKey)

	page := buildDriftView(w, nil, DriftViewQuery{Group: volKey, Flat: true, Limit: 10, Offset: 25}, viewNow)
	require.Equal(t, 30, page.EventsTotal)
	require.Len(t, page.Events, 5)
	require.Empty(t, page.Groups)

	// Expanding any row lists exactly the changes its count counted.
	for _, g := range v.Groups {
		members := buildDriftView(w, nil, DriftViewQuery{Group: g.Key, Flat: true, Limit: 500}, viewNow)
		require.Equal(t, g.Count, members.EventsTotal, g.Pattern)
	}

	flat := buildDriftView(w, nil, DriftViewQuery{Flat: true, Limit: 10}, viewNow)
	require.Equal(t, 53, flat.EventsTotal)
	require.Len(t, flat.Events, 10)

	past := buildDriftView(w, nil, DriftViewQuery{Flat: true, Offset: 100}, viewNow)
	require.Empty(t, past.Events)
	require.Equal(t, 53, past.EventsTotal)

	groups := buildDriftView(w, nil, DriftViewQuery{Limit: 1, Offset: 1}, viewNow)
	require.Equal(t, 5, groups.GroupsTotal)
	require.Len(t, groups.Groups, 1)
}

// A window cut at the ceiling says so, so no count reads as the total.
func TestBuildDriftView_IncompleteWindowSaysSo(t *testing.T) {
	w := viewWindow()
	w.Complete = false
	require.False(t, buildDriftView(w, nil, DriftViewQuery{}, viewNow).Complete)
}

func TestDriftMuteValidate(t *testing.T) {
	soon, late, gone := viewNow.Add(30*24*time.Hour), viewNow.Add(400*24*time.Hour), viewNow.Add(-time.Minute)
	long := strings.Repeat("a", 300)
	for name, tc := range map[string]struct {
		m       DriftMute
		confirm bool
		want    error
	}{
		"type only":          {DriftMute{AssetType: "ebs_volume", ExpiresAt: soon}, false, nil},
		"full":               {DriftMute{AssetType: "iam_role", Kind: DriftKindNewAsset, AccountID: "111111111111", NameGlob: "acme-*-Role", ExpiresAt: soon}, false, nil},
		"no type":            {DriftMute{NameMask: "vol-#", ExpiresAt: soon}, false, ErrDriftMuteInvalid},
		"bad kind":           {DriftMute{AssetType: "ebs_volume", Kind: "exposed", ExpiresAt: soon}, false, ErrDriftMuteInvalid},
		"no expiry":          {DriftMute{AssetType: "ebs_volume"}, false, ErrDriftMuteInvalid},
		"expired":            {DriftMute{AssetType: "ebs_volume", ExpiresAt: gone}, false, ErrDriftMuteInvalid},
		"over a year":        {DriftMute{AssetType: "ebs_volume", ExpiresAt: late}, false, ErrDriftMuteInvalid},
		"pattern too big":    {DriftMute{AssetType: "ebs_volume", NameGlob: long, ExpiresAt: soon}, false, ErrDriftMuteInvalid},
		"only wildcards":     {DriftMute{AssetType: "ebs_volume", NameGlob: "*-*", ExpiresAt: soon}, false, ErrDriftMuteInvalid},
		"two name fields":    {DriftMute{AssetType: "ebs_volume", Name: "a", NameMask: "a-#", ExpiresAt: soon}, false, ErrDriftMuteInvalid},
		"exposure anywhere":  {DriftMute{AssetType: "ec2_instance", Kind: DriftKindNewExposure, ExpiresAt: soon}, true, ErrDriftMuteInvalid},
		"exposure unconfirm": {DriftMute{AssetType: "ec2_instance", Kind: DriftKindNewExposure, AccountID: "111111111111", ExpiresAt: soon}, false, ErrDriftMuteUnconfirmed},
		"exposure confirmed": {DriftMute{AssetType: "ec2_instance", Kind: DriftKindNewExposure, AccountID: "111111111111", ExpiresAt: soon}, true, nil},
	} {
		err := tc.m.Validate(viewNow, tc.confirm)
		if tc.want == nil {
			require.NoError(t, err, name)
		} else {
			require.ErrorIs(t, err, tc.want, name)
		}
	}
	m := DriftMute{AssetType: " ebs_volume ", AccountID: " 111111111111 ", Region: " us-east-2 ", Provider: " aws ", ExpiresAt: soon}
	require.NoError(t, m.Validate(viewNow, false))
	require.Equal(t, DriftMute{AssetType: "ebs_volume", AccountID: "111111111111", Region: "us-east-2", Provider: "aws", ExpiresAt: soon}, m, "every field is trimmed")
}

// A scoped caller sees only the rules that can touch its accounts.
func TestBuildDriftView_ScopedMuteHits(t *testing.T) {
	soon := viewNow.Add(time.Hour)
	mutes := []DriftMute{
		{ID: "mine", AssetType: "ec2_instance", AccountID: "222222222222", ExpiresAt: soon},
		{ID: "theirs", AssetType: "ebs_volume", AccountID: "111111111111", ExpiresAt: soon},
		{ID: "any", AssetType: "load_balancer", ExpiresAt: soon},
	}
	v := buildDriftView(viewWindow(), mutes, DriftViewQuery{InScope: func(a string) bool { return a == "222222222222" }}, viewNow)
	require.Equal(t, []DriftMuteHit{{ID: "mine", Hidden: 20}}, v.MuteHits, "a rule hiding nothing of the caller's is not named")
}
