package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// fakeExceptions keeps exceptions like PGExceptionRepo: keyed on (control,
// check, resource), and re-marking keeps who made it and when.
type fakeExceptions struct {
	rows    []Exception
	listErr error
}

func (f *fakeExceptions) find(control, check, resource string) int {
	for i, e := range f.rows {
		if e.ControlID == control && e.CheckID == check && e.ResourceID == resource {
			return i
		}
	}
	return -1
}

func (f *fakeExceptions) Upsert(_ context.Context, e Exception) (Exception, error) {
	if i := f.find(e.ControlID, e.CheckID, e.ResourceID); i >= 0 {
		f.rows[i].Reason, f.rows[i].ExpiresAt = e.Reason, e.ExpiresAt
		return f.rows[i], nil
	}
	e.CreatedAt = time.Now()
	f.rows = append(f.rows, e)
	return e, nil
}

func (f *fakeExceptions) Get(_ context.Context, control, check, resource string) (Exception, error) {
	if i := f.find(control, check, resource); i >= 0 {
		return f.rows[i], nil
	}
	return Exception{}, ErrExceptionNotFound
}

func (f *fakeExceptions) Delete(_ context.Context, control, check, resource string) error {
	if i := f.find(control, check, resource); i >= 0 {
		f.rows = append(f.rows[:i], f.rows[i+1:]...)
		return nil
	}
	return ErrExceptionNotFound
}

func (f *fakeExceptions) List(context.Context) ([]Exception, error) { return f.rows, f.listErr }

type recordedAudit struct {
	action, targetType, targetID string
	details                      map[string]any
}

type fakeAudit struct{ rows []recordedAudit }

func (f *fakeAudit) Record(_ context.Context, action, targetType, targetID string, details map[string]any) {
	f.rows = append(f.rows, recordedAudit{action, targetType, targetID, details})
}

const albCheck = "aws-alb-internet-facing"

// albEstate is two internet-facing load balancers failing CIS-AWS-5.3, with
// inventory the check can evaluate, so with nothing failing the control passes.
func albEstate(t *testing.T, extra ...finding.Finding) (fakeFindings, *fakeInventory) {
	t.Helper()
	chk, ok := checks.Default().ByID(albCheck)
	require.True(t, ok)
	md := map[string]string{}
	for _, k := range chk.RequiredKeys {
		md[k] = "observed"
	}
	inv := &fakeInventory{samples: []asset.Asset{{Provider: chk.Provider, Type: chk.AssetType, Metadata: md}}}
	fs := []finding.Finding{
		{Source: "cspm", CheckID: albCheck, ResourceID: "nlb-ingress"},
		{Source: "cspm", CheckID: albCheck, ResourceID: "alb-api"},
	}
	return fakeFindings{findings: append(fs, extra...)}, inv
}

func intended(control, check, resource string, expires time.Time) Exception {
	return Exception{ControlID: control, CheckID: check, ResourceID: resource, Reason: "ingress by design", CreatedBy: "a@x", ExpiresAt: expires}
}

// TestCompute_IntendedExceptionSetsAResourceAside: an unexpired exception
// takes its resource out of its check's failure; the control passes only when
// nothing else fails it, and an expired one stops applying.
func TestCompute_IntendedExceptionSetsAResourceAside(t *testing.T) {
	later, earlier := time.Now().Add(24*time.Hour), time.Now().Add(-time.Minute)
	ex := func(res string, exp time.Time) Exception { return intended("CIS-AWS-5.3", albCheck, res, exp) }
	tests := []struct {
		name         string
		exc          []Exception
		extra        []finding.Finding
		want         string
		wantFailing  int
		wantKnown    bool
		wantIntended int
	}{
		{"no exception", nil, nil, StateFailing, 2, true, 0},
		{"one of two set aside", []Exception{ex("nlb-ingress", later)}, nil, StateFailing, 1, true, 1},
		{"both set aside", []Exception{ex("nlb-ingress", later), ex("alb-api", later)}, nil, StatePassing, 0, false, 2},
		{"an expired exception stops applying", []Exception{ex("nlb-ingress", earlier), ex("alb-api", later)}, nil, StateFailing, 1, true, 1},
		{"another control's exception does not apply",
			[]Exception{intended("CIS-AWS-4.1", albCheck, "nlb-ingress", later), intended("CIS-AWS-4.1", albCheck, "alb-api", later)}, nil, StateFailing, 2, true, 0},
		{"another check's exception does not apply",
			[]Exception{intended("CIS-AWS-5.3", "aws-ec2-public-ip", "nlb-ingress", later), intended("CIS-AWS-5.3", "aws-ec2-public-ip", "alb-api", later)}, nil, StateFailing, 2, true, 0},
		{"a finding naming no resource is never set aside",
			[]Exception{ex("nlb-ingress", later), ex("alb-api", later)},
			[]finding.Finding{{Source: "cspm", CheckID: albCheck}}, StateFailing, 0, false, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs, inv := albEstate(t, tt.extra...)
			svc := NewService(fs, inv, checks.Default(), freshFor(inv.samples)).WithExceptions(&fakeExceptions{rows: tt.exc}, &fakeAudit{})
			cov, err := svc.Compute(context.Background())
			require.NoError(t, err)
			st := statusOf(t, cov, "CIS-AWS-5.3")
			require.Equal(t, tt.want, st.State)
			require.Equal(t, tt.wantIntended, st.IntendedResources)
			if tt.want == StateFailing {
				require.Equal(t, tt.wantFailing, st.FailingResources)
				require.Equal(t, tt.wantKnown, st.FailingResourcesKnown)
				require.Equal(t, tt.wantFailing, st.FailingChecks[0].Resources, "the check counts what the control counts")
				require.Equal(t, tt.wantIntended, st.FailingChecks[0].Intended)
			}
			for _, e := range st.Exceptions {
				require.False(t, e.Expired(time.Now()), "an expired exception is not listed as applying")
			}
		})
	}
}

// TestCompute_AnExceptionCoversOneCheck: marking a bucket intended for one
// check never hides another failure of the same bucket, so a new public-write
// on a bucket marked for public-read still fails the control.
func TestCompute_AnExceptionCoversOneCheck(t *testing.T) {
	full := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}
	exc := &fakeExceptions{rows: []Exception{intended("CIS-AWS-2.1", "aws-s3-public-read", "bucket-b", time.Now().Add(time.Hour))}}
	state := func(fs ...finding.Finding) Status {
		t.Helper()
		cov, err := NewService(fakeFindings{findings: fs}, &fakeInventory{samples: []asset.Asset{full}}, checks.Default(), freshAWS()).
			WithExceptions(exc, &fakeAudit{}).Compute(context.Background())
		require.NoError(t, err)
		return statusOf(t, cov, "CIS-AWS-2.1")
	}
	read := finding.Finding{Source: "cspm", CheckID: "aws-s3-public-read", ResourceID: "bucket-b"}
	require.Equal(t, StatePassing, state(read).State, "the marked failure is set aside")

	st := state(read, finding.Finding{Source: "cspm", CheckID: "aws-s3-public-write", ResourceID: "bucket-b"})
	require.Equal(t, StateFailing, st.State, "the same bucket failing another check still fails the control")
	require.Equal(t, 1, st.FailingResources)
	require.Equal(t, 1, st.IntendedResources)
	require.Len(t, st.FailingChecks, 1)
	require.Equal(t, "aws-s3-public-write", st.FailingChecks[0].CheckID)
}

// TestCompute_ExceptedOnAStaleCloudIsNotPassing: setting every failing
// resource aside never makes a control pass on evidence its cloud cannot
// vouch for.
func TestCompute_ExceptedOnAStaleCloudIsNotPassing(t *testing.T) {
	fs, inv := albEstate(t)
	later := time.Now().Add(time.Hour)
	partial := conn(connector.TypeAWS, &syncedAt)
	partial.PartialStreak = 5
	svc := NewService(fs, inv, checks.Default(), &fakeConnectors{conns: []connector.Connector{partial}}).
		WithExceptions(&fakeExceptions{rows: []Exception{intended("CIS-AWS-5.3", albCheck, "nlb-ingress", later), intended("CIS-AWS-5.3", albCheck, "alb-api", later)}}, &fakeAudit{})
	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)
	st := statusOf(t, cov, "CIS-AWS-5.3")
	require.Equal(t, StateNotAssessed, st.State)
	require.False(t, st.Passing)
	require.Equal(t, 2, st.IntendedResources)
}

func TestCompute_UnreadExceptionsAreAnError(t *testing.T) {
	fs, inv := albEstate(t)
	svc := NewService(fs, inv, checks.Default(), freshFor(inv.samples)).
		WithExceptions(&fakeExceptions{listErr: errors.New("pg down")}, &fakeAudit{})
	_, err := svc.Compute(context.Background())
	require.ErrorContains(t, err, "pg down")
}

func TestMarkIntended(t *testing.T) {
	later := time.Now().Add(30 * 24 * time.Hour)
	fs, inv := albEstate(t)
	newSvc := func() (*Service, *fakeExceptions, *fakeAudit) {
		store, audit := &fakeExceptions{}, &fakeAudit{}
		return NewService(fs, inv, checks.Default(), freshFor(inv.samples)).WithExceptions(store, audit), store, audit
	}
	errCases := []struct {
		name                     string
		control, check, resource string
		reason                   string
		expires                  time.Time
		want                     error
	}{
		{"unknown control", "NOPE", albCheck, "nlb-ingress", "r", later, ErrUnknownControl},
		{"no check", "CIS-AWS-5.3", "", "nlb-ingress", "r", later, ErrCheckNotInControl},
		{"a check of another control", "CIS-AWS-5.3", "aws-ec2-public-ip", "nlb-ingress", "r", later, ErrCheckNotInControl},
		{"no resource", "CIS-AWS-5.3", albCheck, " ", "r", later, ErrMissingResource},
		{"no reason", "CIS-AWS-5.3", albCheck, "nlb-ingress", "  ", later, ErrMissingReason},
		{"no expiry", "CIS-AWS-5.3", albCheck, "nlb-ingress", "r", time.Time{}, suppress.ErrMissingExpiry},
		{"past expiry", "CIS-AWS-5.3", albCheck, "nlb-ingress", "r", time.Now().Add(-time.Hour), suppress.ErrExpiryInPast},
		{"expiry over a year", "CIS-AWS-5.3", albCheck, "nlb-ingress", "r", time.Now().Add(400 * 24 * time.Hour), suppress.ErrExpiryTooFar},
		{"a resource the check does not fail on", "CIS-AWS-5.3", albCheck, "alb-elsewhere", "r", later, ErrResourceNotFailing},
	}
	for _, tt := range errCases {
		t.Run(tt.name, func(t *testing.T) {
			svc, store, audit := newSvc()
			_, err := svc.MarkIntended(context.Background(), tt.control, tt.check, tt.resource, tt.reason, "a@x", tt.expires)
			require.ErrorIs(t, err, tt.want)
			require.Empty(t, store.rows, "nothing is stored on a refusal")
			require.Empty(t, audit.rows, "nothing is audited on a refusal")
		})
	}

	svc, store, audit := newSvc()
	e, err := svc.MarkIntended(context.Background(), "CIS-AWS-5.3", albCheck, " nlb-ingress ", " ingress by design ", "a@x", later)
	require.NoError(t, err)
	require.Equal(t, "nlb-ingress", e.ResourceID)
	require.Equal(t, albCheck, e.CheckID)
	require.Equal(t, "ingress by design", e.Reason)
	require.Equal(t, "a@x", e.CreatedBy)
	require.Len(t, store.rows, 1)
	require.Equal(t, AuditActionExceptionCreate, audit.rows[0].action)
	require.Equal(t, "CIS-AWS-5.3 "+albCheck+" nlb-ingress", audit.rows[0].targetID)
	require.NotContains(t, audit.rows[0].details, "previous_expires_at")

	// Re-marking keeps who marked it first and records the previous expiry.
	renewed := later.Add(24 * time.Hour)
	e, err = svc.MarkIntended(context.Background(), "CIS-AWS-5.3", albCheck, "nlb-ingress", "still ingress", "b@x", renewed)
	require.NoError(t, err)
	require.Equal(t, "a@x", e.CreatedBy)
	require.True(t, renewed.Equal(e.ExpiresAt))
	require.Equal(t, later.UTC().Format(time.RFC3339), audit.rows[1].details["previous_expires_at"])
	require.Equal(t, "ingress by design", audit.rows[1].details["previous_reason"])

	require.NoError(t, svc.RevokeIntended(context.Background(), "CIS-AWS-5.3", albCheck, "nlb-ingress"))
	require.Empty(t, store.rows)
	require.Equal(t, AuditActionExceptionRevoke, audit.rows[2].action)
	require.ErrorIs(t, svc.RevokeIntended(context.Background(), "CIS-AWS-5.3", albCheck, "nlb-ingress"), ErrExceptionNotFound)
	require.Len(t, audit.rows, 3, "a revoke that removed nothing is not audited")
	for _, bad := range [][3]string{{"", albCheck, "x"}, {"NOPE", albCheck, "x"}, {"CIS-AWS-5.3", "", "x"}, {"CIS-AWS-5.3", "nope", "x"}, {"CIS-AWS-5.3", albCheck, ""}} {
		require.Error(t, svc.RevokeIntended(context.Background(), bad[0], bad[1], bad[2]), "%v", bad)
	}

	_, err = NewService(fs, inv, checks.Default(), freshAWS()).MarkIntended(context.Background(), "CIS-AWS-5.3", albCheck, "nlb-ingress", "r", "a@x", later)
	require.Error(t, err, "without a store nothing can be marked")
}

// The chat reads Coverage as JSON: who made an exception (an email) is not in it.
func TestException_JSONLeavesTheCreatorOut(t *testing.T) {
	raw, err := json.Marshal(Status{Exceptions: []Exception{intended("CIS-AWS-5.3", albCheck, "nlb-ingress", time.Now())}})
	require.NoError(t, err)
	require.NotContains(t, string(raw), "a@x")
	require.Contains(t, string(raw), `"check_id":"`+albCheck+`"`)
}

func TestHandler_MarkIntendedMapsErrors(t *testing.T) {
	fs, inv := albEstate(t)
	svc := NewService(fs, inv, checks.Default(), freshFor(inv.samples)).WithExceptions(&fakeExceptions{}, &fakeAudit{})
	h := NewHandler(svc)
	post := func(body string) int {
		rec := httptest.NewRecorder()
		h.MarkIntended(rec, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions", strings.NewReader(body)))
		return rec.Code
	}
	exp := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	base := `"control_id":"CIS-AWS-5.3","check_id":"` + albCheck + `"`
	require.Equal(t, http.StatusCreated, post(`{`+base+`,"resource_id":"nlb-ingress","reason":"ingress","expires_at":"`+exp+`"}`))
	require.Equal(t, http.StatusConflict, post(`{`+base+`,"resource_id":"elsewhere","reason":"ingress","expires_at":"`+exp+`"}`))
	require.Equal(t, http.StatusBadRequest, post(`{"control_id":"CIS-AWS-5.3","resource_id":"nlb-ingress","reason":"ingress","expires_at":"`+exp+`"}`), "no check")
	require.Equal(t, http.StatusBadRequest, post(`{`+base+`,"resource_id":"nlb-ingress","reason":"ingress"}`))
	require.Equal(t, http.StatusBadRequest, post(`{`+base+`,"resource_id":"nlb-ingress","expires_at":"`+exp+`"}`))
	require.Equal(t, http.StatusBadRequest, post(`not json`))

	del := func(q string) int {
		rec := httptest.NewRecorder()
		h.RevokeIntended(rec, httptest.NewRequest(http.MethodDelete, "/api/compliance/exceptions?"+q, nil))
		return rec.Code
	}
	require.Equal(t, http.StatusBadRequest, del("resource_id=nlb-ingress"), "no control")
	require.Equal(t, http.StatusBadRequest, del("control_id=NOPE&check_id="+albCheck+"&resource_id=nlb-ingress"))
	require.Equal(t, http.StatusBadRequest, del("control_id=CIS-AWS-5.3&resource_id=nlb-ingress"), "no check")
	require.Equal(t, http.StatusBadRequest, del("control_id=CIS-AWS-5.3&check_id="+albCheck), "no resource")
	require.Equal(t, http.StatusNotFound, del("control_id=CIS-AWS-5.3&check_id="+albCheck+"&resource_id=missing"))
	require.Equal(t, http.StatusNoContent, del("control_id=CIS-AWS-5.3&check_id="+albCheck+"&resource_id=nlb-ingress"))
}
