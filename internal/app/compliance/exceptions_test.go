package compliance

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/checks"
)

type fakeExceptions struct {
	rows    []Exception
	listErr error
	deleted [][2]string
}

func (f *fakeExceptions) Upsert(_ context.Context, e Exception) (Exception, error) {
	e.CreatedAt = time.Now()
	f.rows = append(f.rows, e)
	return e, nil
}

func (f *fakeExceptions) Delete(_ context.Context, controlID, resourceID string) error {
	for i, e := range f.rows {
		if e.ControlID == controlID && e.ResourceID == resourceID {
			f.rows = append(f.rows[:i], f.rows[i+1:]...)
			f.deleted = append(f.deleted, [2]string{controlID, resourceID})
			return nil
		}
	}
	return ErrExceptionNotFound
}

func (f *fakeExceptions) List(context.Context) ([]Exception, error) { return f.rows, f.listErr }

type recordedAudit struct{ action, targetType, targetID string }

type fakeAudit struct{ rows []recordedAudit }

func (f *fakeAudit) Record(_ context.Context, action, targetType, targetID string, _ map[string]any) {
	f.rows = append(f.rows, recordedAudit{action, targetType, targetID})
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

func intended(control, resource string, expires time.Time) Exception {
	return Exception{ControlID: control, ResourceID: resource, Reason: "ingress by design", CreatedBy: "a@x", ExpiresAt: expires}
}

// TestCompute_IntendedExceptionSetsAResourceAside: an unexpired exception
// takes its resource out of the control's failure; the control passes only
// when nothing else fails it, and an expired one stops applying.
func TestCompute_IntendedExceptionSetsAResourceAside(t *testing.T) {
	later, earlier := time.Now().Add(24*time.Hour), time.Now().Add(-time.Minute)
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
		{"one of two set aside", []Exception{intended("CIS-AWS-5.3", "nlb-ingress", later)}, nil, StateFailing, 1, true, 1},
		{"both set aside", []Exception{intended("CIS-AWS-5.3", "nlb-ingress", later), intended("CIS-AWS-5.3", "alb-api", later)}, nil, StatePassing, 0, false, 2},
		{"an expired exception stops applying", []Exception{intended("CIS-AWS-5.3", "nlb-ingress", earlier), intended("CIS-AWS-5.3", "alb-api", later)}, nil, StateFailing, 1, true, 1},
		{"another control's exception does not apply", []Exception{intended("CIS-AWS-4.1", "nlb-ingress", later), intended("CIS-AWS-4.1", "alb-api", later)}, nil, StateFailing, 2, true, 0},
		{"a finding naming no resource is never set aside",
			[]Exception{intended("CIS-AWS-5.3", "nlb-ingress", later), intended("CIS-AWS-5.3", "alb-api", later)},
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
			}
			for _, e := range st.Exceptions {
				require.False(t, e.Expired(time.Now()), "an expired exception is not listed as applying")
			}
		})
	}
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
		name              string
		control, resource string
		reason            string
		expires           time.Time
		want              error
	}{
		{"unknown control", "NOPE", "nlb-ingress", "r", later, ErrUnknownControl},
		{"no resource", "CIS-AWS-5.3", " ", "r", later, ErrMissingResource},
		{"no reason", "CIS-AWS-5.3", "nlb-ingress", "  ", later, ErrMissingReason},
		{"no expiry", "CIS-AWS-5.3", "nlb-ingress", "r", time.Time{}, suppress.ErrMissingExpiry},
		{"past expiry", "CIS-AWS-5.3", "nlb-ingress", "r", time.Now().Add(-time.Hour), suppress.ErrExpiryInPast},
		{"expiry over a year", "CIS-AWS-5.3", "nlb-ingress", "r", time.Now().Add(400 * 24 * time.Hour), suppress.ErrExpiryTooFar},
		{"a resource the control does not fail on", "CIS-AWS-5.3", "alb-elsewhere", "r", later, ErrResourceNotFailing},
		{"a resource another control fails on", "CIS-AWS-4.1", "nlb-ingress", "r", later, ErrResourceNotFailing},
	}
	for _, tt := range errCases {
		t.Run(tt.name, func(t *testing.T) {
			svc, store, audit := newSvc()
			_, err := svc.MarkIntended(context.Background(), tt.control, tt.resource, tt.reason, "a@x", tt.expires)
			require.ErrorIs(t, err, tt.want)
			require.Empty(t, store.rows, "nothing is stored on a refusal")
			require.Empty(t, audit.rows, "nothing is audited on a refusal")
		})
	}

	svc, store, audit := newSvc()
	e, err := svc.MarkIntended(context.Background(), "CIS-AWS-5.3", " nlb-ingress ", " ingress by design ", "a@x", later)
	require.NoError(t, err)
	require.Equal(t, "nlb-ingress", e.ResourceID)
	require.Equal(t, "ingress by design", e.Reason)
	require.Equal(t, "a@x", e.CreatedBy)
	require.Len(t, store.rows, 1)
	require.Equal(t, []recordedAudit{{AuditActionExceptionCreate, AuditTargetException, "CIS-AWS-5.3 nlb-ingress"}}, audit.rows)

	require.NoError(t, svc.RevokeIntended(context.Background(), "CIS-AWS-5.3", "nlb-ingress"))
	require.Empty(t, store.rows)
	require.Equal(t, AuditActionExceptionRevoke, audit.rows[1].action)
	require.ErrorIs(t, svc.RevokeIntended(context.Background(), "CIS-AWS-5.3", "nlb-ingress"), ErrExceptionNotFound)
	require.Len(t, audit.rows, 2, "a revoke that removed nothing is not audited")

	_, err = NewService(fs, inv, checks.Default(), freshAWS()).MarkIntended(context.Background(), "CIS-AWS-5.3", "nlb-ingress", "r", "a@x", later)
	require.Error(t, err, "without a store nothing can be marked")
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
	require.Equal(t, http.StatusCreated, post(`{"control_id":"CIS-AWS-5.3","resource_id":"nlb-ingress","reason":"ingress","expires_at":"`+exp+`"}`))
	require.Equal(t, http.StatusConflict, post(`{"control_id":"CIS-AWS-5.3","resource_id":"elsewhere","reason":"ingress","expires_at":"`+exp+`"}`))
	require.Equal(t, http.StatusBadRequest, post(`{"control_id":"CIS-AWS-5.3","resource_id":"nlb-ingress","reason":"ingress"}`))
	require.Equal(t, http.StatusBadRequest, post(`{"control_id":"CIS-AWS-5.3","resource_id":"nlb-ingress","expires_at":"`+exp+`"}`))
	require.Equal(t, http.StatusBadRequest, post(`not json`))

	rec := httptest.NewRecorder()
	h.RevokeIntended(rec, httptest.NewRequest(http.MethodDelete, "/api/compliance/exceptions?control_id=CIS-AWS-5.3&resource_id=missing", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
	rec = httptest.NewRecorder()
	h.RevokeIntended(rec, httptest.NewRequest(http.MethodDelete, "/api/compliance/exceptions?control_id=CIS-AWS-5.3&resource_id=nlb-ingress", nil))
	require.Equal(t, http.StatusNoContent, rec.Code)
}
