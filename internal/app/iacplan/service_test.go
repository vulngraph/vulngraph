package iacplan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeAudit struct{ rows []map[string]any }

func (f *fakeAudit) Record(_ context.Context, _, _, _ string, d map[string]any) {
	f.rows = append(f.rows, d)
}

type fakeLimiter struct{ deny bool }

func (f fakeLimiter) Allow(string) (bool, time.Duration) { return !f.deny, 0 }

const plan = `{"format_version":"1.2","resource_changes":[
 {"address":"aws_db_instance.db","mode":"managed","type":"aws_db_instance","name":"db",
  "change":{"actions":["create"],"after":{"publicly_accessible":true,"password":"hunter2"},"after_sensitive":{"password":true}}}]}`

var ciKey = Principal{KeyID: "k1", Scope: "iac", OwnerRole: "admin"}

func TestSubmit_JudgesThePlanAndFailsOnThreshold(t *testing.T) {
	audit := &fakeAudit{}
	svc := NewService(audit, fakeLimiter{})

	res, err := svc.Submit(context.Background(), ciKey, strings.NewReader(plan), "low")
	require.NoError(t, err)
	require.True(t, res.Failed)
	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.CheckID)
		require.Equal(t, "aws_db_instance.db", f.Resource)
	}
	require.Contains(t, ids, "aws-rds-publicly-accessible")
	require.Positive(t, res.Unknown)

	require.Len(t, audit.rows, 1)
	for _, v := range audit.rows[0] {
		require.NotContains(t, fmt.Sprint(v), "hunter2")
		require.NotContains(t, fmt.Sprint(v), "aws_db_instance")
	}

	res, err = svc.Submit(context.Background(), ciKey, strings.NewReader(plan), "")
	require.NoError(t, err)
	require.False(t, res.Failed, "no threshold, no verdict")
}

func TestSubmit_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		p      Principal
		limit  bool
		body   string
		failOn string
		want   error
	}{
		"session user":      {Principal{UserID: "u"}, false, plan, "", ErrForbidden},
		"read key":          {Principal{KeyID: "k", Scope: "read", OwnerRole: "admin"}, false, plan, "", ErrForbidden},
		"demoted owner":     {Principal{KeyID: "k", Scope: "iac", OwnerRole: "analyst"}, false, plan, "", ErrForbidden},
		"over budget":       {ciKey, true, plan, "", ErrRateLimited},
		"not a plan":        {ciKey, false, `{"hello":1}`, "", ErrInvalid},
		"unknown threshold": {ciKey, false, plan, "severe", ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			audit := &fakeAudit{}
			_, err := NewService(audit, fakeLimiter{deny: tc.limit}).Submit(context.Background(), tc.p, strings.NewReader(tc.body), tc.failOn)
			require.True(t, errors.Is(err, tc.want), "%v", err)
			require.Len(t, audit.rows, 1)
			require.Equal(t, OutcomeRejected, audit.rows[0]["outcome"])
		})
	}
}

// Every plan slot in use refuses the next plan rather than decoding it.
func TestSubmit_BusyWhenEverySlotIsInUse(t *testing.T) {
	svc := NewService(&fakeAudit{}, fakeLimiter{})
	for range maxConcurrentPlans {
		svc.slots <- struct{}{}
	}
	_, err := svc.Submit(context.Background(), ciKey, strings.NewReader(plan), "")
	require.ErrorIs(t, err, ErrBusy)
	<-svc.slots
	_, err = svc.Submit(context.Background(), ciKey, strings.NewReader(plan), "")
	require.NoError(t, err)
}

// Secrets in a planned resource — a sensitive Lambda environment variable,
// unmarked user_data — never reach the result or the audit row.
func TestSubmit_SecretsNeverLeave(t *testing.T) {
	body := `{"format_version":"1.2","resource_changes":[
 {"mode":"managed","type":"aws_lambda_function","name":"f","change":{"actions":["create"],
  "after":{"runtime":"python3.6","environment":[{"variables":{"DB_PASSWORD":"lambda-s3cr3t","MODE":"prod"}}]},
  "after_sensitive":{"environment":[{"variables":{"DB_PASSWORD":true}}]}}},
 {"mode":"managed","type":"aws_instance","name":"i","change":{"actions":["create"],
  "after":{"user_data":"export TOKEN=userdata-s3cr3t","associate_public_ip_address":true}}}]}`
	audit := &fakeAudit{}
	res, err := NewService(audit, fakeLimiter{}).Submit(context.Background(), ciKey, strings.NewReader(body), "low")
	require.NoError(t, err)
	out := fmt.Sprintf("%+v %+v", res, audit.rows)
	require.NotContains(t, out, "lambda-s3cr3t")
	require.NotContains(t, out, "userdata-s3cr3t")
	require.NotEmpty(t, res.Findings, "the plan is still judged")
}

// A body that exceeds the route's limit is refused as too large before any
// slot is taken.
func TestSubmit_TooLargeBeforeASlot(t *testing.T) {
	svc := NewService(&fakeAudit{}, fakeLimiter{})
	for range maxConcurrentPlans {
		svc.slots <- struct{}{}
	}
	rec := httptest.NewRecorder()
	body := http.MaxBytesReader(rec, io.NopCloser(strings.NewReader(plan)), 10)
	_, err := svc.Submit(context.Background(), ciKey, body, "")
	require.ErrorIs(t, err, ErrTooLarge, "read and bounded first, even with every slot in use")
}

// Every body buffer in use refuses the next plan before its body is read.
func TestSubmit_BusyWhenEveryBufferIsInUse(t *testing.T) {
	svc := NewService(&fakeAudit{}, fakeLimiter{})
	for range maxBufferedPlans {
		svc.buffers <- struct{}{}
	}
	read := false
	body := readFunc(func(p []byte) (int, error) { read = true; return 0, io.EOF })
	_, err := svc.Submit(context.Background(), ciKey, body, "")
	require.ErrorIs(t, err, ErrBusy)
	require.False(t, read, "a refused plan is not read")
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

// One key holds at most its share of the body buffers; another key still
// gets one.
func TestSubmit_OneKeyCannotHoldEveryBuffer(t *testing.T) {
	svc := NewService(&fakeAudit{}, fakeLimiter{})
	for range maxBufferedPlansPerKey {
		require.True(t, svc.takeBuffer(ciKey.KeyID))
	}
	_, err := svc.Submit(context.Background(), ciKey, strings.NewReader(plan), "")
	require.ErrorIs(t, err, ErrBusy)
	other := Principal{KeyID: "k2", Scope: "iac", OwnerRole: "admin"}
	_, err = svc.Submit(context.Background(), other, strings.NewReader(plan), "")
	require.NoError(t, err)
}
