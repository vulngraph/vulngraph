package costdata

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/smithy-go"
)

// Collection outcomes. Every terminated collection attempt lands on exactly one
// of these, because the failure that motivated them was invisible: the loop
// returned on a connector-list error and continued on a config error, both
// silently, so 0 rows in cost_snapshots rendered as "No cost anomalies" — a
// clean bill of health produced by a permission denial.
const (
	OutcomeOK               = "ok"                // snapshots fetched and stored
	OutcomeEmpty            = "empty"             // the API answered, with nothing in it
	OutcomePermissionDenied = "permission_denied" // IAM refused (ce:GetCostAndUsage)
	OutcomeConfigError      = "config_error"      // connector config could not build an AWS config
	OutcomeCredentialError  = "credential_error"  // the connector's credentials could not be obtained or refreshed
	OutcomeAPIError         = "api_error"         // Cost Explorer call failed for another reason
	OutcomeStoreError       = "store_error"       // fetch worked, the write did not
	OutcomeNotAttempted     = "not_attempted"     // the run's time budget ran out before this connector
	// OutcomeTruncated is a usage query whose answer ran past its page cap
	// (collectaws.UsageMaxPages); nothing of it was stored.
	OutcomeTruncated = "truncated"
)

// Billed reports whether an outcome means Cost Explorer answered, which AWS
// bills ($0.01 per request) whatever the answer held. A billed attempt counts
// toward the freshness skip, so a restart or a leader election does not pay
// for the same pull again; a credential, config or permission failure never
// reached a billed call and is retried on the next run.
func Billed(outcome string) bool {
	switch outcome {
	case OutcomeOK, OutcomeEmpty, OutcomeAPIError, OutcomeStoreError, OutcomeTruncated:
		return true
	}
	return false
}

// RunState is whether the worker's cost collection was switched on at its
// last run. Known is false when no run has been recorded.
type RunState struct {
	Known   bool
	Enabled bool
	RanAt   time.Time
}

// StatusReport is what GET /api/cost/status reports: every enabled
// connector's status and whether collection is switched on.
type StatusReport struct {
	Connectors []CollectStatus
	Run        RunState
}

// CollectStatus is the outcome of the most recent collection attempt for one
// connector, plus what is actually stored for it. Both halves matter: the
// attempt says whether collection is working now, the stored counts say whether
// it ever worked. A UI that has only "0 anomalies" can distinguish neither.
type CollectStatus struct {
	ConnectorID     string
	AccountID       string
	Outcome         string
	AttemptAt       time.Time
	Fetched         int // snapshots returned by the API on the last attempt
	SnapshotsStored int // rows currently in cost_snapshots for this connector
	LastCollectedAt time.Time
	LatestPeriod    time.Time
	// UsageOutcome is the outcome of this attempt's security usage query
	// (stored apart, in cost_usage_status), "" when it was not run. Collect
	// sets it; it is not read back with the status.
	UsageOutcome string
}

// AccountKnown reports whether AccountID is a real AWS account. A connector
// that names none has "", and a connector UUID (what collection once fell
// back to) is never an account.
func (s CollectStatus) AccountKnown() bool {
	return s.AccountID != "" && s.AccountID != s.ConnectorID
}

// OutcomeDetail is the sentence shown for an outcome. It is fixed per class on
// purpose: the raw AWS error names role ARNs, account ids and authorization
// ids, so it goes to the worker log and never to the UI or MCP.
func OutcomeDetail(outcome string) string {
	switch outcome {
	case OutcomeOK:
		return "Cost Explorer data was fetched and stored."
	case OutcomeEmpty:
		return "Cost Explorer returned no cost entries for the last 30 days."
	case OutcomePermissionDenied:
		return "AWS denied the Cost Explorer call: the connector role lacks " + RequiredIAMPermission + " or Cost Explorer is not enabled for the account."
	case OutcomeConfigError:
		return "The connector config could not build an AWS session, so no AWS call was made."
	case OutcomeCredentialError:
		return "The connector's AWS credentials could not be obtained, so Cost Explorer was never called: check that the connector role trusts the worker identity."
	case OutcomeAPIError:
		return "The Cost Explorer call failed; the worker log has the AWS error."
	case OutcomeStoreError:
		return "Cost data was fetched but could not be written to Postgres."
	case OutcomeTruncated:
		return "Cost Explorer's usage answer ran past the page cap, so none of it was stored and this connector's usage is unknown."
	case OutcomeNotAttempted:
		return "Not attempted in the last run: its time budget ran out first. It goes first in the next run."
	}
	return ""
}

// Collected reports whether this connector has any stored cost data at all.
func (s CollectStatus) Collected() bool { return s.SnapshotsStored > 0 }

// credentialRefreshMarker is what the AWS SDK's credential cache prefixes onto
// a failed refresh. It is a plain fmt.Errorf there, with no type to match, so
// it is the one message this classifier keys on for credential failures that
// carry no API error (an unreachable metadata endpoint, a missing profile).
const credentialRefreshMarker = "failed to refresh cached credentials"

// ClassifyCollectError maps a Collect error to one of the outcome constants.
//
// A refusal is only a Cost Explorer denial when Cost Explorer itself answered
// with it. A failure to obtain credentials never reached Cost Explorer: the
// SDK reports it from inside the GetCostAndUsage call ("get identity: get
// credentials: failed to refresh cached credentials, ..."), and the cause can
// itself read as a denial (an STS AssumeRole AccessDenied), which is a trust
// problem on the connector role and cannot be fixed by granting
// ce:GetCostAndUsage.
//
// So the order is: credential failure first, then the smithy APIError code of
// an error Cost Explorer returned (AccessDeniedException, DataUnavailable-
// Exception when the account never opted into Cost Explorer, ...), and the
// message only as a fallback for wrapped denials that carry no API error.
func ClassifyCollectError(err error) string {
	if err == nil {
		return OutcomeOK
	}
	if strings.Contains(err.Error(), credentialRefreshMarker) {
		return OutcomeCredentialError
	}
	if apiErr, service, ok := findAPIError(err, ""); ok {
		if service != "" && service != costexplorer.ServiceID {
			return OutcomeCredentialError
		}
		switch code := apiErr.ErrorCode(); {
		case strings.Contains(code, "AccessDenied"),
			strings.Contains(code, "UnauthorizedOperation"),
			strings.Contains(code, "AuthFailure"),
			strings.Contains(code, "OptInRequired"),
			strings.Contains(code, "DataUnavailable"):
			return OutcomePermissionDenied
		}
		return OutcomeAPIError
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"accessdenied", "access denied", "not authorized", "unauthorized",
		"explicit deny", "optinrequired",
	} {
		if strings.Contains(msg, needle) {
			return OutcomePermissionDenied
		}
	}
	return OutcomeAPIError
}

// findAPIError returns the first smithy API error in err's tree, and the
// service of the operation error closest around it ("" when none names one).
func findAPIError(err error, service string) (smithy.APIError, string, bool) {
	if err == nil {
		return nil, "", false
	}
	if op, ok := err.(*smithy.OperationError); ok {
		service = op.ServiceID
	}
	if apiErr, ok := err.(smithy.APIError); ok {
		return apiErr, service, true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return findAPIError(u.Unwrap(), service)
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if apiErr, svc, ok := findAPIError(e, service); ok {
				return apiErr, svc, true
			}
		}
	}
	return nil, "", false
}

// IsCredentialError reports whether err means the connector's credentials
// could not be obtained, so no Cost Explorer permission was ever evaluated.
func IsCredentialError(err error) bool {
	return err != nil && ClassifyCollectError(err) == OutcomeCredentialError
}

// IsPermissionDenied reports whether err is an IAM/entitlement refusal — the
// failure mode that must never be reported to a user as "no cost anomalies".
func IsPermissionDenied(err error) bool {
	return err != nil && ClassifyCollectError(err) == OutcomePermissionDenied
}

// RequiredIAMPermission is the single IAM action cost collection needs. It is
// granted nowhere in this repo's connector role templates (ViewOnlyAccess and
// SecurityAudit both omit it), which is the most likely reason cost_snapshots
// is empty. Exported so the API can tell an operator what to grant instead of
// showing them an empty panel.
const RequiredIAMPermission = "ce:GetCostAndUsage"

// Report returns every enabled connector's status and whether collection is
// switched on.
func (s *Service) Report(ctx context.Context) (StatusReport, error) {
	statuses, err := s.Statuses(ctx)
	if err != nil {
		return StatusReport{}, fmt.Errorf("Report: %w", err)
	}
	run, err := s.repo.LoadRun(ctx)
	if err != nil {
		return StatusReport{}, fmt.Errorf("Report: %w", err)
	}
	return StatusReport{Connectors: statuses, Run: run}, nil
}

// Statuses returns the per-connector collection status, newest attempt first,
// merging the last stored attempt outcome with the stored snapshot counts. The
// worker collects and serve reads, so both halves come from Postgres. A
// connector with no recorded attempt still appears if it has stored rows.
func (s *Service) Statuses(ctx context.Context) ([]CollectStatus, error) {
	stored, err := s.repo.SnapshotCounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("Statuses: %w", err)
	}
	attempts, err := s.repo.ListStatuses(ctx)
	if err != nil {
		return nil, fmt.Errorf("Statuses: %w", err)
	}

	merged := map[string]CollectStatus{}
	for _, st := range attempts {
		merged[st.ConnectorID] = st
	}
	for id, c := range stored {
		st := merged[id]
		st.ConnectorID = id
		st.SnapshotsStored = c.Rows
		st.LastCollectedAt = c.LastCollectedAt
		st.LatestPeriod = c.LatestPeriod
		merged[id] = st
	}

	out := make([]CollectStatus, 0, len(merged))
	for _, st := range merged {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].AttemptAt.Equal(out[j].AttemptAt) {
			return out[i].AttemptAt.After(out[j].AttemptAt)
		}
		return out[i].ConnectorID < out[j].ConnectorID
	})
	return out, nil
}
