package connector

import (
	"errors"
	"io/fs"
	"net/http"
	"time"

	awsdeploy "github.com/vulngraph/vulngraph/deploy/aws"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type childHealthResponse struct {
	Enabled       bool       `json:"enabled"`
	SyncStatus    string     `json:"sync_status"`
	SyncError     string     `json:"sync_error,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	Stale         bool       `json:"stale"`
	// Health is Connector.Health, the same "synced" the connector list uses.
	Health string `json:"health"`
	// PartialCause is Connector.PartialCause, as on the connector list.
	PartialCause string `json:"partial_cause,omitempty"`
}

// OrgAccountResponse is one account of GET /api/connectors/{id}/org-accounts.
type OrgAccountResponse struct {
	AccountID        string               `json:"account_id"`
	Name             string               `json:"name"`
	Email            string               `json:"email"`
	AWSState         string               `json:"aws_state"`
	OUPath           string               `json:"ou_path,omitempty"`
	Status           string               `json:"status"`
	StatusDetail     string               `json:"status_detail,omitempty"`
	ChildConnectorID string               `json:"child_connector_id,omitempty"`
	Child            *childHealthResponse `json:"child,omitempty"`
	FirstSeenAt      time.Time            `json:"first_seen_at"`
	LastSeenAt       time.Time            `json:"last_seen_at"`
	StatusChangedAt  time.Time            `json:"status_changed_at"`
}

// OrgAccounts lists an aws_org connector's discovered accounts and the health
// of each account's child connector.
func (h *Handler) OrgAccounts(w http.ResponseWriter, r *http.Request) {
	listing, err := h.svc.OrgAccountsListing(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("connector not found"))
		return
	case errors.Is(err, ErrNotOrgConnector):
		errs.WriteHTTPError(w, errs.InvalidInput("connector is not an organization connector"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("list org accounts failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list organization accounts"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, orgAccountsListingResponse{
		Accounts: NewOrgAccountsResponse(listing.Accounts, time.Now()), DiscoveryKnown: listing.DiscoveryKnown,
		DiscoveredAt: listing.DiscoveredAt, Reason: listing.Reason,
	})
}

type orgAccountsListingResponse struct {
	Accounts       []OrgAccountResponse `json:"accounts"`
	DiscoveryKnown bool                 `json:"discovery_known"`
	DiscoveredAt   *time.Time           `json:"discovered_at"`
	Reason         string               `json:"reason"`
}

// NewOrgAccountsResponse is GET /api/connectors/{id}/org-accounts, each
// child connector's health judged at now.
func NewOrgAccountsResponse(accts []OrgAccount, now time.Time) []OrgAccountResponse {
	out := make([]OrgAccountResponse, len(accts))
	for i, a := range accts {
		out[i] = OrgAccountResponse{
			AccountID: a.AccountID, Name: a.Name, Email: a.Email, AWSState: a.AWSState, OUPath: a.OUPath,
			Status: string(a.Status), StatusDetail: a.StatusDetail, ChildConnectorID: a.ChildConnectorID,
			FirstSeenAt: a.FirstSeenAt, LastSeenAt: a.LastSeenAt, StatusChangedAt: a.StatusChangedAt,
		}
		if c := a.Child; c != nil {
			stale := Connector{Enabled: c.Enabled, LastSuccessAt: c.LastSuccessAt, CreatedAt: c.CreatedAt}.Stale(now, DefaultStaleAfter)
			out[i].Child = &childHealthResponse{
				Enabled: c.Enabled, SyncStatus: string(c.SyncStatus), SyncError: c.SyncError,
				LastSuccessAt: c.LastSuccessAt, Stale: stale, Health: string(c.Health(now)),
				PartialCause: string(c.PartialCause),
			}
		}
	}
	return out
}

type memberCheckResponse struct {
	AccountID string `json:"account_id"`
	OK        bool   `json:"ok"`
	Cause     string `json:"cause"`
	Detail    string `json:"detail,omitempty"`
}

type orgTestResponse struct {
	HubOK        bool                  `json:"hub_ok"`
	HubIdentity  string                `json:"hub_identity,omitempty"`
	HubError     string                `json:"hub_error,omitempty"`
	ListRan      bool                  `json:"list_ran"`
	ListOK       bool                  `json:"list_ok"`
	AccountCount int                   `json:"account_count"`
	ListError    string                `json:"list_error,omitempty"`
	Members      []memberCheckResponse `json:"members"`
}

type connectionCheckResponse struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// kubernetesTestResponse is the connection test of a kubernetes connector in
// eks mode: ok only when every step passed.
type kubernetesTestResponse struct {
	OK     bool                      `json:"ok"`
	Checks []connectionCheckResponse `json:"checks"`
}

// TestConnection runs a connector's live connection test. aws_org: hub
// credential, organization listing, and member role assumption in a sample of
// accounts. kubernetes in eks mode: AWS identity, DescribeCluster, the API
// server's TLS and identity, and a namespace listing. Admin-only: it makes
// live calls with the connector's credential.
func (h *Handler) TestConnection(w http.ResponseWriter, r *http.Request) {
	checks, err := h.svc.TestKubernetes(r.Context(), r.PathValue("id"))
	switch {
	case err == nil:
		out := kubernetesTestResponse{OK: true, Checks: make([]connectionCheckResponse, len(checks))}
		for i, c := range checks {
			out.Checks[i] = connectionCheckResponse(c)
			out.OK = out.OK && c.OK
		}
		writeJSON(r.Context(), w, http.StatusOK, out)
		return
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("connector not found"))
		return
	case !errors.Is(err, ErrNoConnectionTest):
		log.FromContext(r.Context()).Error().Err(err).Msg("kubernetes connection test failed")
		errs.WriteHTTPError(w, errs.Internal("failed to run the connection test"))
		return
	}
	rep, err := h.svc.TestOrg(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("connector not found"))
		return
	case errors.Is(err, ErrNotOrgConnector):
		errs.WriteHTTPError(w, errs.InvalidInput("connection tests are available for organization connectors and kubernetes connectors in eks mode"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("org connection test failed")
		errs.WriteHTTPError(w, errs.Internal("failed to run the connection test"))
		return
	}
	out := orgTestResponse{
		HubOK: rep.HubOK, HubIdentity: rep.HubIdentity, HubError: rep.HubError,
		ListRan: rep.ListRan, ListOK: rep.ListOK, AccountCount: rep.AccountCount, ListError: rep.ListError,
		Members: make([]memberCheckResponse, len(rep.Members)),
	}
	for i, m := range rep.Members {
		out.Members[i] = memberCheckResponse(m)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// OrgTemplate serves one of the CloudFormation templates under deploy/aws,
// so an air-gapped install can hand them to the StackSet without a checkout.
func (h *Handler) OrgTemplate(w http.ResponseWriter, r *http.Request) {
	body, err := fs.ReadFile(awsdeploy.Templates, r.PathValue("name"))
	if err != nil {
		errs.WriteHTTPError(w, errs.NotFound("template not found"))
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("name")+`"`)
	if _, err := w.Write(body); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write template failed")
	}
}
