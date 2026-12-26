package asset

import (
	"errors"
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ClusterCoverageResponse is GET /api/assets/kubernetes-coverage, and the
// shape MCP returns the same answer in.
type ClusterCoverageResponse struct {
	Clusters []ClusterCoverageRow `json:"clusters"`
	// Total and Uncovered count the managed clusters before any filter.
	Total     int  `json:"total"`
	Uncovered int  `json:"uncovered"`
	Truncated bool `json:"truncated"`
}

// ClusterCoverageRow is one managed cluster's Kubernetes coverage.
type ClusterCoverageRow struct {
	ClusterID     string `json:"cluster_id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	AccountID     string `json:"account_id"`
	Region        string `json:"region"`
	Covered       bool   `json:"covered"`
	State         string `json:"state"`
	Reason        string `json:"reason,omitempty"`
	Detail        string `json:"detail"`
	Guidance      string `json:"guidance,omitempty"`
	ConnectorID   string `json:"connector_id,omitempty"`
	ConnectorName string `json:"connector_name,omitempty"`
	Scope         string `json:"scope,omitempty"`
}

// NewClusterCoverageRow shapes one cluster's coverage for the wire.
func NewClusterCoverageRow(c ClusterCoverage) ClusterCoverageRow {
	return ClusterCoverageRow{
		ClusterID: c.ClusterID, Name: c.Name, Type: c.Type, AccountID: c.AccountID, Region: c.Region,
		Covered: c.Covered(), State: string(c.State), Reason: c.Reason, Detail: c.Detail, Guidance: c.Guidance,
		ConnectorID: c.ConnectorID, ConnectorName: c.ConnectorName, Scope: c.Scope,
	}
}

// NewClusterCoverageResponse shapes a report, keeping the rows keep accepts
// (nil keeps every row). Total and Uncovered always count the whole report.
func NewClusterCoverageResponse(r ClusterCoverageReport, keep func(ClusterCoverage) bool) ClusterCoverageResponse {
	resp := ClusterCoverageResponse{Clusters: []ClusterCoverageRow{}, Total: len(r.Clusters), Uncovered: len(r.Uncovered()), Truncated: r.Truncated}
	for _, c := range r.Clusters {
		if keep == nil || keep(c) {
			resp.Clusters = append(resp.Clusters, NewClusterCoverageRow(c))
		}
	}
	return resp
}

// KubernetesCoverage lists each managed cluster's Kubernetes coverage,
// uncovered first. ?cluster_id= keeps one cluster, ?uncovered=true only the
// uncovered. Route: GET /api/assets/kubernetes-coverage.
func (h *Handler) KubernetesCoverage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clusterID := q.Get("cluster_id")
	var uncoveredOnly bool
	switch q.Get("uncovered") {
	case "", "false":
	case "true":
		uncoveredOnly = true
	default:
		errs.WriteHTTPError(w, errs.InvalidInput("uncovered must be true or false"))
		return
	}
	report, err := h.svc.ClusterCoverage(r.Context())
	if errors.Is(err, ErrClusterCoverageUnwired) {
		errs.WriteHTTPError(w, errs.Unavailable("Kubernetes coverage is not available on this server"))
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("kubernetes coverage failed")
		errs.WriteHTTPError(w, errs.Internal("failed to read Kubernetes coverage"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewClusterCoverageResponse(report, func(c ClusterCoverage) bool {
		return (clusterID == "" || c.ClusterID == clusterID) && (!uncoveredOnly || !c.Covered())
	}))
}
