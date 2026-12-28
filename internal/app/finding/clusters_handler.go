package finding

import (
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ClusterResponse is one check's cluster on the wire.
type ClusterResponse struct {
	CheckID  string `json:"check_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	// Remediation is set only when every instance carries the same fix; when
	// they differ RemediationDiffers is true and no one instance's text is
	// shown as the cluster's.
	Remediation        string `json:"remediation,omitempty"`
	RemediationDiffers bool   `json:"remediation_differs"`
	// TopFindingID is the highest-scored instance, the one a cluster row's
	// score describes.
	TopFindingID   string    `json:"top_finding_id,omitempty"`
	MaxScore       uint8     `json:"max_score"`
	MaxScoreKnown  bool      `json:"max_score_known"`
	UnscoredCount  int       `json:"unscored_count"`
	WorstBand      string    `json:"worst_band,omitempty"`
	Instances      int       `json:"instances"`
	Resources      int       `json:"resources"`
	KnownExploited bool      `json:"known_exploited"`
	LastDetected   time.Time `json:"last_detected"`
	// GrantedBy, on a privilege-escalation cluster, is the policy statements
	// that grant every instance: the cluster is that grant's.
	GrantedBy string `json:"granted_by,omitempty"`
	// EscalationProven and EscalationUnknown split a privilege-escalation
	// cluster's instances by their verdict; both absent elsewhere.
	EscalationProven  *int `json:"escalation_proven,omitempty"`
	EscalationUnknown *int `json:"escalation_unknown,omitempty"`
}

// ClustersResponse is GET /api/findings/clusters. TotalChecks is the true
// cluster population before the server-side LIMIT, so a reader discloses
// truncation instead of presenting len(items) as a total. It counts cluster
// rows: a privilege-escalation check split per grant counts once per grant.
type ClustersResponse struct {
	Items       []ClusterResponse `json:"items"`
	TotalChecks int               `json:"total_checks"`
	Truncated   bool              `json:"truncated"`
}

// NewClustersResponse shapes clusters and their true population for the wire.
func NewClustersResponse(clusters []Cluster, totalChecks int) ClustersResponse {
	out := make([]ClusterResponse, len(clusters))
	for i, c := range clusters {
		out[i] = ClusterResponse{
			CheckID: c.CheckID, Title: c.Title, Severity: string(c.Severity), Source: c.Source,
			Remediation: clusterRemediation(c), RemediationDiffers: c.Remediations > 1,
			TopFindingID: c.TopFindingID,
			MaxScore:     c.MaxScore, MaxScoreKnown: c.UnscoredCount == 0, UnscoredCount: c.UnscoredCount, WorstBand: c.WorstBand, Instances: c.Instances,
			Resources: c.Resources, KnownExploited: c.KnownExploited, LastDetected: c.LastDetected,
			GrantedBy: c.GrantedBy,
		}
		if c.EscalationProven+c.EscalationUnknown > 0 {
			proven, unknown := c.EscalationProven, c.EscalationUnknown
			out[i].EscalationProven, out[i].EscalationUnknown = &proven, &unknown
		}
	}
	return ClustersResponse{Items: out, TotalChecks: totalChecks, Truncated: totalChecks > len(out)}
}

// clusterRemediation is the fix every instance of the cluster shares, or ""
// when they differ: one instance's fix shown as the group's can contradict
// the fix of the instance beside it.
func clusterRemediation(c Cluster) string {
	if c.Remediations > 1 {
		return ""
	}
	return c.Remediation
}

// Clusters returns findings grouped by check (the triage view), worst-score
// first, optionally narrowed by ?source=, ?category=, ?provider=, ?q= and
// ?checks=. Route: GET /api/findings/clusters.
func (h *Handler) Clusters(w http.ResponseWriter, r *http.Request) {
	f, page, err := ParseClusterFilter(r.URL.Query())
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	clusters, totalChecks, err := h.svc.Clusters(r.Context(), f, page)
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("finding clusters failed")
		errs.WriteHTTPError(w, errs.Internal("failed to cluster findings"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewClustersResponse(clusters, totalChecks))
}
