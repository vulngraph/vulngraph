package mcp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var assertionChecks = []string{"not_internet_exposed", "not_admin", "no_privilege_escalation", "sensitive_stores_encrypted", "no_kev_findings", "no_must_fix_findings", "has_declared_owner", "oidc_subject_constrained"}

type assertionsHonesty struct {
	Evaluated      int       `json:"evaluated"`
	GraphAvailable bool      `json:"graph_available"`
	Warnings       []string  `json:"warnings"`
	SnapshotAt     time.Time `json:"snapshot_at"`
}
type assertionsSummary struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
}
type assertionResult struct {
	ID           string   `json:"id,omitempty"`
	Check        string   `json:"check"`
	Verdict      string   `json:"verdict"`
	Reason       string   `json:"reason"`
	Evidence     []string `json:"evidence"`
	CoverageGaps []string `json:"coverage_gaps"`
}
type assertionsResult struct {
	Honesty assertionsHonesty `json:"honesty"`
	Summary assertionsSummary `json:"summary"`
	Results []assertionResult `json:"results"`
}

func (h *Handler) registerCheckAssertions() {
	item := objSchema(map[string]any{"id": strProp("optional assertion identifier"), "scope": objSchema(contextScopeProperties()), "check": strProp("one of: " + strings.Join(assertionChecks, ", "))}, "scope", "check")
	h.register(tool{Name: "check_assertions", Annotations: annRead, defaultMaxBytes: 9500, Description: "Evaluate bounded deterministic assertions; unknown is not pass. Read honesty and coverage gaps first.", InputSchema: objSchema(map[string]any{"assertions": map[string]any{"type": "array", "minItems": 1, "maxItems": 20, "items": item}, "max_bytes": intProp("JSON payload cap, 2048–102400 bytes")}, "assertions"), handler: h.checkAssertions})
}

type assertionInput struct {
	id, check string
	scope     contextScope
}

func (h *Handler) checkAssertions(ctx context.Context, args map[string]any) (any, error) {
	if _, ok := args["max_bytes"]; ok {
		n, e := optionalInt(args, "max_bytes")
		if e != nil || n < 2048 || n > 102400 {
			return nil, fmt.Errorf("%w: max_bytes must be an integer between 2048 and 102400", errInvalidParams)
		}
	}
	raw, ok := args["assertions"].([]any)
	if !ok || len(raw) < 1 || len(raw) > 20 {
		return nil, fmt.Errorf("%w: assertions must contain 1–20 objects", errInvalidParams)
	}
	inputs := make([]assertionInput, 0, len(raw))
	for _, v := range raw {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: each assertion must be an object", errInvalidParams)
		}
		id := ""
		if x, exists := m["id"]; exists {
			var valid bool
			id, valid = x.(string)
			if !valid {
				return nil, fmt.Errorf("%w: id must be a string", errInvalidParams)
			}
		}
		check, ok := m["check"].(string)
		if !ok || !slices.Contains(assertionChecks, check) {
			return nil, fmt.Errorf("%w: check must be one of: %s", errInvalidParams, strings.Join(assertionChecks, ", "))
		}
		sm, ok := m["scope"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: scope must be an object", errInvalidParams)
		}
		for k := range sm {
			if _, ok := contextScopeProperties()[k]; !ok {
				return nil, fmt.Errorf("%w: unknown scope property %s", errInvalidParams, k)
			}
		}
		s, e := parseContextScope(ctx, sm, true)
		if e != nil {
			return nil, e
		}
		if e = enumArg(sm, "environment", []string{"prod", "staging", "dev", "unknown"}); e != nil {
			return nil, e
		}
		inputs = append(inputs, assertionInput{id, check, s})
	}
	out := assertionsResult{Honesty: assertionsHonesty{GraphAvailable: h.cypher != nil, Warnings: []string{}, SnapshotAt: time.Now().UTC()}, Summary: assertionsSummary{Total: len(inputs)}, Results: []assertionResult{}}
	for _, in := range inputs {
		r := assertionResult{ID: in.id, Check: in.check, Verdict: "unknown", Evidence: []string{}, CoverageGaps: []string{}}
		scope, e := h.resolveContextScope(ctx, in.scope, 100)
		if e != nil {
			r.Reason = "scope resolution failed"
		} else if !scope.Known {
			r.Reason = "scope resolution incomplete"
			if len(scope.Warnings) > 0 {
				r.Reason = strings.Join(scope.Warnings, "; ")
			}
		} else if len(scope.Assets) == 0 {
			r.Reason = "scope matched 0 assets — cannot assert pass on empty scope"
		} else {
			out.Honesty.Evaluated++
			h.evaluateAssertion(ctx, in.scope, scope.Assets, &r)
			if scope.Truncated {
				r.CoverageGaps = append(r.CoverageGaps, "scope inventory was truncated")
				if r.Verdict == "pass" {
					r.Verdict = "unknown"
					r.Reason = "scope inventory was truncated"
				}
			}
		}
		switch r.Verdict {
		case "pass":
			out.Summary.Pass++
		case "fail":
			out.Summary.Fail++
		default:
			out.Summary.Unknown++
		}
		out.Results = append(out.Results, r)
	}
	return out, nil
}

// Graph queries are bounded and use only escaped asset IDs. A missing row count,
// a full page or any failed query cannot establish absence.
func (h *Handler) assertionQuery(ctx context.Context, q string) (explore.Result, bool) {
	if h.cypher == nil {
		return explore.Result{}, false
	}
	r, e := h.cypher.RunCypher(ctx, q+" LIMIT 100", 100, 100)
	return r, e == nil && !r.Truncated && r.ResultRows != nil && *r.ResultRows < 100 && len(r.Rows) < 100 && len(r.Nodes) < 100
}
func assertionPredicate(variable string, ids []string) (string, error) {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		l, e := cypherLiteral(id)
		if e != nil {
			return "", e
		}
		parts = append(parts, variable+".id = "+l)
	}
	if len(parts) == 0 {
		return "1 = 0", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", nil
}
func assertionInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int32:
		return int(x), true
	case int64:
		return int(x), true
	case float64:
		return int(x), x == float64(int(x))
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}
func assertionText(v any) string                               { s, _ := v.(string); return s }
func assertionFlag(row map[string]any, key string) (int, bool) { return assertionInt(row[key]) }
func assertionIDs(as []asset.Asset) []string {
	ids := make([]string, 0, len(as))
	for _, a := range as {
		ids = append(ids, a.ID)
	}
	return ids
}
func assertionFail(r *assertionResult, reason, evidence string) {
	r.Verdict = "fail"
	r.Reason = reason
	if evidence != "" && !slices.Contains(r.Evidence, evidence) {
		r.Evidence = append(r.Evidence, evidence)
	}
}
func assertionUnknown(r *assertionResult, reason string) {
	if r.Verdict != "fail" {
		r.Verdict = "unknown"
		r.Reason = reason
	}
}
func assertionPass(r *assertionResult, reason string) { r.Verdict = "pass"; r.Reason = reason }

func (h *Handler) evaluateAssertion(ctx context.Context, s contextScope, as []asset.Asset, r *assertionResult) {
	ids := assertionIDs(as)
	predicate, err := assertionPredicate("a", ids)
	if err != nil {
		r.Reason = "invalid graph selector"
		return
	}
	switch r.Check {
	case "not_internet_exposed":
		h.assertExposure(ctx, as, predicate, r)
	case "not_admin", "no_privilege_escalation":
		h.assertRoles(ctx, as, r)
	case "sensitive_stores_encrypted":
		assertionPass(r, "all observed sensitive stores are encrypted")
		rows, complete := h.assertionQuery(ctx, "MATCH (a:Asset)-[:ContainsData]->(d:DataClass) WHERE "+predicate+" RETURN a.id AS id, a.encrypted AS encrypted")
		for _, row := range rows.Rows {
			id := assertionText(row["id"])
			if !slices.Contains(ids, id) {
				continue
			}
			n, ok := assertionFlag(row, "encrypted")
			if ok && n == 0 {
				assertionFail(r, "sensitive store is not encrypted", id)
			} else if !ok || n != 1 {
				assertionUnknown(r, "sensitive store encryption is unknown")
			}
		}
		if !complete {
			assertionUnknown(r, "sensitive store graph data unavailable or truncated")
		}
	case "no_kev_findings", "no_must_fix_findings":
		h.assertFindings(ctx, as, r)
	case "has_declared_owner":
		if scopeAccounts(ctx) != nil {
			r.Reason = "owner resolution withheld for account-scoped credentials"
			return
		}
		assertionPass(r, "all assets have a resolved owner")
		for _, a := range as {
			f, e := h.assets.FixLocation(ctx, a, h.ownerTags)
			if e != nil || !f.Known || f.Conflict || f.Truncated {
				assertionUnknown(r, "owner resolution unavailable or ambiguous")
				continue
			}
			if f.Winner == nil || strings.TrimSpace(f.Winner.Team) == "" {
				assertionFail(r, "asset has no resolved owner", a.ID)
			}
		}
	case "oidc_subject_constrained":
		h.assertOIDC(ctx, s, ids, r)
	}
}

func (h *Handler) assertExposure(ctx context.Context, as []asset.Asset, predicate string, r *assertionResult) {
	assertionPass(r, "no internet exposure observed")
	accounts := map[string]bool{}
	needCoverage := false
	for _, a := range as {
		if a.AccountID != "" {
			accounts[a.AccountID] = true
			needCoverage = true
		}
		if asset.IsKubernetesType(a.Type) || asset.IsManagedClusterType(a.Type) {
			needCoverage = true
		}
		if a.PublicIP != "" {
			assertionFail(r, "asset has a public IP", a.ID)
		}
	}
	if h.clusterCoverage == nil {
		if needCoverage {
			r.CoverageGaps = append(r.CoverageGaps, asset.ClusterCoverageUnreadGap)
		}
	} else if report, e := h.clusterCoverage.ClusterCoverage(ctx); e != nil {
		r.CoverageGaps = append(r.CoverageGaps, asset.ClusterCoverageUnreadGap)
	} else {
		if report.Truncated {
			r.CoverageGaps = append(r.CoverageGaps, "Kubernetes cluster coverage is truncated")
		}
		for _, c := range report.Clusters {
			if accounts[c.AccountID] && inScope(ctx, c.AccountID) && !c.Covered() {
				cid := c.ClusterID
				if cid == "" {
					cid = c.Name
				}
				r.CoverageGaps = append(r.CoverageGaps, "uncovered Kubernetes cluster: "+cid)
			}
		}
	}
	ids := assertionIDs(as)
	seen := map[string]bool{}
	for _, q := range []string{
		"MATCH (a:Asset) WHERE " + predicate + " RETURN a.id AS id, a.exposed AS exposed, a.public AS public, a.public_tier AS public_tier",
		"MATCH (a:K8sWorkload) WHERE " + predicate + " RETURN a.id AS id, a.exposed AS exposed",
		"MATCH (a:Asset)-[:ExposedToInternet]->(i:Asset) WHERE " + predicate + " RETURN a.id AS id",
		"MATCH (a:K8sWorkload)-[:ExposedToInternetK8sWorkload]->(i:Asset) WHERE " + predicate + " RETURN a.id AS id",
	} {
		res, complete := h.assertionQuery(ctx, q)
		for _, row := range res.Rows {
			id := assertionText(row["id"])
			if !slices.Contains(ids, id) {
				continue
			}
			if strings.Contains(q, "-[:ExposedToInternet") {
				assertionFail(r, "internet exposure edge observed", id)
			} else {
				seen[id] = true
				ex, exOK := assertionFlag(row, "exposed")
				if strings.Contains(q, "(a:K8sWorkload)") {
					if ex == 1 {
						assertionFail(r, "confirmed public exposure", id)
					} else if !exOK {
						assertionUnknown(r, "public exposure not fully measured")
					}
					continue
				}
				pub, _ := assertionFlag(row, "public")
				tier, ok := assertionFlag(row, "public_tier")
				if ex == 1 || pub == 1 || tier == 1 || tier == 2 {
					assertionFail(r, "confirmed or possible public exposure", id)
				} else if !exOK || !ok || tier == 3 {
					assertionUnknown(r, "public exposure not fully measured")
				}
			}
		}
		if !complete {
			assertionUnknown(r, "exposure graph data unavailable or truncated")
		}
	}
	for _, a := range as {
		if !seen[a.ID] {
			assertionUnknown(r, "asset exposure is not readable in the graph")
		}
	}
	if len(r.CoverageGaps) > 0 {
		assertionUnknown(r, "Kubernetes coverage is incomplete")
	}
}

func (h *Handler) assertRoles(ctx context.Context, as []asset.Asset, r *assertionResult) {
	assertionPass(r, "no matching privileged roles observed")
	ids := assertionIDs(as)
	pred, _ := assertionPredicate("a", ids)
	rp, _ := assertionPredicate("r", ids)
	returnFields := " RETURN r.id AS id, r.account_id AS account_id, r.is_admin AS is_admin, r.admin_known AS admin_known, r.admin_unless_scp AS admin_unless_scp, r.privesc_count AS privesc_count"
	queries := []string{"MATCH (r:IamRole) WHERE " + rp + returnFields}
	for _, pattern := range []string{
		"(a:Asset)-[:ExecutesAs]->(r:IamRole)",
		"(a:Asset)-[:HasRole]->(r:IamRole)",
		"(a:K8sWorkload)-[:ExecutesAsK8sWorkload]->(r:IamRole)",
		"(a:K8sWorkload)-[:ExecutesAsK8sServiceAccount]->(:K8sWorkload)-[:ExecutesAsK8sWorkload]->(r:IamRole)",
		"(a:Repo)-[:FederatedAccess]->(r:IamRole)",
		"(a:Asset)-[:FederatedAccessAsset]->(r:IamRole)",
		"(a:K8sWorkload)-[:FederatedAccessK8sWorkload]->(r:IamRole)",
		"(a:K8sWorkload)-[:ExecutesAsK8sServiceAccount]->(:K8sWorkload)-[:FederatedAccessK8sWorkload]->(r:IamRole)",
	} {
		queries = append(queries, "MATCH "+pattern+" WHERE "+pred+returnFields)
	}
	roleIDs := []string{}
	for _, q := range queries {
		res, complete := h.assertionQuery(ctx, q)
		for _, row := range res.Rows {
			if !inScope(ctx, assertionText(row["account_id"])) {
				assertionUnknown(r, "role privilege status is unavailable")
				continue
			}
			id := assertionText(row["id"])
			if id != "" && !slices.Contains(roleIDs, id) {
				roleIDs = append(roleIDs, id)
			}
			admin, adminOK := assertionFlag(row, "is_admin")
			known, knownOK := assertionFlag(row, "admin_known")
			scp, scpOK := assertionFlag(row, "admin_unless_scp")
			count, countOK := assertionFlag(row, "privesc_count")
			if r.Check == "not_admin" && knownOK && known == 1 && (!scpOK || scp == 0) && adminOK && admin == 1 {
				assertionFail(r, "admin role observed", id)
			}
			if r.Check == "no_privilege_escalation" && countOK && count > 0 {
				assertionFail(r, "role has privilege escalation findings", id)
			}
			if !knownOK || known != 1 || (r.Check == "not_admin" && (!scpOK || scp == 1)) || (r.Check == "no_privilege_escalation" && !countOK) || (r.Check == "not_admin" && !adminOK) {
				assertionUnknown(r, "role privilege status is unknown")
			}
		}
		if !complete {
			assertionUnknown(r, "role graph data unavailable or truncated")
		}
	}
	for _, a := range as {
		if slices.Contains([]string{"iam_role", "iam_user", "iam_group", "gcp_service_account", "azure_service_principal", "azure_managed_identity"}, a.Type) && !slices.Contains(roleIDs, a.ID) {
			assertionUnknown(r, "role is missing from the graph")
		}
	}
	if r.Check == "no_privilege_escalation" && len(roleIDs) > 0 {
		p, _ := assertionPredicate("r", roleIDs)
		res, complete := h.assertionQuery(ctx, "MATCH (r:IamRole)-[:CanEscalateTo]->(t:IamRole) WHERE "+p+" RETURN r.id AS id, r.account_id AS account_id")
		for _, row := range res.Rows {
			if inScope(ctx, assertionText(row["account_id"])) {
				assertionFail(r, "privilege escalation edge observed", assertionText(row["id"]))
			}
		}
		if !complete {
			assertionUnknown(r, "privilege escalation graph data unavailable or truncated")
		}
	}
}

func (h *Handler) assertFindings(ctx context.Context, as []asset.Asset, r *assertionResult) {
	if h.findings == nil {
		r.Reason = "finding data unavailable"
		return
	}
	assertionPass(r, "no matching open findings observed")
	for _, a := range as {
		f := finding.Filter{ResourceID: a.ID, ResourceAccountIn: scopeAccounts(ctx), Limit: 100}
		for page := 0; page < 10; page++ {
			rows, e := h.findings.List(ctx, f)
			if e != nil {
				assertionUnknown(r, "finding read failed")
				break
			}
			for _, x := range rows {
				if x.ResourceID != a.ID || !x.ResolvedAt.IsZero() {
					continue
				}
				if (r.Check == "no_kev_findings" && x.KnownExploited) || (r.Check == "no_must_fix_findings" && x.MustFixClass == "must_fix") {
					assertionFail(r, "matching open finding observed", x.ID)
				}
				if r.Check == "no_must_fix_findings" && x.MustFixClass == "" {
					assertionUnknown(r, "finding urgency is not classified")
				}
			}
			if len(rows) < 100 {
				break
			}
			if page == 9 {
				assertionUnknown(r, "finding read truncated")
				break
			}
			next := finding.EncodeCursor(rows[len(rows)-1], false)
			if next == f.Cursor {
				assertionUnknown(r, "finding pagination incomplete")
				break
			}
			f.Cursor = next
		}
	}
}

func (h *Handler) assertOIDC(ctx context.Context, s contextScope, ids []string, r *assertionResult) {
	assertionPass(r, "no unconstrained federated subject observed")
	ap, _ := assertionPredicate("a", ids)
	rp, _ := assertionPredicate("r", ids)
	if s.Repo != "" {
		l, e := cypherLiteral(s.Repo)
		if e != nil {
			assertionUnknown(r, "invalid repository selector")
			return
		}
		ap = "(" + ap + " OR a.name = " + l + " OR a.id = " + l + ")"
	}
	for _, pattern := range []string{"(a:Repo)-[f:FederatedAccess]->(r:IamRole)", "(a:Asset)-[f:FederatedAccessAsset]->(r:IamRole)", "(a:K8sWorkload)-[f:FederatedAccessK8sWorkload]->(r:IamRole)"} {
		res, complete := h.assertionQuery(ctx, "MATCH "+pattern+" WHERE "+ap+" OR "+rp+" RETURN r.id AS id, r.account_id AS account_id, r.trust_entry AS trust_entry, f.subject AS subject_condition")
		for _, row := range res.Rows {
			if !inScope(ctx, assertionText(row["account_id"])) {
				continue
			}
			subject := strings.TrimSpace(assertionText(row["subject_condition"]))
			if assertionText(row["trust_entry"]) == "public" || subject == "" || subject == "*" || strings.HasSuffix(subject, ":*") || strings.HasSuffix(subject, "/*") || strings.Contains(subject, "*:") {
				assertionFail(r, "federated trust has a public or unconstrained subject", assertionText(row["id"]))
			}
		}
		if !complete {
			assertionUnknown(r, "federated trust graph data unavailable or truncated")
		}
	}
}
