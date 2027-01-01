package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type traceHonesty struct {
	PathsKnown        bool        `json:"paths_known"`
	LowerBound        bool        `json:"lower_bound"`
	LowerBoundReasons []string    `json:"lower_bound_reasons"`
	UncoveredClusters []traceNode `json:"uncovered_clusters"`
	Truncated         bool        `json:"truncated"`
	Warnings          []string    `json:"warnings"`
}
type traceFlags struct {
	InternetReachable       bool `json:"internet_reachable"`
	ReachesAdmin            bool `json:"reaches_admin"`
	ReachesUnconfirmedAdmin bool `json:"reaches_unconfirmed_admin"`
	ReachesSensitiveStore   bool `json:"reaches_sensitive_store"`
	ReachesSecrets          bool `json:"reaches_secrets"`
	CrossAccountHops        bool `json:"cross_account_hops"`
}
type traceNode struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Type           string `json:"type"`
	AccountID      string `json:"account_id"`
	Edge           string `json:"edge,omitempty"`
	Confidence     string `json:"confidence,omitempty"`
	IsAdmin        *bool  `json:"is_admin,omitempty"`
	AdminKnown     *bool  `json:"admin_known,omitempty"`
	AdminUnlessSCP bool   `json:"admin_unless_scp,omitempty"`
	AdminGrant     bool   `json:"admin_grant,omitempty"`
	Encrypted      *bool  `json:"encrypted,omitempty"`
	ExposureTier   string `json:"exposure_tier,omitempty"`
}
type tracePath struct {
	Mode     string      `json:"mode"`
	Hops     []traceNode `json:"hops"`
	Terminal traceNode   `json:"terminal"`
}
type traceResult struct {
	Honesty      traceHonesty `json:"honesty"`
	SummaryFlags traceFlags   `json:"summary_flags"`
	Paths        []tracePath  `json:"paths"`
}

var traceModes = map[string][]string{
	"inbound_exposure":   {"ExposedToInternet", "ExposedToInternetK8sWorkload", "Accesses", "AccessesK8sWorkload", "DnsPointsTo"},
	"outbound_privilege": {"ExecutesAs", "ExecutesAsK8sWorkload", "ExecutesAsK8sServiceAccount", "HasRole", "CanAssume", "CanEscalateTo", "Binds", "BindsK8sWorkload"},
	"data_and_secrets":   {"AccessesSecret", "HoldsSecret", "ContainsData", "Accesses"},
	"federation_and_sso": {"FederatedAccess", "FederatedAccessK8sWorkload", "FederatedAccessAsset", "MemberOf", "MemberOfGroup", "AssignedTo", "GrantsAdmin", "GrantsAccessTo", "KeyExposedIn"},
}

func (h *Handler) registerTracePaths() {
	p := contextScopeProperties()
	p["seed_ids"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "1–10 starting node IDs"}
	p["target_ids"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "1–10 target IDs, required for point_to_point"}
	p["mode"] = map[string]any{"type": "string", "enum": []string{"inbound_exposure", "outbound_privilege", "data_and_secrets", "federation_and_sso", "point_to_point", "all"}, "description": "path family; default all"}
	p["max_hops"] = intProp("1–5 hops, default 4")
	p["limit"] = intProp("1–30 paths, default 15")
	p["max_bytes"] = intProp("JSON payload cap, 2048–102400 bytes")
	h.register(tool{Name: "trace_paths", Annotations: annRead, defaultMaxBytes: 9500, Description: "Bounded graph paths, not proof of reachability or absence. Read honesty first. Inbound paths walk topology backwards and exposure edges toward the internet; edge names retain their graph direction.", InputSchema: objSchema(p), handler: h.tracePaths})
}

func traceIDs(args map[string]any, key string) ([]string, error) {
	if _, ok := args[key]; !ok {
		return nil, nil
	}
	ids, err := stringList(args, key)
	if err != nil || len(ids) < 1 || len(ids) > 10 {
		return nil, fmt.Errorf("%w: %s must contain 1–10 IDs", errInvalidParams, key)
	}
	for _, id := range ids {
		if id == "" || strings.TrimSpace(id) != id {
			return nil, fmt.Errorf("%w: invalid %s", errInvalidParams, key)
		}
		if _, err := cypherLiteral(id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}
func traceInt(args map[string]any, key string, def, min, max int) (int, error) {
	if _, ok := args[key]; !ok {
		return def, nil
	}
	n, err := optionalInt(args, key)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%w: %s must be between %d and %d", errInvalidParams, key, min, max)
	}
	return n, nil
}
func (o *traceResult) reason(s string) {
	o.Honesty.LowerBound = true
	if !slices.Contains(o.Honesty.LowerBoundReasons, s) {
		o.Honesty.LowerBoundReasons = append(o.Honesty.LowerBoundReasons, s)
	}
}
func (o *traceResult) warn(s string) {
	if !slices.Contains(o.Honesty.Warnings, s) {
		o.Honesty.Warnings = append(o.Honesty.Warnings, s)
	}
}
func (o *traceResult) cut() { o.Honesty.Truncated = true; o.reason("graph truncated") }

func (h *Handler) tracePaths(ctx context.Context, args map[string]any) (any, error) {
	seeds, err := traceIDs(args, "seed_ids")
	if err != nil {
		return nil, err
	}
	targets, err := traceIDs(args, "target_ids")
	if err != nil {
		return nil, err
	}
	s, err := parseContextScope(ctx, args, len(seeds) == 0)
	if err != nil {
		return nil, err
	}
	if err = enumArg(args, "environment", []string{"prod", "staging", "dev", "unknown"}); err != nil {
		return nil, err
	}
	if err = enumArg(args, "mode", []string{"inbound_exposure", "outbound_privilege", "data_and_secrets", "federation_and_sso", "point_to_point", "all"}); err != nil {
		return nil, err
	}
	mode := strArg(args, "mode")
	if mode == "" {
		mode = "all"
	}
	if mode == "point_to_point" && len(targets) == 0 {
		return nil, fmt.Errorf("%w: target_ids required for point_to_point", errInvalidParams)
	}
	hops, err := traceInt(args, "max_hops", 4, 1, 5)
	if err != nil {
		return nil, err
	}
	limit, err := traceInt(args, "limit", 15, 1, 30)
	if err != nil {
		return nil, err
	}
	maxBytes, err := traceInt(args, "max_bytes", 9500, 2048, 102400)
	if err != nil {
		return nil, err
	}
	out := traceResult{Honesty: traceHonesty{PathsKnown: true, LowerBoundReasons: []string{}, UncoveredClusters: []traceNode{}, Warnings: []string{}}, Paths: []tracePath{}}
	out.reason("paths are bounded by the selected relationships and hop limit")
	out.reason("only one shortest continuation per node is explored")
	if scopeAccounts(ctx) != nil {
		out.reason("account scope excludes nodes and paths outside the credential")
	}
	if mode == "all" || mode == "outbound_privilege" || mode == "data_and_secrets" || mode == "point_to_point" {
		out.reason("IAM data-plane policies and SCPs are not fully modelled")
	}
	if h.clusterCoverage == nil {
		out.warn("Kubernetes cluster coverage unavailable")
		out.reason("Kubernetes cluster coverage unknown")
	} else if c, e := h.clusterCoverage.ClusterCoverage(ctx); e != nil {
		out.warn("Kubernetes cluster coverage unavailable")
		out.reason("Kubernetes cluster coverage unknown")
	} else {
		if c.Truncated {
			out.cut()
		}
		for _, cluster := range c.Clusters {
			if !cluster.Covered() && inScope(ctx, cluster.AccountID) && (s.AccountID == "" || cluster.AccountID == s.AccountID) {
				if len(out.Honesty.UncoveredClusters) >= 30 {
					out.cut()
					continue
				}
				out.Honesty.UncoveredClusters = append(out.Honesty.UncoveredClusters, traceNode{ID: cluster.ClusterID, Name: cluster.Name, Type: cluster.Type, AccountID: cluster.AccountID})
			}
		}
		if len(out.Honesty.UncoveredClusters) > 0 {
			out.reason("some Kubernetes clusters are not collected")
		}
	}
	// Validate every explicit ID before any selector can discard it.
	if scopeAccounts(ctx) != nil {
		for _, id := range append(append([]string{}, seeds...), targets...) {
			if h.assets != nil {
				a, e := h.assets.GetInventory(ctx, id)
				if e == nil {
					if !inScope(ctx, a.AccountID) {
						return nil, errOutOfScope("node", id)
					}
					continue
				}
			}
			if h.cypher == nil {
				out.Honesty.PathsKnown = false
				out.warn("graph unavailable; node scope could not be verified")
				return traceFit(out, maxBytes), nil
			}
			ok, e := h.traceScopedNode(ctx, id)
			if e != nil {
				out.Honesty.PathsKnown = false
				out.warn("node scope lookup failed")
				return traceFit(out, maxBytes), nil
			}
			if !ok {
				return nil, errOutOfScope("node", id)
			}
		}
	}
	if h.cypher == nil {
		out.Honesty.PathsKnown = false
		out.warn("graph unavailable")
		return traceFit(out, maxBytes), nil
	}
	// Any supplied selector narrows the seeds; it never expands an explicit list.
	hasSelector := s.Repo != "" || s.Service != "" || s.AccountID != "" || s.Environment != "" || s.Owner != "" || s.Tag != "" || len(s.AssetIDs) > 0
	if hasSelector {
		r, e := h.resolveContextScope(ctx, s, 100)
		if e != nil {
			return nil, e
		}
		out.Honesty.Warnings = append(out.Honesty.Warnings, r.Warnings...)
		if r.Truncated {
			out.cut()
		}
		if !r.Known {
			out.Honesty.PathsKnown = false
			out.warn("scope resolution incomplete")
		}
		allowed := map[string]bool{}
		for _, a := range r.Assets {
			allowed[a.ID] = true
		}
		if len(seeds) == 0 {
			for _, a := range r.Assets {
				seeds = append(seeds, a.ID)
			}
		} else {
			kept := []string{}
			for _, id := range seeds {
				if allowed[id] {
					kept = append(kept, id)
				}
			}
			seeds = kept
		}
	}
	if len(seeds) == 0 {
		out.warn("no matching seeds")
		return traceFit(out, maxBytes), nil
	}
	modes := []string{mode}
	if mode == "all" {
		modes = []string{"inbound_exposure", "outbound_privilege", "data_and_secrets", "federation_and_sso"}
	}
	for _, m := range modes {
		h.traceWalk(ctx, &out, m, seeds, targets, hops, limit)
		if !out.Honesty.PathsKnown {
			break
		}
	}
	return traceFit(out, maxBytes), nil
}

// Cap before the generic MCP cap, so honesty remains accurate even on failure.
func traceFit(out traceResult, maxBytes int) traceResult {
	for {
		b, _ := json.Marshal(out)
		if len(b) <= maxBytes {
			break
		}
		out.cut()
		if len(out.Paths) > 0 {
			out.Paths = out.Paths[:len(out.Paths)-1]
		} else if len(out.Honesty.UncoveredClusters) > 0 {
			out.Honesty.UncoveredClusters = out.Honesty.UncoveredClusters[:len(out.Honesty.UncoveredClusters)-1]
		} else {
			break
		}
	}
	return out
}

func (h *Handler) traceScopedNode(ctx context.Context, id string) (bool, error) {
	lit, err := cypherLiteral(id)
	if err != nil {
		return false, err
	}
	for _, label := range []string{graphschema.NodeAsset, graphschema.NodeIamRole, graphschema.NodeK8sWorkload, graphschema.NodeRepo, graphschema.NodeSSOGroup, graphschema.NodeSSOPermSet, graphschema.NodeCloudAccount, graphschema.NodeDataClass} {
		r, e := h.cypher.RunCypher(ctx, "MATCH (n:"+graphschema.CypherLabel(label)+") WHERE n.id = "+lit+" RETURN n LIMIT 1", 1, 1)
		if e != nil {
			return false, e
		}
		for _, n := range r.Nodes {
			if n.ID == id && inScope(ctx, n.AccountID) {
				return true, nil
			}
		}
	}
	return false, nil
}

type traceStep struct {
	id   string
	hops []traceNode
}

func (h *Handler) traceWalk(ctx context.Context, out *traceResult, mode string, seeds, targets []string, maxHops, limit int) {
	allowed := traceModes[mode]
	if mode == "point_to_point" {
		allowed = []string{}
		for _, rel := range graphschema.Rels {
			if rel.Loaded {
				allowed = append(allowed, rel.Name)
			}
		}
	}
	front := []traceStep{}
	seen := map[string]bool{}
	queries := 0
	for _, id := range seeds {
		if !seen[id] {
			front = append(front, traceStep{id: id})
			seen[id] = true
		}
	}
	for depth := 0; depth < maxHops && len(front) > 0; depth++ {
		ids := []string{}
		paths := map[string][]traceNode{}
		for _, f := range front {
			ids = append(ids, f.id)
			paths[f.id] = f.hops
		}
		lits := []string{}
		for _, id := range ids {
			lit, e := cypherLiteral(id)
			if e != nil {
				out.Honesty.PathsKnown = false
				out.warn("invalid graph node id")
				return
			}
			lits = append(lits, lit)
		}
		next := []traceStep{}
		for _, name := range allowed {
			if queries >= 150 {
				out.cut()
				out.warn("graph query budget reached")
				return
			}
			var rel *graphschema.Rel
			for i := range graphschema.Rels {
				if graphschema.Rels[i].Name == name && graphschema.Rels[i].Loaded {
					rel = &graphschema.Rels[i]
					break
				}
			}
			if rel == nil {
				out.Honesty.PathsKnown = false
				out.warn("graph relationship unavailable")
				continue
			}
			reverse := mode == "inbound_exposure" && name != "ExposedToInternet" && name != "ExposedToInternetK8sWorkload"
			key := "a"
			if reverse {
				key = "b"
			}
			q := "MATCH (a:" + graphschema.CypherLabel(rel.From) + ")-[e:" + rel.Name + "]->(b:" + graphschema.CypherLabel(rel.To) + ") WHERE " + key + ".id IN [" + strings.Join(lits, ",") + "] RETURN a,e,b LIMIT 100"
			queries++
			r, e := h.cypher.RunCypher(ctx, q, 200, 100)
			if e != nil {
				out.Honesty.PathsKnown = false
				out.warn("graph path query failed")
				return
			}
			if r.Truncated || r.ResultRows == nil || *r.ResultRows >= 100 {
				out.cut()
			}
			nodes := map[string]explore.Node{}
			for _, n := range r.Nodes {
				if n.ID != "" && (inScope(ctx, n.AccountID) || (n.AccountID == "" && graphschema.IsSentinelNode(n.ID, n.Type))) {
					nodes[n.ID] = n
				}
			}
			for _, edge := range r.Edges {
				if edge.EdgeType != name {
					continue
				}
				a, aok := nodes[edge.SrcID]
				b, bok := nodes[edge.DstID]
				if !aok || !bok {
					continue
				}
				from, to := a, b
				if reverse {
					from, to = b, a
				}
				prev, ok := paths[from.ID]
				if !ok {
					continue
				}
				chain := append([]traceNode{}, prev...)
				if len(chain) == 0 {
					chain = append(chain, traceGraphNode(from))
				}
				step := traceGraphNode(to)
				step.Edge = name
				step.Confidence = edge.Confidence
				chain = append(chain, step)
				isExposure := name == "ExposedToInternet" || name == "ExposedToInternetK8sWorkload"
				emit := mode != "inbound_exposure" || isExposure
				if mode == "point_to_point" {
					emit = slices.Contains(targets, to.ID)
				}
				if emit {
					terminal := h.traceTerminal(ctx, to)
					if len(out.Paths) < limit {
						out.Paths = append(out.Paths, tracePath{Mode: mode, Hops: chain, Terminal: terminal})
						h.traceFlags(out, chain, terminal, name, from.Exposed)
					} else {
						out.cut()
					}
				}
				if !seen[to.ID] && !graphschema.IsSentinelNode(to.ID, to.Type) && (mode != "inbound_exposure" || !isExposure) {
					if len(seen) >= 200 {
						out.cut()
						continue
					}
					seen[to.ID] = true
					next = append(next, traceStep{id: to.ID, hops: chain})
				}
			}
		}
		front = next
	}
}
func traceGraphNode(n explore.Node) traceNode {
	return traceNode{ID: n.ID, Name: n.Name, Type: n.Type, AccountID: n.AccountID}
}
func (h *Handler) traceTerminal(ctx context.Context, n explore.Node) traceNode {
	t := traceGraphNode(n)
	if n.Type == "iam_role" || n.Type == "iam_user" {
		known := false
		t.AdminKnown = &known
	}
	switch n.Encryption {
	case explore.EncryptionEncrypted:
		b := true
		t.Encrypted = &b
	case explore.EncryptionUnencrypted:
		b := false
		t.Encrypted = &b
	}
	switch n.PublicTier {
	case 1:
		t.ExposureTier = "possible"
	case 2:
		t.ExposureTier = "confirmed"
	case 3:
		t.ExposureTier = "unknown"
	}
	if h.assets != nil {
		if a, e := h.assets.GetInventory(ctx, n.ID); e == nil && inScope(ctx, a.AccountID) && a.AccountID == n.AccountID && asset.AdminSignalApplies(a) {
			isAdmin, known := asset.AdminVerdict(a)
			t.AdminKnown = &known
			if known {
				t.IsAdmin = &isAdmin
			}
			t.AdminUnlessSCP = asset.AdminUnlessSCP(a)
			t.AdminGrant = asset.AdminGrant(a)
		}
	}
	return t
}
func (h *Handler) traceFlags(out *traceResult, chain []traceNode, terminal traceNode, edge string, exposed bool) {
	if (edge == "ExposedToInternet" || edge == "ExposedToInternetK8sWorkload") && exposed {
		out.SummaryFlags.InternetReachable = true
	} else if edge == "ExposedToInternet" || edge == "ExposedToInternetK8sWorkload" {
		out.warn("internet exposure edge may represent possible exposure")
	}
	if terminal.IsAdmin != nil && terminal.AdminKnown != nil && *terminal.AdminKnown && *terminal.IsAdmin {
		out.SummaryFlags.ReachesAdmin = true
	}
	if edge == "GrantsAdmin" {
		out.SummaryFlags.ReachesAdmin = true
	}
	if terminal.AdminUnlessSCP || terminal.AdminGrant {
		out.SummaryFlags.ReachesUnconfirmedAdmin = true
	}
	if edge == "AccessesSecret" || edge == "HoldsSecret" {
		out.SummaryFlags.ReachesSecrets = true
	}
	if edge == "ContainsData" && terminal.ID != "dataclass:internal" {
		out.SummaryFlags.ReachesSensitiveStore = true
		out.warn("data classification may be inferred; check edge confidence")
	}
	for i := 1; i < len(chain); i++ {
		if chain[i-1].AccountID != "" && chain[i].AccountID != "" && chain[i-1].AccountID != chain[i].AccountID {
			out.SummaryFlags.CrossAccountHops = true
		}
	}
}
