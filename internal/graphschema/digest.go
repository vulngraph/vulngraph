package graphschema

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// DigestExampleIDs are the worked examples the agent digest carries, one per
// common investigation shape. TestDigestExamplesExist pins each to the catalogue.
var DigestExampleIDs = []string{
	"exposed-high-risk", "workload-roles", "ciem-full-chain", "cross-account-chains", "repo-cloud-access",
	"internet-to-escalation", "sg-lateral", "k8s-exposed-workload-to-iam-escalation", "exposed-databases",
	"sso-groups-with-admin",
}

// digestRelDocMax bounds each relationship's description in the digest; the
// full text is in the JSON schema and docs/graph-schema.md.
const digestRelDocMax = 140

// The rules besides an edge, a score and an always-kept type by which the
// loader keeps an asset. LoadRule names each, and graphstore's
// filterEngineAssets applies each by its own predicate (engineKeeps):
// TestFilterEngineAssetsFollowsTheLoadRule holds the two to one set, so a
// kept population the rule does not explain (137 zero-score target groups
// with no edge) cannot reappear.
const (
	LoadKeepWorldOpenSG       = "is a world-open security group"
	LoadKeepUnreadTargetGroup = "is a load balancer target group whose registrations were not read"
	LoadKeepIPTargetGroup     = "is a load balancer target group that registers IP targets (target_type ip), whose addresses the reach overlay resolves"
	LoadKeepUnreadClassicLB   = "is a Classic Load Balancer whose registered instances were not read"
	LoadKeepReadCluster       = "is a k8s_cluster that names its OIDC issuer and whose connector listed every ServiceAccount"
)

// LoadKeeps are the LoadKeep rules, in the order LoadRule names them.
func LoadKeeps() []string {
	return []string{LoadKeepWorldOpenSG, LoadKeepUnreadTargetGroup, LoadKeepIPTargetGroup, LoadKeepUnreadClassicLB, LoadKeepReadCluster}
}

// LoadRule says which inventory assets the graph holds. graphstore's
// filterEngineAssets applies it; TestFilterEngineAssetsFollowsTheLoadRule
// keeps the two together.
func LoadRule() string { return loadRule }

var loadRule = "The graph loads an asset only when it is an endpoint of a query-traversed edge, has a graph base score above 0, " +
	strings.Join(LoadKeeps(), ", ") + ", or is of an always-kept type: " +
	"iam_role, iam_user, iam_group, gcp_service_account, azure_service_principal, azure_managed_identity, s3_bucket, gcs_bucket, oci_bucket, " +
	"rds_instance, cloud_sql_instance, cloudsql_instance, acm_certificate, k8s_certificate, gcp_ssl_certificate, gcp_secret, github_repo and container_image. " +
	"No other database or secret type is always kept (rds_cluster, docdb_cluster, secretsmanager_secret and kms_key are loaded only by an edge or a score). " +
	"Any other asset, such as a zero-score elastic_ip or security_group with no such edge, is in the inventory (list_assets) but not in the graph: " +
	"a Cypher count of 0 is not a count of 0 in the estate (get_graph_stats by_type compares the two)"

// loadRuleShort is LoadRule in the digest's budget.
const loadRuleShort = "Zero-score assets with no traversed edge are not loaded (see get_graph_stats by_type)"

// QueryRules are the rules every Cypher author needs, in prompt form.
func QueryRules() []string {
	return []string{
		loadRuleShort,
		"Queries are read-only: CREATE, MERGE, SET, DELETE, DROP, COPY, ALTER, CALL and multiple statements are rejected",
		FlagRule(),
		"`Group` is a reserved word: always write the label backtick-escaped, (g:`Group`), and never alias anything AS group",
		"Package, RunsPackage and DependsOn are not queryable through Cypher: package inventory is served on demand",
		"Variable-length paths need an upper bound of at most 6, e.g. -[:CanAssume*1..3]->; always add LIMIT (max 200) when returning nodes",
		"Return node and relationship objects (RETURN a, r, b) to get a graph, or an aggregate with an AS alias for a table",
		"Asset {id: 'internet'} is the sentinel target of exposure edges; for confirmed direct exposure require exposed = 1 on the source",
	}
}

// Digest is the agent-sized schema: rules, queryable labels with their
// properties, loaded relationships with their direction, and a few worked
// examples. TestDigestSizeCap keeps it under digestCharCap.
func Digest() string {
	var b strings.Builder
	fp, _ := Fingerprint()
	fmt.Fprintf(&b, "# Vulngraph graph schema (fingerprint %s)\n\n", fp)
	b.WriteString("Rules:\n")
	for _, r := range QueryRules() {
		b.WriteString("- " + r + "\n")
	}
	b.WriteString("\n" + NodeLabelBlock() + "\n")
	b.WriteString("Traversable relationships, (FROM)-[:Name]->(TO). Any other relationship returns nothing:\n")
	for _, r := range LoadedRels() {
		fmt.Fprintf(&b, "- %s: %s→%s. %s%s\n", r.Name, CypherLabel(r.From), CypherLabel(r.To), shorten(r.Doc, digestRelDocMax), relPropList(r))
	}
	b.WriteString("\nWorked examples:\n")
	for _, id := range DigestExampleIDs {
		ex, ok := ExampleByID(id)
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "\n%s: %s\n%s\n", ex.ID, ex.Title, strings.TrimSpace(ex.Cypher))
	}
	return b.String()
}

// LabelDigest renders one label in full: its properties with meanings and
// values, and every relationship that touches it, loaded or not.
func LabelDigest(name string) (string, bool) {
	canon := ""
	for _, n := range NodeLabels {
		if strings.EqualFold(n.Name, name) {
			canon = n.Name
		}
	}
	n, ok := NodeLabelByName(canon)
	if !ok {
		return "", false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n%s\n", CypherLabel(n.Name), n.Doc)
	if !isQueryable(n.Name) {
		b.WriteString("NOT queryable through Cypher: no loaded relationship reaches it.\n")
	}
	b.WriteString("\nProperties:\n")
	for _, p := range n.Props {
		fmt.Fprintf(&b, "- %s %s: %s%s\n", p.Name, promptType(p.Type), p.Doc, valueList(p))
	}
	b.WriteString("\nRelationships:\n")
	for _, r := range Rels {
		if r.From != n.Name && r.To != n.Name {
			continue
		}
		state := ""
		if !r.Loaded {
			state = " NOT LOADED (returns nothing): " + r.DropReason + "."
		}
		fmt.Fprintf(&b, "- (%s)-[:%s]->(%s): %s%s%s\n", CypherLabel(r.From), r.Name, CypherLabel(r.To), r.Doc, state, relPropList(r))
	}
	return b.String(), true
}

func isQueryable(label string) bool {
	for _, l := range QueryableNodeLabels() {
		if l == label {
			return true
		}
	}
	return false
}

func valueList(p Prop) string {
	if len(p.Values) == 0 {
		return ""
	}
	return " [values: " + strings.Join(p.Values, ", ") + "]"
}

// relPropList names a rel's properties, omitting the lone via column most
// rels carry.
func relPropList(r Rel) string {
	if len(r.Props) == 1 && r.Props[0].Name == "via" {
		return ""
	}
	names := make([]string, 0, len(r.Props))
	for _, p := range r.Props {
		names = append(names, p.Name)
	}
	return " Properties: " + strings.Join(names, ", ") + "."
}

// shorten cuts s at its first sentence end, or at max bytes on a word
// boundary, whichever comes first.
func shorten(s string, max int) string {
	if i := strings.Index(s, ". "); i >= 0 && i < max {
		return s[:i+1]
	}
	if len(s) <= max {
		return strings.TrimSuffix(s, ".") + "."
	}
	cut := strings.LastIndex(s[:max], " ")
	if cut <= 0 {
		for cut = max; cut > 0 && !utf8.RuneStart(s[cut]); cut-- {
		}
	}
	return s[:cut] + "…"
}

// ExampleByID returns a catalogue example.
func ExampleByID(id string) (Example, bool) {
	for _, ex := range cypherExamples {
		if ex.ID == id {
			return ex, true
		}
	}
	return Example{}, false
}
