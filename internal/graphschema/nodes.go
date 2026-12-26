package graphschema

// PropType is the type of a node or rel property as a query sees it. Flag is
// stored as INT32 0/1, not BOOL: saved queries and the named queries compare
// with `= 1`, so a flag is always queried as `n.has_kev = 1`.
type PropType string

const (
	PropString PropType = "string"
	PropInt    PropType = "int"
	PropFlag   PropType = "flag"
	PropFloat  PropType = "float"
)

// DDLType is the graph engine column type the property is declared with.
func (t PropType) DDLType() string {
	switch t {
	case PropString:
		return "STRING"
	case PropInt, PropFlag:
		return "INT32"
	case PropFloat:
		return "DOUBLE"
	}
	return ""
}

// Prop describes one column of a graph engine node or rel table.
type Prop struct {
	Name   string
	Type   PropType
	Doc    string   // meaning, units and how it is derived; flags say what 1 means
	Values []string // the closed set of values, when one exists
}

// NodeLabel describes one graph engine node table. Props are in DDL column order:
// graphstore's TestNodeAndRelPropsMatchDDL pins them to schemaDDL and to the
// COPY column specs, so a column added in one place and not the other fails.
type NodeLabel struct {
	Name string
	Doc  string
	// AssetTypes are the asset types the loader promotes to this label. Nil on
	// Asset, which is the catch-all for every type not listed on another label,
	// and on labels the loader never fills. Pinned to graphstore's
	// assetTypeToNode.
	AssetTypes []string
	// Reserved marks a label that collides with a Cypher keyword and must be
	// backtick-quoted wherever it appears (Group collides with GROUP BY).
	Reserved bool
	Props    []Prop
}

// Columns shared by several labels. Each is declared once so the same column
// reads the same everywhere.
var (
	propID         = Prop{Name: "id", Type: PropString, Doc: "primary key: the asset id (cloud ARN or resource name, GitHub org/repo)"}
	propName       = Prop{Name: "name", Type: PropString, Doc: "display name"}
	propType       = Prop{Name: "type", Type: PropString, Doc: "asset type, e.g. ec2_instance, s3_bucket, security_group; filter on it to narrow the label"}
	propProvider   = Prop{Name: "provider", Type: PropString, Doc: "source provider, e.g. aws, gcp, azure, github, kubernetes"}
	propRegion     = Prop{Name: "region", Type: PropString, Doc: "cloud region; empty when the provider has none"}
	propAccountID  = Prop{Name: "account_id", Type: PropString, Doc: "cloud account, project or subscription id that owns the resource"}
	propRiskScore  = Prop{Name: "score", Type: PropInt, Doc: "risk score 0-100 (higher = more risk), after propagation along the graph"}
	propExposed    = Prop{Name: "exposed", Type: PropFlag, Doc: "1 = confirmed direct internet exposure (a confirmed-tier ExposedToInternet edge leaves this node), 0 = not confirmed. Identities are never exposed"}
	propHasKEV     = Prop{Name: "has_kev", Type: PropFlag, Doc: "1 = an open finding on it is a CISA known-exploited vulnerability (KEV), 0 = none"}
	propExploit    = Prop{Name: "exploitable", Type: PropFlag, Doc: "1 = an active scan confirmed a high or critical exposure on it, 0 = not confirmed"}
	propToxic      = Prop{Name: "toxic_combo", Type: PropFlag, Doc: "1 = a workload within 2 hops of the internet (internet_hops 0-2) that executes as an identity (ExecutesAs, HasRole, ExecutesAsK8sWorkload, or via its ServiceAccount) with privesc_count > 0. Never 1 on an identity. The bound is on the workload; finding enrichment bounds the identity at 2 hops instead, so a workload at hop 2 can be flagged while its identity's privesc finding is not floored. 0 = not observed or not reachable within 2 hops, including internet_hops = -2 (reach not measured), so 0 is not proof of safety"}
	propMaxScore   = Prop{Name: "max_score", Type: PropInt, Doc: "worst enriched finding score on the resource, 0-100; 0 when it has no findings. A container_image's own findings only, not its packages' (a whole image node reads null)"}
	propPrivesc    = Prop{Name: "privesc_count", Type: PropInt, Doc: "number of open ciem_privesc findings (privilege-escalation techniques) on the resource"}
	propInetHops   = Prop{Name: "internet_hops", Type: PropInt, Values: []string{"-2", "-1", "0", "1", "2", "3"}, Doc: "attacker-movement distance from the internet: 0 = directly exposed on a confirmed path, 1-3 = reachable in that many hops, -1 = measured unreachable within 3 hops, -2 = not measured (unknown, never unreachable). A possible-tier exposure itself reads 1: find every exposed asset by its ExposedToInternet edge (ExposedToInternetK8sWorkload on a K8sWorkload), not internet_hops = 0"}
	propGrantsAdm  = Prop{Name: "grants_admin", Type: PropFlag, Doc: "1 = the permission set confers admin on the accounts it is provisioned to, 0 = not admin"}
	signalColumns  = []Prop{propExposed, propHasKEV, propExploit, propToxic, propMaxScore, propPrivesc, propInetHops}
	resourceHeader = []Prop{propID, propName, propType, propProvider, propRegion, propAccountID, propRiskScore}
)

// NodeLabels is the registry of every graph engine node table, in DDL order.
// _SchemaMeta is engine bookkeeping, not graph data, and is not listed.
// NodeElasticIP has no node table and is not listed either.
var NodeLabels = []NodeLabel{
	{Name: NodeAsset, Doc: "generic cloud resources: every asset type without its own label. Common types: ec2_instance, rds_instance, s3_bucket, lambda_function, " +
		"load_balancer, security_group, elastic_ip, ecs_service, gce_instance, gcp_firewall, cloudsql_instance, cloudrun_service, cloud_function, azure_vm, " +
		"azure_webapp, azure_sql_server, k8s_service, dns_record, container_image, k8s_certificate, acm_certificate, gcp_ssl_certificate. " +
		"Filter by type (e.g. {type:'security_group'}). The sentinel Asset {id:'internet'} is the target of exposure edges",
		Props: concat(resourceHeader, signalColumns, []Prop{
			{Name: "encrypted", Type: PropInt, Values: []string{"0", "1", "2"}, Doc: "encryption at rest for storage: 0 = observed unencrypted, 1 = observed encrypted, 2 = not observed (unknown). Test = 0 for an alarm"},
			{Name: "public", Type: PropFlag, Doc: "1 = public_tier is 1 or 2: configuration makes it public or possibly public (a public S3 or GCS bucket, a public resource policy, a publicly accessible RDS/CloudSQL instance), 0 = not public or not observed. Distinct from exposed"},
			{Name: "public_tier", Type: PropInt, Values: []string{"0", "1", "2", "3"}, Doc: "grade of public: 0 = not public, 1 = possible (configuration permits it), 2 = confirmed (a public policy, ACL or IAM binding; a publicly accessible database is 1), 3 = unknown (exposure reads failed). SG: by ingress"},
			{Name: "expires_at", Type: PropString, Doc: "certificate expiry, RFC 3339 UTC; empty for non-certificates"},
			{Name: "days_until_expiry", Type: PropInt, Doc: "days until the certificate expires; also 0 for non-certificates, so filter on type or expires_at <> ''"},
			{Name: "expiring_soon", Type: PropFlag, Doc: "1 = the collector flagged the certificate as expiring soon, 0 = not flagged or not a certificate"},
		})},
	{Name: NodePackage, Doc: "SBOM/runtime package versions. Package inventory is served on demand, not through Cypher",
		AssetTypes: []string{"package"},
		Props: []Prop{
			{Name: "id", Type: PropString, Doc: "primary key: the package URL (purl) including version"},
			propName,
			{Name: "ecosystem", Type: PropString, Doc: "package ecosystem, e.g. npm, pypi, go, maven"},
			{Name: "version", Type: PropString, Doc: "package version"},
			{Name: "score", Type: PropInt, Doc: "worst supply-chain finding score on this version, 0-100; a finding severity, not a propagated asset risk"},
			{Name: "has_kev", Type: PropFlag, Doc: "1 = a CISA KEV advisory affects this exact version, 0 = none"},
			propExploit,
			{Name: "cve_id", Type: PropString, Doc: "highest-scoring supply-chain CVE on this version, e.g. CVE-2023-44487; empty when none"},
			{Name: "epss_score", Type: PropFloat, Doc: "30-day EPSS exploitation probability 0-1 for cve_id; 0 when cve_id is empty"},
		}},
	{Name: NodeRepo, Doc: "GitHub repositories",
		AssetTypes: []string{"github_repo"},
		Props:      []Prop{propID, propName, propProvider}},
	{Name: NodeIamRole, Doc: "ALL identity types: iam_role, iam_user, iam_group, gcp_service_account, azure_service_principal, azure_managed_identity. Filter by type to distinguish",
		AssetTypes: []string{"iam_role", "iam_user", "iam_group", "gcp_service_account", "azure_service_principal", "azure_managed_identity"},
		Props: concat([]Prop{propID, propName, propProvider, propAccountID, propRiskScore, propType, propRegion}, signalColumns, []Prop{
			{Name: "trust_entry", Type: PropString, Values: []string{"public", "mixed", "federated", "cross_account", "same_account", "service"},
				Doc: "who can assume the role, from its trust policy: public = wildcard, mixed, federated = IdP or OIDC only (human SSO and machine OIDC alike), cross_account, same_account, service = AWS services only; empty when not collected. Not a compensating control"},
			{Name: "is_admin", Type: PropFlag, Doc: "AWS iam_role/iam_user: 1 = admin (Allow * on * no boundary or SCP narrows, no Deny of *, iam:*, IAM policy writes or PassRole; narrower Denies allowed), 0 = not. Only meaningful with admin_known = 1: admin is admin_known = 1 AND is_admin = 1, never a risk score"},
			{Name: "admin_known", Type: PropFlag, Doc: "1 = is_admin was decided from fully read policies, boundary and SCPs; 0 = unknown (never not-admin) or not an AWS role/user"},
			{Name: "admin_unless_scp", Type: PropFlag, Doc: "1 only beside admin_known = 0: its policies grant admin, only unread SCPs keep it unknown (unconfirmed, NEVER admin)"},
		})},
	{Name: NodeK8sWorkload, Doc: "k8s_pod, k8s_deployment, k8s_daemonset, k8s_statefulset, k8s_job, k8s_cronjob, k8s_service_account (NOT Asset)",
		AssetTypes: []string{"k8s_pod", "k8s_deployment", "k8s_daemonset", "k8s_statefulset", "k8s_job", "k8s_cronjob", "k8s_service_account"},
		Props:      concat(resourceHeader, signalColumns)},
	{Name: NodeSubnet, Doc: "network subnets; no loaded relationship reaches them",
		AssetTypes: []string{"subnet"},
		Props:      concat(resourceHeader)},
	{Name: NodeCloudAccount, Doc: "cloud account/project nodes; the target SSO access is granted to",
		AssetTypes: []string{"cloud_account"},
		Props:      []Prop{propID, propName, propProvider, propAccountID}},
	{Name: NodeDNSZone, Doc: "DNS zones; declared but never filled (dns_zone assets load as Asset)",
		Props: []Prop{propID, propName, propProvider,
			{Name: "zone_id", Type: PropString, Doc: "provider zone id, e.g. a Route 53 hosted zone id"}}},
	{Name: NodeIamPolicy, Doc: "IAM policies; declared but never filled (iam_policy assets load as Asset)",
		Props: []Prop{propID, propName, propAccountID}},
	{Name: NodeDataClass, Doc: "DSPM data classifications, seeded as fixed sentinel nodes",
		AssetTypes: []string{"data_class"},
		Props: []Prop{
			{Name: "id", Type: PropString, Values: []string{"dataclass:pii", "dataclass:financial", "dataclass:credentials", "dataclass:health", "dataclass:pci", "dataclass:internal"},
				Doc: "primary key: dataclass:<classification>; dataclass:internal is the floor when no other class matched"},
			{Name: "classification", Type: PropString, Values: []string{"pii", "financial", "credentials", "health", "pci", "internal"},
				Doc: "the classification, the id without its dataclass: prefix"},
		}},
	{Name: NodeSSOGroup, Doc: "SSO groups (e.g. Okta groups, AWS Identity Center groups)",
		AssetTypes: []string{"sso_group"},
		Reserved:   true,
		Props:      []Prop{propID, propName, propProvider}},
	{Name: NodeSSOPermSet, Doc: "AWS Identity Center permission sets",
		AssetTypes: []string{"sso_permission_set"},
		Props:      []Prop{propID, propName, propProvider, propAccountID, propGrantsAdm}},
}

func concat(parts ...[]Prop) []Prop {
	var out []Prop
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// NodeLabelByName returns the registry entry for a node label.
func NodeLabelByName(name string) (NodeLabel, bool) {
	for _, n := range NodeLabels {
		if n.Name == name {
			return n, true
		}
	}
	return NodeLabel{}, false
}

// QueryableNodeLabels returns every node label that a loaded rel table
// touches, Asset first and the rest in rel registry order. A label no loaded
// rel reaches (Package, Subnet, DNSZone, IamPolicy today) is unfed or
// unreachable by traversal, so advertising it teaches queries that silently
// return zero rows, or that run_cypher rejects outright (Package).
func QueryableNodeLabels() []string {
	seen := map[string]bool{NodeAsset: true}
	labels := []string{NodeAsset}
	for _, r := range LoadedRels() {
		for _, l := range []string{r.From, r.To} {
			if !seen[l] {
				seen[l] = true
				labels = append(labels, l)
			}
		}
	}
	return labels
}

// CypherLabel returns a label as it must be written in Cypher: backtick-quoted
// when it is Reserved, unchanged otherwise.
func CypherLabel(name string) string {
	if n, ok := NodeLabelByName(name); ok && n.Reserved {
		return "`" + name + "`"
	}
	return name
}

// QueryableFlagProps returns the names of the flag properties on queryable
// labels, first occurrence order. Prompts name them when they teach `= 1`.
func QueryableFlagProps() []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range QueryableNodeLabels() {
		n, _ := NodeLabelByName(l)
		for _, p := range n.Props {
			if p.Type == PropFlag && !seen[p.Name] {
				seen[p.Name] = true
				out = append(out, p.Name)
			}
		}
	}
	return out
}
