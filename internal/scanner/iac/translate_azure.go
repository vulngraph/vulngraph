package iac

import (
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// azureTranslators: storage accounts (internal/collect/azure/storage.go,
// storage_services.go), network security groups (networking.go), Key Vaults
// (keyvault.go), SQL servers (sql.go) and AKS clusters (aks.go).
//
// Defaults are azurerm 3.x/4.x ones that both major versions share; an
// attribute renamed in 4.x is read under both names. A default that differs
// between the two (cross_tenant_replication_enabled was true in 3.x and is
// false in 4.x) is applied only when written explicitly.
var azureTranslators = map[string]translator{
	"azurerm_storage_account":        {provider: asset.ProviderAzure, assetType: "azure_storage_account", build: azStorageAccount},
	"azurerm_network_security_group": {provider: asset.ProviderAzure, assetType: "security_group", build: azNSG, opaque: []string{"ingress"}},
	"azurerm_key_vault":              {provider: asset.ProviderAzure, assetType: "azure_key_vault", build: azKeyVault},
	"azurerm_mssql_server":           {provider: asset.ProviderAzure, assetType: "azure_sql_server", build: azSQLServer},
	"azurerm_kubernetes_cluster":     {provider: asset.ProviderAzure, assetType: "azure_aks_cluster", build: azAKSCluster},
}

// azBool reads a bool written under either of two attribute names (the 3.x
// and 4.x spellings), falling back to def when neither is written.
func azBool(b Body, names []string, def bool) (bool, bool) {
	for _, n := range names {
		if _, p := b.Get(n); p != Unset {
			return b.Bool(n, def)
		}
	}
	return def, true
}

// azStr is azBool for a string.
func azStr(b Body, names []string, def string, hasDef bool) (string, bool) {
	for _, n := range names {
		if _, p := b.Get(n); p != Unset {
			return b.Str(n, def, hasDef)
		}
	}
	return def, hasDef
}

// azAttachedByID is Index.Attached for a child that names its parent by ARM
// resource ID. A parent's ID is known only after apply, so a child holding a
// literal ID may be this parent's and is uncertain too.
func azAttachedByID(parent Resource, ix *Index, childType, attr string) ([]Resource, bool) {
	children, uncertain := ix.Attached(parent, childType, attr, "")
	for _, c := range ix.byType[childType] {
		if _, isRef := c.Refs[attr]; !isRef && c.Attrs[attr].Kind == "string" {
			uncertain = true
		}
	}
	return children, uncertain
}

// azEnabled writes "Enabled" or "Disabled" for a public network access flag.
func azEnabled(on bool) string {
	if on {
		return "Enabled"
	}
	return "Disabled"
}

// azStorageAccount mirrors storageAccountAsset and storagePosture. The blob
// service settings are the blob_properties block: ARM only writes a
// retention policy or versioning once set, so an absent one is off. Account
// keys' creation times, private endpoint approvals, file shares and locks are
// state the configuration does not settle.
func azStorageAccount(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	kind, kindOK := r.Str("account_kind", "StorageV2", true)
	m.str("kind", kind, kindOK)
	tier, tok := r.Str("account_tier", "", false)
	repl, rok := r.Str("account_replication_type", "", false)
	m.str("sku", tier+"_"+repl, tok && rok)

	public, ok := azBool(r.Body, []string{"allow_nested_items_to_be_public", "allow_blob_public_access"}, true)
	m.boolean("public", public, ok)
	if ok && public {
		m["public_access"] = asset.PublicAccessPossible
	}
	https, ok := azBool(r.Body, []string{"https_traffic_only_enabled", "enable_https_traffic_only"}, true)
	m.boolean("https_only", https, ok)
	shared, ok := r.Bool("shared_access_key_enabled", true)
	m.boolean("allow_shared_key_access", shared, ok)
	oauth, ok := r.Bool("default_to_oauth_authentication", false)
	m.boolean("default_to_oauth", oauth, ok)
	tls, ok := r.Str("min_tls_version", "TLS1_2", true)
	m.str("minimum_tls_version", tls, ok)
	pna, ok := r.Bool("public_network_access_enabled", true)
	if ok {
		m["public_network_access"] = azEnabled(pna)
	}
	ctr, ok := r.BoolNoDefault("cross_tenant_replication_enabled")
	m.boolean("allow_cross_tenant_replication", ctr, ok)
	hns, ok := r.Bool("is_hns_enabled", false)
	m.boolean("hns_enabled", hns, ok)
	azStorageNetworkRules(m, r, ix)

	// A FileStorage account has no blob service, so the collector writes no
	// blob key for it; an unknown kind may be one.
	blobService := kindOK && kind != "FileStorage"
	if bp, present, ok := gcpBlock(r.Body, "blob_properties"); ok && blobService {
		for key, block := range map[string]string{"blob_soft_delete": "delete_retention_policy", "container_soft_delete": "container_delete_retention_policy"} {
			on, bok := false, true
			if present {
				blocks, ok := bp.BlocksOf(block)
				on, bok = len(blocks) > 0, ok
			}
			m.boolean(key, on, bok)
		}
		ver, vok := false, true
		if present {
			ver, vok = bp.Bool("versioning_enabled", false)
		}
		m.boolean("blob_versioning", ver, vok)
	}
	return tr, true
}

// azStorageNetworkRules reads the network rule set from the inline
// network_rules block or an azurerm_storage_account_network_rules resource.
// With neither, ARM's rule set is the default: allow, bypassing for Azure
// services.
func azStorageNetworkRules(m meta, r Resource, ix *Index) {
	rules, present, ok := gcpBlock(r.Body, "network_rules")
	if !ok {
		return
	}
	attached, uncertain := azAttachedByID(r, ix, "azurerm_storage_account_network_rules", "storage_account_id")
	if uncertain || (present && len(attached) > 0) || len(attached) > 1 {
		return
	}
	body := rules.Body
	if len(attached) == 1 {
		body, present = attached[0].Body, true
	}
	action, aok := "Allow", true
	bypass, bok := "AzureServices", true
	if present {
		action, aok = body.Str("default_action", "", false)
		var list []string
		if list, bok = gcpStrList(body, "bypass"); bok {
			if _, p := body.Get("bypass"); p == Unset {
				list = []string{"AzureServices"}
			}
			bypass = strings.Join(list, ", ")
		}
	}
	m.str("network_default_action", action, aok)
	m.str("network_bypass", bypass, bok)
}

// azNSGRule is the collector's nsgRule: the JSON encoding must match it field
// for field, since the checks parse Metadata["ingress"].
type azNSGRule struct {
	Protocol        string   `json:"protocol"`
	FromPort        int32    `json:"from_port"`
	ToPort          int32    `json:"to_port"`
	CIDRs           []string `json:"cidrs,omitempty"`
	SourcePorts     []string `json:"source_ports"`
	Destinations    []string `json:"destinations,omitempty"`
	DestinationASGs []string `json:"destination_asgs,omitempty"`
	Access          string   `json:"access"`
	Priority        int32    `json:"priority"`
}

// azNSG serialises the group's inbound rules as nsgIngress does, from its
// inline security_rule blocks and the azurerm_network_security_rule
// resources that name it. Any rule the configuration does not fully show — a
// dynamic block, an unknown attribute, a rule resource that may belong to
// this group — leaves ingress out. Flow logs are configured elsewhere and
// stay unknown.
func azNSG(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	inline, ok := r.BlocksOf("security_rule")
	if !ok {
		return tr, true
	}
	bodies := make([]Body, 0, len(inline))
	for _, b := range inline {
		bodies = append(bodies, b.Body)
	}
	attached, uncertain := ix.Attached(r, "azurerm_network_security_rule", "network_security_group_name", "name")
	if uncertain {
		return tr, true
	}
	rg, rgOK := r.Str("resource_group_name", "", false)
	for _, a := range attached {
		if arg, ok := a.Str("resource_group_name", "", false); ok && rgOK && arg != rg {
			continue
		}
		bodies = append(bodies, a.Body)
	}
	var rules []azNSGRule
	complete := true
	for _, b := range bodies {
		entries, full, ok := azNSGRuleEntries(b)
		if !ok {
			return tr, true
		}
		complete = complete && full
		rules = append(rules, entries...)
	}
	m["nsg_rules_complete"] = strconv.FormatBool(complete)
	if len(rules) > 0 {
		enc, err := json.Marshal(rules)
		if err != nil {
			return tr, true
		}
		m["ingress"] = string(enc)
	}
	return tr, true
}

// azNSGRuleEntries expands one rule into an entry per destination port
// range, as nsgRuleEntries does. full mirrors nsgRulesComplete: the rule
// names its direction, access, protocol, priority and a source.
func azNSGRuleEntries(b Body) (entries []azNSGRule, full, ok bool) {
	str := func(attr string) (string, bool) { return b.Str(attr, "", true) }
	list := func(attr string) ([]string, bool) { return gcpStrList(b, attr) }
	dir, ok1 := str("direction")
	access, ok2 := str("access")
	proto, ok3 := str("protocol")
	priority, ok4 := b.Num("priority", 0, true)
	if !ok1 || !ok2 || !ok3 || !ok4 || priority < math.MinInt32 || priority > math.MaxInt32 {
		return nil, false, false
	}
	src, ok5 := str("source_address_prefix")
	srcs, ok6 := list("source_address_prefixes")
	dst, ok7 := str("destination_address_prefix")
	dsts, ok8 := list("destination_address_prefixes")
	dstASGs, ok9 := list("destination_application_security_group_ids")
	srcASGs, ok10 := list("source_application_security_group_ids")
	sport, ok11 := str("source_port_range")
	sports, ok12 := list("source_port_ranges")
	dport, ok13 := str("destination_port_range")
	dports, ok14 := list("destination_port_ranges")
	for _, ok := range []bool{ok5, ok6, ok7, ok8, ok9, ok10, ok11, ok12, ok13, ok14} {
		if !ok {
			return nil, false, false
		}
	}
	sources := azNonEmpty(append([]string{src}, srcs...))
	full = dir != "" && access != "" && proto != "" && (len(sources) > 0 || len(srcASGs) > 0)
	if dir != "" && !strings.EqualFold(dir, "Inbound") {
		return nil, full, true
	}
	acc := "allow"
	if strings.EqualFold(access, "Deny") {
		acc = "deny"
	}
	ranges := azNonEmpty(append([]string{dport}, dports...))
	if len(ranges) == 0 {
		ranges = []string{"*"}
	}
	for _, pr := range ranges {
		from, to := azPortRange(pr)
		entries = append(entries, azNSGRule{
			Protocol:        strings.ToLower(proto),
			FromPort:        from,
			ToPort:          to,
			CIDRs:           sources,
			SourcePorts:     azNonEmpty(append([]string{sport}, sports...)),
			Destinations:    azNonEmpty(append([]string{dst}, dsts...)),
			DestinationASGs: azNonEmpty(dstASGs),
			Access:          acc,
			Priority:        int32(priority),
		})
	}
	return entries, full, true
}

func azNonEmpty(ss []string) []string {
	var out []string
	for _, s := range ss {
		if v := strings.TrimSpace(s); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// azPortRange is the collector's portRange.
func azPortRange(s string) (int32, int32) {
	if s == "*" || s == "" {
		return 0, 65535
	}
	lo, hi, isRange := strings.Cut(s, "-")
	from := azParseInt32(lo)
	if !isRange {
		return from, from
	}
	return from, azParseInt32(hi)
}

func azParseInt32(s string) int32 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 32)
	if err != nil {
		return 0
	}
	return int32(n)
}

// azKeyVault mirrors the vault's control-plane settings. Soft delete cannot
// be turned off on a vault azurerm creates, and audit logging is credited
// only from a diagnostic setting this repository attaches: one managed
// elsewhere may exist, so its absence is unknown, not off. Key, secret and
// certificate expiry are data-plane state.
func azKeyVault(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	rbac, ok := azBool(r.Body, []string{"rbac_authorization_enabled", "enable_rbac_authorization"}, false)
	m.boolean("rbac_authorization", rbac, ok)
	purge, ok := r.Bool("purge_protection_enabled", false)
	m.boolean("purge_protection", purge, ok)
	m["soft_delete"] = "true"
	pna, ok := r.Bool("public_network_access_enabled", true)
	if ok {
		m["public_network_access"] = azEnabled(pna)
	}
	if acl, present, ok := gcpBlock(r.Body, "network_acls"); ok {
		action, aok := "Allow", true
		if present {
			action, aok = acl.Str("default_action", "", false)
		}
		m.str("network_default_action", action, aok)
	}
	if azAuditLogged(r, ix) {
		m["audit_logging_enabled"] = "true"
	}
	return tr, true
}

// azAuditLogged reports whether an attached diagnostic setting with a
// destination exports the AuditEvent category or the audit/allLogs group
// (vaultAuditLogged).
func azAuditLogged(r Resource, ix *Index) bool {
	settings, _ := ix.Attached(r, "azurerm_monitor_diagnostic_setting", "target_resource_id", "")
	for _, s := range settings {
		dest := false
		for _, attr := range []string{"log_analytics_workspace_id", "storage_account_id", "eventhub_authorization_rule_id", "partner_solution_id"} {
			if _, p := s.Get(attr); p != Unset {
				dest = true
			}
		}
		if !dest {
			continue
		}
		logs, _ := s.BlocksOf("enabled_log")
		for _, l := range logs {
			c, _ := l.Str("category", "", true)
			g, _ := l.Str("category_group", "", true)
			if strings.EqualFold(c, "AuditEvent") || strings.EqualFold(g, "audit") || strings.EqualFold(g, "allLogs") {
				return true
			}
		}
	}
	return false
}

// azSQLServer mirrors sqlServerExposure.
func azSQLServer(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	v, ok := r.Str("version", "", false)
	m.str("version", v, ok)
	public, ok := r.Bool("public_network_access_enabled", true)
	if ok {
		m["public"] = strconv.FormatBool(public)
		m["public_access"] = ""
		if public {
			m["public_access"] = asset.PublicAccessPossible
		}
	}
	return tr, true
}

// azAKSCluster mirrors aksMetadata, with the AKS defaults the collector
// itself relies on (local accounts on, Azure RBAC off, public API server, no
// authorized ranges, no network policy, Defender, KMS, workload identity and
// Azure Policy off, upgrade channel none). The node OS upgrade channel's
// default changed with the API version, so it is written only when explicit.
func azAKSCluster(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}
	rbac, ok := r.Bool("role_based_access_control_enabled", true)
	m.boolean("rbac_enabled", rbac, ok)
	if aad, present, ok := gcpBlock(r.Body, "azure_active_directory_role_based_access_control"); ok {
		m["entra_integration"] = strconv.FormatBool(present)
		azr, aok := false, true
		if present {
			azr, aok = aad.Bool("azure_rbac_enabled", false)
		}
		m.boolean("azure_rbac", present && azr, aok)
	}
	lad, ok := r.Bool("local_account_disabled", false)
	m.boolean("local_accounts_disabled", lad, ok)

	private, pok := r.Bool("private_cluster_enabled", false)
	if pna, ok := r.Bool("public_network_access_enabled", true); !ok {
		pok = false
	} else if !pna {
		private = true
	}
	m.boolean("api_public", !private, pok)
	if ranges, ok := azAKSRanges(r.Body); ok {
		sort.Strings(ranges)
		m["authorized_ip_ranges"] = strings.Join(ranges, ",")
	}

	if np, present, ok := gcpBlock(r.Body, "network_profile"); ok {
		policy, pok := "none", true
		if present {
			if v, ok := np.Str("network_policy", "", true); !ok {
				pok = false
			} else if v != "" {
				policy = v
			}
			if dp, ok := azStr(np.Body, []string{"network_data_plane", "ebpf_data_plane"}, "", true); !ok {
				pok = false
			} else if strings.EqualFold(dp, "cilium") {
				policy = "cilium"
			}
		}
		m.str("network_policy", policy, pok)
	}
	for key, block := range map[string]string{"defender": "microsoft_defender", "kms_secrets": "key_management_service"} {
		if blocks, ok := r.BlocksOf(block); ok {
			m[key] = strconv.FormatBool(len(blocks) > 0)
		}
	}
	wi, ok := r.Bool("workload_identity_enabled", false)
	m.boolean("workload_identity", wi, ok)
	ap, ok := r.Bool("azure_policy_enabled", false)
	m.boolean("azure_policy_addon", ap, ok)
	ch, ok := azStr(r.Body, []string{"automatic_upgrade_channel", "automatic_channel_upgrade"}, "none", true)
	m.str("upgrade_channel", ch, ok)
	if os, p := r.Get("node_os_upgrade_channel"); p == Known && os.Kind == "string" {
		m["node_os_upgrade_channel"] = os.Str
	}
	if pools, ok := azAKSPublicIPPools(r, ix); ok {
		m["node_pools_public_ip"] = strings.Join(pools, ",")
	}
	return tr, true
}

// azAKSRanges reads the API server's authorized ranges (4.x block, 3.x
// attribute).
func azAKSRanges(b Body) ([]string, bool) {
	if _, p := b.Get("api_server_authorized_ip_ranges"); p != Unset {
		l, ok := gcpStrList(b, "api_server_authorized_ip_ranges")
		return azNonEmpty(l), ok
	}
	ap, present, ok := gcpBlock(b, "api_server_access_profile")
	if !ok {
		return nil, false
	}
	if !present {
		return nil, true
	}
	l, ok := gcpStrList(ap.Body, "authorized_ip_ranges")
	return azNonEmpty(l), ok
}

// azAKSPublicIPPools lists the node pools with node public IPs: the default
// pool and the azurerm_kubernetes_cluster_node_pool resources attached to
// the cluster. A pool resource that may attach to it leaves the list unknown.
func azAKSPublicIPPools(r Resource, ix *Index) ([]string, bool) {
	var out []string
	pool := func(b Body, fallback string) bool {
		on, ok := azBool(b, []string{"node_public_ip_enabled", "enable_node_public_ip"}, false)
		if !ok {
			return false
		}
		if on {
			n, nok := b.Str("name", "", false)
			if !nok || n == "" {
				n = fallback
			}
			out = append(out, n)
		}
		return true
	}
	dp, present, ok := gcpBlock(r.Body, "default_node_pool")
	if !ok || !present || !pool(dp.Body, "default") {
		return nil, false
	}
	attached, uncertain := azAttachedByID(r, ix, "azurerm_kubernetes_cluster_node_pool", "kubernetes_cluster_id")
	if uncertain {
		return nil, false
	}
	for _, a := range attached {
		if !pool(a.Body, a.ResourceKey()) {
			return nil, false
		}
	}
	sort.Strings(out)
	return out, true
}
