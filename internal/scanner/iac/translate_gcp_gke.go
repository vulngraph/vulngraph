package iac

import (
	"sort"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// gcpGKETranslators: GKE clusters (internal/collect/gcp/gke.go,
// gke_posture.go). The node-pool keys fold every pool of the cluster — the
// default pool, inline node_pool blocks and google_container_node_pool
// resources attached to it — the way the collector folds the cluster's
// nodePools.
var gcpGKETranslators = map[string]translator{
	"google_container_cluster": {provider: asset.ProviderGCP, assetType: "gke_cluster", build: gcpGKECluster},
}

// gcpGKECluster writes the cluster settings the configuration settles, with
// the Google provider's documented Standard-cluster defaults (v5/v6). An
// Autopilot cluster — or one whose mode is not known — gets only its explicit
// values: Autopilot fixes many of these settings itself. Settings whose API
// default changed over time (release channel enrollment, VPC-native
// networking, security posture, database encryption state) are written only
// when explicit.
func gcpGKECluster(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name")}
	autopilot, ok := r.Bool("enable_autopilot", false)
	standard := ok && !autopilot

	set := func(key, attr string, def bool) {
		if standard {
			v, ok := r.Bool(attr, def)
			m.boolean(key, v, ok)
			return
		}
		v, ok := r.BoolNoDefault(attr)
		m.boolean(key, v, ok)
	}
	set("legacy_abac", "enable_legacy_abac", false)
	set("shielded_nodes", "enable_shielded_nodes", true)
	set("intranode_visibility", "enable_intranode_visibility", false)
	set("kubernetes_alpha", "enable_kubernetes_alpha", false)

	gcpGKEPresence(m, r.Body, standard)
	gcpGKEEndpoint(m, r.Body)
	if standard {
		for key, def := range map[string]string{"logging_service": "logging.googleapis.com/kubernetes", "monitoring_service": "monitoring.googleapis.com/kubernetes"} {
			v, ok := r.Str(key, def, true)
			m.str(key, v, ok)
		}
		dp, ok := r.Str("datapath_provider", "", true)
		if ok && dp == "LEGACY_DATAPATH" {
			dp = ""
		}
		m.str("datapath_provider", dp, ok)
	}
	if nm, p := r.Get("networking_mode"); p == Known && nm.Kind == "string" {
		m["vpc_native"] = strconv.FormatBool(nm.Str == "VPC_NATIVE")
	} else if p == Unset {
		if _, present, ok := gcpBlock(r.Body, "ip_allocation_policy"); ok && present {
			m["vpc_native"] = "true"
		}
	}
	if rc, present, ok := gcpBlock(r.Body, "release_channel"); ok && present {
		if ch, ok := rc.Str("channel", "", false); ok {
			if ch == "UNSPECIFIED" {
				ch = ""
			}
			m["release_channel"] = ch
		}
	}
	if sp, present, ok := gcpBlock(r.Body, "security_posture_config"); ok && present {
		if mode, ok := sp.Str("mode", "", false); ok && mode != "" && mode != "MODE_UNSPECIFIED" {
			m["security_posture_mode"] = mode
		}
	}
	if de, present, ok := gcpBlock(r.Body, "database_encryption"); ok && present {
		if st, ok := de.Str("state", "", false); ok && st != "" {
			m["secrets_encryption"] = st
		}
	}
	if standard {
		gcpGKENodePools(m, r, ix)
	}
	return tr, true
}

// gcpGKEPresence writes the settings the API reports by a sub-object's
// presence: Workload Identity, Google Groups RBAC, NetworkPolicy, Binary
// Authorization and the master auth flags.
func gcpGKEPresence(m meta, b Body, standard bool) {
	if wi, present, ok := gcpBlock(b, "workload_identity_config"); ok && (present || standard) {
		pool, pok := "", true
		if present {
			pool, pok = wi.Str("workload_pool", "", false)
		}
		m.boolean("workload_identity", pool != "", pok)
	}
	if ag, present, ok := gcpBlock(b, "authenticator_groups_config"); ok && (present || standard) {
		on, aok := false, true
		if present {
			var g string
			g, aok = ag.Str("security_group", "", false)
			on = g != ""
		}
		m.boolean("google_groups_rbac", on, aok)
	}
	if np, present, ok := gcpBlock(b, "network_policy"); ok && (present || standard) {
		on, nok := false, true
		if present {
			on, nok = np.Bool("enabled", false)
		}
		m.boolean("network_policy", on, nok)
	}
	if ba, present, ok := gcpBlock(b, "binary_authorization"); ok {
		mode, bok := "DISABLED", true
		if present {
			if em, ok := ba.Str("evaluation_mode", "", true); !ok {
				bok = false
			} else if em != "" && em != "EVALUATION_MODE_UNSPECIFIED" {
				mode = em
			} else if en, ok := ba.Bool("enabled", false); !ok {
				bok = false
			} else if en {
				mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
			}
		} else if en, ok := b.Bool("enable_binary_authorization", false); !ok {
			bok = false
		} else if en {
			mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
		}
		m.str("binary_authorization", mode, bok)
	}
	if ma, present, ok := gcpBlock(b, "master_auth"); ok {
		issued, iok := false, true
		basic, bok := false, true
		if present {
			if cc, cpresent, cok := gcpBlock(ma.Body, "client_certificate_config"); !cok {
				iok = false
			} else if cpresent {
				issued, iok = cc.Bool("issue_client_certificate", false)
			}
			for _, attr := range []string{"username", "password"} {
				v, ok := ma.Str(attr, "", true)
				if !ok {
					bok = false
				}
				basic = basic || v != ""
			}
		}
		m.boolean("client_certificate_issued", issued, iok)
		m.boolean("basic_auth", basic, bok)
	}
}

// gcpGKEEndpoint resolves the control plane's public endpoint and authorized
// networks as controlPlaneAccess does: the endpoints config when written,
// else the legacy private cluster config, where no config is a public
// endpoint.
func gcpGKEEndpoint(m meta, b Body) {
	public, pok := true, true
	cp, cpPresent, ok := gcpBlock(b, "control_plane_endpoints_config")
	if !ok {
		return
	}
	var ipc Block
	ipPresent := false
	if cpPresent {
		if ipc, ipPresent, ok = gcpBlock(cp.Body, "ip_endpoints_config"); !ok {
			return
		}
	}
	if ipPresent {
		en, eok := ipc.Bool("enabled", true)
		pub, puok := ipc.Bool("enable_public_endpoint", true)
		public, pok = en && pub, eok && puok
		m.boolean("ip_endpoints_enabled", en, eok)
	} else {
		m["ip_endpoints_enabled"] = "true"
		pc, present, ok := gcpBlock(b, "private_cluster_config")
		if !ok {
			return
		}
		if present {
			priv, ok := pc.Bool("enable_private_endpoint", false)
			public, pok = !priv, ok
		}
	}
	m.boolean("public_endpoint", public, pok)

	an, present, ok := gcpBlock(b, "master_authorized_networks_config")
	if !ok {
		return
	}
	if !present {
		m["authorized_networks"] = "false"
		m["authorized_networks_world"] = "false"
	} else {
		m["authorized_networks"] = "true"
		cidrs, ok := an.BlocksOf("cidr_blocks")
		world, wok := false, ok
		for _, c := range cidrs {
			v, ok := c.Str("cidr_block", "", false)
			if !ok {
				wok = false
				break
			}
			v4, v6 := gcpWorldFamilies([]string{v})
			world = world || v4 || v6
		}
		m.boolean("authorized_networks_world", world, wok)
	}
	if pok && public && (m["authorized_networks"] == "false" || m["authorized_networks_world"] == "true") {
		m["public_access"] = asset.PublicAccessPossible
	}
}

// gcpGKEPool is one node pool's settings.
type gcpGKEPool struct {
	name   string
	config Block
	hasCfg bool
	body   Body // the pool (management, network_config); the cluster for the default pool
	isDflt bool
}

// gcpGKENodePools writes the node_pools_* keys: the comma-joined names of the
// pools violating each setting, "" when every pool was read and none does. A
// pool set the configuration does not fully show — a dynamic node_pool, an
// unknown remove_default_node_pool, or a google_container_node_pool that may
// attach to this cluster — leaves every key out.
func gcpGKENodePools(m meta, r Resource, ix *Index) {
	pools, ok := gcpGKEPoolsOf(r, ix)
	if !ok {
		return
	}
	clusterPrivate := false
	if pc, present, ok := gcpBlock(r.Body, "private_cluster_config"); !ok {
		return
	} else if present {
		if clusterPrivate, ok = pc.Bool("enable_private_nodes", false); !ok {
			return
		}
	}
	type setting struct {
		key string
		bad func(p gcpGKEPool) (bad, known bool)
	}
	cfgBool := func(p gcpGKEPool, block, attr string, def bool) (bool, bool) {
		if !p.hasCfg {
			return def, true
		}
		blk, present, ok := gcpBlock(p.config.Body, block)
		if !ok {
			return false, false
		}
		if !present {
			return def, true
		}
		return blk.Bool(attr, def)
	}
	settings := []setting{
		{"node_pools_no_auto_upgrade", func(p gcpGKEPool) (bool, bool) {
			v, ok := gcpPoolManagement(p, "auto_upgrade")
			return !v, ok
		}},
		{"node_pools_no_auto_repair", func(p gcpGKEPool) (bool, bool) {
			v, ok := gcpPoolManagement(p, "auto_repair")
			return !v, ok
		}},
		{"node_pools_no_secure_boot", func(p gcpGKEPool) (bool, bool) {
			v, ok := cfgBool(p, "shielded_instance_config", "enable_secure_boot", false)
			return !v, ok
		}},
		{"node_pools_no_integrity_monitoring", func(p gcpGKEPool) (bool, bool) {
			v, ok := cfgBool(p, "shielded_instance_config", "enable_integrity_monitoring", true)
			return !v, ok
		}},
		{"node_pools_not_cos", func(p gcpGKEPool) (bool, bool) {
			img, ok := "COS_CONTAINERD", true
			if p.hasCfg {
				img, ok = p.config.Str("image_type", "COS_CONTAINERD", true)
			}
			return !strings.EqualFold(img, "COS_CONTAINERD"), ok
		}},
		{"node_pools_no_boot_disk_cmek", func(p gcpGKEPool) (bool, bool) {
			key, ok := "", true
			if p.hasCfg {
				key, ok = p.config.Str("boot_disk_kms_key", "", true)
			}
			return key == "", ok
		}},
		{"node_pools_default_sa", func(p gcpGKEPool) (bool, bool) {
			sa, ok := "", true
			if p.hasCfg {
				sa, ok = p.config.Str("service_account", "", true)
			}
			return sa == "" || sa == "default" || strings.HasSuffix(sa, "-compute@developer.gserviceaccount.com"), ok
		}},
		{"node_pools_no_gke_metadata", func(p gcpGKEPool) (bool, bool) {
			if !p.hasCfg {
				return false, false
			}
			wm, present, ok := gcpBlock(p.config.Body, "workload_metadata_config")
			if !ok || !present {
				return false, false // its default follows the cluster's Workload Identity
			}
			mode, ok := wm.Str("mode", "", false)
			return mode != "GKE_METADATA", ok
		}},
		{"node_pools_public_nodes", func(p gcpGKEPool) (bool, bool) {
			if p.isDflt {
				return !clusterPrivate, true
			}
			nc, present, ok := gcpBlock(p.body, "network_config")
			if !ok {
				return false, false
			}
			if present {
				if v, p := nc.Get("enable_private_nodes"); p == Known && v.Kind == "bool" {
					return !v.Bool, true
				} else if p == Unresolved {
					return false, false
				}
			}
			return !clusterPrivate, true
		}},
	}
	for _, s := range settings {
		var names []string
		unknown := false
		for _, p := range pools {
			bad, known := s.bad(p)
			switch {
			case !known:
				unknown = true
			case bad:
				names = append(names, p.name)
			}
		}
		if len(names) == 0 && unknown {
			continue
		}
		sort.Strings(names)
		m[s.key] = strings.Join(names, ",")
	}
}

// gcpPoolManagement reads a pool's management setting; both default on in
// the provider for every pool, the default pool included.
func gcpPoolManagement(p gcpGKEPool, attr string) (bool, bool) {
	if p.isDflt {
		return true, true
	}
	mg, present, ok := gcpBlock(p.body, "management")
	if !ok {
		return false, false
	}
	if !present {
		return true, true
	}
	return mg.Bool(attr, true)
}

func gcpGKEPoolsOf(r Resource, ix *Index) ([]gcpGKEPool, bool) {
	var pools []gcpGKEPool
	removeDefault, ok := r.Bool("remove_default_node_pool", false)
	if !ok {
		return nil, false
	}
	inline, ok := r.BlocksOf("node_pool")
	if !ok {
		return nil, false
	}
	if !removeDefault && len(inline) == 0 {
		cfg, present, ok := gcpBlock(r.Body, "node_config")
		if !ok {
			return nil, false
		}
		pools = append(pools, gcpGKEPool{name: "default-pool", config: cfg, hasCfg: present, body: r.Body, isDflt: true})
	}
	for _, np := range inline {
		p, ok := gcpPoolFrom(np.Body)
		if !ok {
			return nil, false
		}
		pools = append(pools, p)
	}
	attached, uncertain := ix.Attached(r, "google_container_node_pool", "cluster", "name")
	if uncertain {
		return nil, false
	}
	for _, np := range attached {
		p, ok := gcpPoolFrom(np.Body)
		if !ok {
			return nil, false
		}
		if p.name == "" {
			p.name = np.ResourceKey()
		}
		pools = append(pools, p)
	}
	return pools, true
}

func gcpPoolFrom(b Body) (gcpGKEPool, bool) {
	n, ok := b.Str("name", "", true)
	if !ok {
		return gcpGKEPool{}, false
	}
	cfg, present, ok := gcpBlock(b, "node_config")
	if !ok {
		return gcpGKEPool{}, false
	}
	return gcpGKEPool{name: n, config: cfg, hasCfg: present, body: b}, true
}
