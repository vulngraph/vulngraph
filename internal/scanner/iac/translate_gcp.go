package iac

import (
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// gcpTranslators: Cloud Storage (internal/collect/gcp/gcs.go), VPC firewall
// rules (firewall.go, firewall_shadow.go), Cloud SQL (cloudsql.go,
// cloudsql_flags.go) and Compute instances (gcp.go, instance_network.go).
// Defaults are the Google provider's documented ones (v5/v6), applied only
// where the API default is fixed rather than inherited from an organization
// policy or the project.
var gcpTranslators = map[string]translator{
	"google_storage_bucket":        {provider: asset.ProviderGCP, assetType: "gcs_bucket", build: gcpStorageBucket},
	"google_compute_firewall":      {provider: asset.ProviderGCP, assetType: "gcp_firewall", build: gcpFirewall},
	"google_sql_database_instance": {provider: asset.ProviderGCP, assetType: "cloudsql_instance", build: gcpCloudSQL},
	"google_compute_instance":      {provider: asset.ProviderGCP, assetType: "gce_instance", build: gcpComputeInstance},
}

// gcpStrList returns attr as a list of strings: nil when unset, ok false when
// unresolved or not a list of strings.
func gcpStrList(b Body, attr string) ([]string, bool) {
	v, p := b.Get(attr)
	switch p {
	case Unset:
		return nil, true
	case Known:
		if v.Kind != "list" || len(v.List) != len(v.Items) {
			return nil, false
		}
		return v.List, true
	}
	return nil, false
}

// gcpBlock returns the single nested block of typ: present false when it is
// not written, ok false when a dynamic block generates it.
func gcpBlock(b Body, typ string) (blk Block, present, ok bool) {
	blocks, ok := b.BlocksOf(typ)
	if !ok {
		return Block{}, false, false
	}
	if len(blocks) == 0 {
		return Block{}, false, true
	}
	return blocks[0], true, true
}

// gcpLastSegment mirrors the collector's lastSegment of a self link.
func gcpLastSegment(s string) string {
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// gcpStorageBucket: public access prevention is effective — and the bucket
// provably not public — only when the bucket enforces it itself; "inherited"
// defers to an organization policy the configuration does not show. Uniform
// bucket-level access can likewise be forced by an organization policy, so an
// unset value is unknown. Versioning and usage logging have no such override.
func gcpStorageBucket(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	pap, ok := r.Str("public_access_prevention", "inherited", true)
	m.str("public_access_prevention", pap, ok)
	if ok && pap == "enforced" {
		m["public_access_prevention_effective"] = "enforced"
		m["public"] = "false"
	}
	uba, ok := r.BoolNoDefault("uniform_bucket_level_access")
	m.boolean("uniform_access", uba, ok)
	if v, present, ok := gcpBlock(r.Body, "versioning"); ok {
		enabled, eok := false, true
		if present {
			enabled, eok = v.Bool("enabled", false)
		}
		m.boolean("versioning", enabled, eok)
	}
	if l, present, ok := gcpBlock(r.Body, "logging"); ok {
		bucket, lok := "", true
		if present {
			bucket, lok = l.Str("log_bucket", "", false)
		}
		m.str("logging_bucket", bucket, lok)
	}
	return translation{Meta: m, Name: name(r, "name")}, true
}

// gcpFWRange is one protocol/port range of a firewall rule; a protocol with
// no ports covers all of them and "all" matches every protocol (the
// collector's fwRange).
type gcpFWRange struct {
	proto    string
	from, to int
}

// gcpFWRule is the part of a declared firewall rule its exposure is computed
// from.
type gcpFWRule struct {
	network           string // known network name, or the referenced block's address
	direction         string
	disabled          bool
	priority          int64
	sourceRanges      []string
	targetTags        []string
	targetSAs         []string
	destinationRanges []string
	allowed, denied   []gcpFWRange
	allowedSummary    string
	deniedSummary     string
}

// gcpFWRuleOf reads a firewall resource. ok is false when any input of its
// exposure is not known.
func gcpFWRuleOf(r Resource) (gcpFWRule, bool) {
	var fw gcpFWRule
	if ref, isRef := r.Refs["network"]; isRef {
		fw.network = r.Module + "/" + ref
	} else if n, ok := r.Str("network", "", false); ok {
		fw.network = gcpLastSegment(n)
	} else {
		return fw, false
	}
	var ok bool
	if fw.direction, ok = r.Str("direction", "INGRESS", true); !ok {
		return fw, false
	}
	if fw.disabled, ok = r.Bool("disabled", false); !ok {
		return fw, false
	}
	if fw.priority, ok = r.Num("priority", 1000, true); !ok {
		return fw, false
	}
	lists := map[string]*[]string{"source_ranges": &fw.sourceRanges, "target_tags": &fw.targetTags,
		"target_service_accounts": &fw.targetSAs, "destination_ranges": &fw.destinationRanges}
	for attr, dst := range lists {
		if *dst, ok = gcpStrList(r.Body, attr); !ok {
			return fw, false
		}
	}
	sourceTags, ok1 := gcpStrList(r.Body, "source_tags")
	sourceSAs, ok2 := gcpStrList(r.Body, "source_service_accounts")
	if !ok1 || !ok2 {
		return fw, false
	}
	if fw.direction == "INGRESS" && len(fw.sourceRanges) == 0 && len(sourceTags) == 0 && len(sourceSAs) == 0 {
		fw.sourceRanges = []string{"0.0.0.0/0"}
	}
	if fw.allowed, fw.allowedSummary, ok = gcpFWEntries(r.Body, "allow"); !ok {
		return fw, false
	}
	if fw.denied, fw.deniedSummary, ok = gcpFWEntries(r.Body, "deny"); !ok {
		return fw, false
	}
	return fw, true
}

// gcpFWEntries reads the allow or deny blocks into ranges and the collector's
// "proto:p1,p2-p3;proto" summary.
func gcpFWEntries(b Body, typ string) ([]gcpFWRange, string, bool) {
	blocks, ok := b.BlocksOf(typ)
	if !ok {
		return nil, "", false
	}
	var ranges []gcpFWRange
	var parts []string
	for _, blk := range blocks {
		proto, ok := blk.Str("protocol", "", false)
		ports, pok := gcpStrList(blk.Body, "ports")
		if !ok || !pok {
			return nil, "", false
		}
		proto = gcpNormaliseProto(proto)
		if len(ports) == 0 {
			parts = append(parts, proto)
			ranges = append(ranges, gcpFWRange{proto: proto, from: 0, to: 65535})
			continue
		}
		parts = append(parts, proto+":"+strings.Join(ports, ","))
		for _, p := range ports {
			lo, hi, isRange := strings.Cut(strings.TrimSpace(p), "-")
			from, err := strconv.Atoi(lo)
			if err != nil {
				continue
			}
			to := from
			if isRange {
				if to, err = strconv.Atoi(hi); err != nil {
					continue
				}
			}
			ranges = append(ranges, gcpFWRange{proto: proto, from: from, to: to})
		}
	}
	return ranges, strings.Join(parts, ";"), true
}

func gcpNormaliseProto(p string) string {
	switch p = strings.ToLower(strings.TrimSpace(p)); p {
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	case "58":
		return "ipv6-icmp"
	}
	return p
}

func gcpWorldFamilies(src []string) (v4, v6 bool) {
	for _, s := range src {
		switch strings.TrimSpace(s) {
		case "0.0.0.0/0":
			v4 = true
		case "::/0":
			v6 = true
		}
	}
	return v4, v6
}

func (fw gcpFWRule) worldIngress() bool {
	v4, v6 := gcpWorldFamilies(fw.sourceRanges)
	return !fw.disabled && fw.direction == "INGRESS" && (v4 || v6)
}

// gcpFirewall writes the rule as the collector does. Its internet exposure
// is computed the way the collector computes it (internetExposure), with the
// world-sourced deny rules this repository declares on the same network
// credited against it. A deny managed outside the repository is not visible,
// so a rule it would shadow is reported as the code declares it — the
// over-report errs towards exposure, never towards clean. Any input that is
// not known leaves every exposure key out.
func gcpFirewall(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	fw, ok := gcpFWRuleOf(r)
	tr := translation{Meta: m, Name: name(r, "name")}
	if !ok {
		return tr, true
	}
	if !strings.Contains(fw.network, "/") {
		m["network"] = fw.network
	}
	m["direction"] = fw.direction
	m["disabled"] = strconv.FormatBool(fw.disabled)
	m["priority"] = strconv.FormatInt(fw.priority, 10)
	m["source_ranges"] = strings.Join(fw.sourceRanges, ",")
	m["target_tags"] = strings.Join(fw.targetTags, ",")
	m["target_sas"] = strings.Join(fw.targetSAs, ",")
	m["destination_ranges"] = strings.Join(fw.destinationRanges, ",")
	m["allowed"] = fw.allowedSummary
	m["denied"] = fw.deniedSummary

	open := fw.worldIngress() && len(fw.allowed) > 0
	m["open_to_internet"] = strconv.FormatBool(open)
	m["deny_world"] = strconv.FormatBool(fw.worldIngress() && len(fw.denied) > 0)
	if !open {
		for _, k := range []string{"all_ports_open_to_internet", "ssh_open_to_internet", "rdp_open_to_internet", "shadowed_by_deny"} {
			m[k] = "false"
		}
		m["open_ports"] = ""
		return tr, true
	}
	var denyV4, denyV6 []gcpFWRange
	for _, other := range ix.byType["google_compute_firewall"] {
		d, ok := gcpFWRuleOf(other)
		if !ok || other.ResourceKey() == r.ResourceKey() || !d.worldIngress() || len(d.denied) == 0 ||
			d.network != fw.network || d.priority > fw.priority || !gcpTargetsCover(d, fw) || !gcpDestinationsCover(d, fw) {
			continue
		}
		dv4, dv6 := gcpWorldFamilies(d.sourceRanges)
		if dv4 {
			denyV4 = append(denyV4, d.denied...)
		}
		if dv6 {
			denyV6 = append(denyV6, d.denied...)
		}
	}
	v4, v6 := gcpWorldFamilies(fw.sourceRanges)
	var reachable []gcpFWRange
	if v4 {
		reachable = append(reachable, gcpSubtractRanges(fw.allowed, denyV4)...)
	}
	if v6 {
		reachable = append(reachable, gcpSubtractRanges(fw.allowed, denyV6)...)
	}
	all := gcpRangeCovered(reachable, gcpFWRange{proto: "tcp", from: 0, to: 65535})
	m["shadowed_by_deny"] = strconv.FormatBool(len(reachable) == 0)
	m["all_ports_open_to_internet"] = strconv.FormatBool(all)
	m["ssh_open_to_internet"] = strconv.FormatBool(!all && gcpRangeCovered(reachable, gcpFWRange{proto: "tcp", from: 22, to: 22}))
	m["rdp_open_to_internet"] = strconv.FormatBool(!all && gcpRangeCovered(reachable, gcpFWRange{proto: "tcp", from: 3389, to: 3389}))
	m["open_ports"] = gcpFWSummary(reachable)
	return tr, true
}

// gcpTargetsCover: a deny with no targets covers the whole network; otherwise
// it must name every tag or service account the allow targets.
func gcpTargetsCover(d, r gcpFWRule) bool {
	if len(d.targetTags) == 0 && len(d.targetSAs) == 0 {
		return true
	}
	if len(r.targetTags) > 0 && gcpSubset(r.targetTags, d.targetTags) {
		return true
	}
	return len(r.targetSAs) > 0 && gcpSubset(r.targetSAs, d.targetSAs)
}

// gcpDestinationsCover credits a destination-limited deny only for an allow
// limited to exactly those destinations; the collector's prefix containment
// is narrowed to equality, which can only credit fewer denies.
func gcpDestinationsCover(d, r gcpFWRule) bool {
	if len(d.destinationRanges) == 0 {
		return true
	}
	return len(r.destinationRanges) > 0 && gcpSubset(r.destinationRanges, d.destinationRanges)
}

func gcpSubset(small, big []string) bool {
	for _, s := range small {
		if !containsString(big, s) {
			return false
		}
	}
	return true
}

func gcpSubtractRanges(allowed, denied []gcpFWRange) []gcpFWRange {
	var out []gcpFWRange
	for _, a := range allowed {
		pieces := []gcpFWRange{a}
		for _, d := range denied {
			if d.proto != "all" && d.proto != a.proto {
				continue
			}
			var next []gcpFWRange
			for _, p := range pieces {
				if d.to < p.from || d.from > p.to {
					next = append(next, p)
					continue
				}
				if d.from > p.from {
					next = append(next, gcpFWRange{proto: p.proto, from: p.from, to: d.from - 1})
				}
				if d.to < p.to {
					next = append(next, gcpFWRange{proto: p.proto, from: d.to + 1, to: p.to})
				}
			}
			pieces = next
		}
		out = append(out, pieces...)
	}
	return out
}

func gcpRangeCovered(ranges []gcpFWRange, want gcpFWRange) bool {
	var match []gcpFWRange
	for _, r := range ranges {
		if r.proto == "all" || r.proto == want.proto {
			match = append(match, r)
		}
	}
	gcpSortRanges(match)
	next := want.from
	for _, r := range match {
		if r.from > next {
			break
		}
		if r.to >= next {
			next = r.to + 1
		}
		if next > want.to {
			return true
		}
	}
	return false
}

func gcpSortRanges(rs []gcpFWRange) {
	for i := 1; i < len(rs); i++ {
		for j := i; j > 0 && rs[j].from < rs[j-1].from; j-- {
			rs[j], rs[j-1] = rs[j-1], rs[j]
		}
	}
}

// gcpFWSummary renders ranges in the collector's merged, protocol-sorted form.
func gcpFWSummary(ranges []gcpFWRange) string {
	byProto := map[string][]gcpFWRange{}
	var protos []string
	for _, r := range ranges {
		if _, ok := byProto[r.proto]; !ok {
			protos = append(protos, r.proto)
		}
		byProto[r.proto] = append(byProto[r.proto], r)
	}
	for i := 1; i < len(protos); i++ {
		for j := i; j > 0 && protos[j] < protos[j-1]; j-- {
			protos[j], protos[j-1] = protos[j-1], protos[j]
		}
	}
	var parts []string
	for _, proto := range protos {
		rs := byProto[proto]
		gcpSortRanges(rs)
		var merged []gcpFWRange
		for _, r := range rs {
			if n := len(merged); n > 0 && r.from <= merged[n-1].to+1 {
				merged[n-1].to = max(merged[n-1].to, r.to)
				continue
			}
			merged = append(merged, r)
		}
		if len(merged) == 1 && merged[0].from == 0 && merged[0].to == 65535 {
			parts = append(parts, proto)
			continue
		}
		var ports []string
		for _, mr := range merged {
			if mr.from == mr.to {
				ports = append(ports, strconv.Itoa(mr.from))
			} else {
				ports = append(ports, strconv.Itoa(mr.from)+"-"+strconv.Itoa(mr.to))
			}
		}
		parts = append(parts, proto+":"+strings.Join(ports, ","))
	}
	return strings.Join(parts, ";")
}

// gcpCISDatabaseFlags are the flags the collector stamps per engine
// (cloudsql_flags.go cisDatabaseFlags).
var gcpCISDatabaseFlags = map[string][]string{
	"MYSQL": {"skip_show_database", "local_infile", "cloudsql_iam_authentication"},
	"POSTGRES": {
		"log_error_verbosity", "log_connections", "log_disconnections", "log_statement",
		"log_min_messages", "log_min_error_statement", "log_min_duration_statement",
		"cloudsql.enable_pgaudit", "cloudsql.iam_authentication",
	},
	"SQLSERVER": {
		"external scripts enabled", "cross db ownership chaining", "user connections",
		"user options", "remote access", "3625", "contained database authentication",
	},
}

func gcpDBFlagKey(flag string) string {
	var b strings.Builder
	b.WriteString("db_flag_")
	for _, c := range strings.ToLower(flag) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// gcpCloudSQL: the settings the collector reads from ipConfiguration,
// backupConfiguration and databaseFlags, with the API defaults the Google
// provider documents (public IPv4 on, TLS not required, backups and deletion
// protection off). A CIS flag the configuration does not set is written as
// "" — at its engine default — exactly as the collector does.
func gcpCloudSQL(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	version, vok := r.Str("database_version", "", false)
	m.str("version", version, vok)
	tr := translation{Meta: m, Name: name(r, "name")}
	settings, present, ok := gcpBlock(r.Body, "settings")
	if !ok || !present {
		return tr, true
	}
	if ip, present, ok := gcpBlock(settings.Body, "ip_configuration"); ok {
		gcpCloudSQLIP(m, ip, present)
	}
	if bc, present, ok := gcpBlock(settings.Body, "backup_configuration"); ok {
		enabled, binlog, eok, bok := false, false, true, true
		if present {
			enabled, eok = bc.Bool("enabled", false)
			binlog, bok = bc.Bool("binary_log_enabled", false)
		}
		m.boolean("backups", enabled, eok)
		if bok {
			m["log_bin"] = ""
			if binlog {
				m["log_bin"] = "true"
			}
		}
	}
	dp, ok := settings.Bool("deletion_protection_enabled", false)
	m.boolean("deletion_protection_enabled", dp, ok)
	if vok {
		gcpCloudSQLFlags(m, settings.Body, version)
	}
	return tr, true
}

func gcpCloudSQLIP(m meta, ip Block, present bool) {
	ipv4, sslMode, requireSSL := true, "", false
	ok4, okMode, okReq := true, true, true
	var networks []string
	okNets := true
	if present {
		ipv4, ok4 = ip.Bool("ipv4_enabled", true)
		sslMode, okMode = ip.Str("ssl_mode", "", true)
		requireSSL, okReq = ip.Bool("require_ssl", false)
		blocks, ok := ip.BlocksOf("authorized_networks")
		okNets = ok
		for _, n := range blocks {
			v, ok := n.Str("value", "", false)
			if !ok {
				okNets = false
				break
			}
			if v = strings.TrimSpace(v); v != "" {
				networks = append(networks, v)
			}
		}
	}
	if ok4 {
		m["public"] = strconv.FormatBool(ipv4)
		m["public_access"] = asset.PublicAccessNone
		if ipv4 {
			m["public_access"] = asset.PublicAccessPossible
		}
	}
	m.boolean("require_ssl", requireSSL, okReq)
	m.str("ssl_mode", sslMode, okMode)
	if okNets {
		m["authorized_networks"] = strings.Join(networks, ",")
		v4, v6 := gcpWorldFamilies(networks)
		m["authorized_networks_world"] = strconv.FormatBool(v4 || v6)
	}
}

func gcpCloudSQLFlags(m meta, settings Body, version string) {
	engine := ""
	for e := range gcpCISDatabaseFlags {
		if strings.HasPrefix(strings.ToUpper(version), e) {
			engine = e
		}
	}
	if engine == "" {
		return
	}
	blocks, ok := settings.BlocksOf("database_flags")
	if !ok {
		return
	}
	flags := map[string]string{}
	unknown := map[string]bool{}
	for _, f := range blocks {
		n, ok := f.Str("name", "", false)
		if !ok {
			return // a flag whose name is unknown may be any of them
		}
		v, ok := f.Str("value", "", false)
		if !ok {
			unknown[n] = true
			continue
		}
		flags[n] = strings.ToLower(strings.TrimSpace(v))
	}
	for _, flag := range gcpCISDatabaseFlags[engine] {
		if !unknown[flag] {
			m[gcpDBFlagKey(flag)] = flags[flag]
		}
	}
}

// gcpCloudPlatformScope is the full-access OAuth scope; the provider also
// accepts its "cloud-platform" alias.
const gcpCloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

// gcpComputeInstance: exec_role is written only for a service account whose
// email the configuration names — an unset email is the project's default
// account, whose address needs the project number. The OS Login, serial port
// and project-SSH-key controls resolve instance-first, project-second, so
// only an instance-level value is known. Shielded VM defaults depend on the
// image, so the block's own defaults apply only when it is written.
func gcpComputeInstance(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name"), Tags: gcpLabels(r)}
	if sa, present, ok := gcpBlock(r.Body, "service_account"); ok && present {
		email, eok := sa.Str("email", "", false)
		scopes, sok := gcpStrList(sa.Body, "scopes")
		if eok && email != "" && email != "default" {
			m["exec_role"] = "serviceAccount:" + email
			if sok {
				full := containsString(scopes, gcpCloudPlatformScope) || containsString(scopes, "cloud-platform")
				m["sa_cloud_platform_scope"] = strconv.FormatBool(full)
			}
		}
	}
	fwd, ok := r.Bool("can_ip_forward", false)
	m.boolean("can_ip_forward", fwd, ok)
	if cc, present, ok := gcpBlock(r.Body, "confidential_instance_config"); ok {
		on, cok := false, true
		if present {
			on, cok = cc.Bool("enable_confidential_compute", false)
			if t, tok := cc.Str("confidential_instance_type", "", true); !tok {
				cok = false
			} else if t != "" {
				on = true
			}
		}
		m.boolean("confidential_compute", on, cok)
	}
	if ext, ok := gcpExternalIP(r.Body); ok {
		m["external_ip_configured"] = strconv.FormatBool(ext)
	}
	if sh, present, ok := gcpBlock(r.Body, "shielded_instance_config"); ok && present {
		sb, ok1 := sh.Bool("enable_secure_boot", false)
		vtpm, ok2 := sh.Bool("enable_vtpm", true)
		im, ok3 := sh.Bool("enable_integrity_monitoring", true)
		m.boolean("shielded_secure_boot", sb, ok1)
		m.boolean("shielded_vtpm", vtpm, ok2)
		m.boolean("shielded_integrity_monitoring", im, ok3)
	}
	if md, p := r.Get("metadata"); p == Known && md.Kind == "map" {
		for key, out := range map[string]string{"enable-oslogin": "oslogin", "serial-port-enable": "serial_port_enabled", "block-project-ssh-keys": "project_ssh_keys_blocked"} {
			if v, ok := md.Map[key]; ok {
				s, sok := v.Str, v.Kind == "string"
				if v.Kind == "bool" {
					s, sok = strconv.FormatBool(v.Bool), true
				}
				if sok {
					m[out] = strconv.FormatBool(gcpTruthy(s))
				}
			}
		}
	}
	return tr, true
}

// gcpExternalIP reports whether any network interface has an access config
// (IPv4 or IPv6). ok is false when a dynamic block hides one.
func gcpExternalIP(b Body) (ext, ok bool) {
	nics, ok := b.BlocksOf("network_interface")
	if !ok || len(nics) == 0 {
		return false, false
	}
	for _, n := range nics {
		for _, typ := range []string{"access_config", "ipv6_access_config"} {
			acs, ok := n.BlocksOf(typ)
			if !ok {
				return false, false
			}
			if len(acs) > 0 {
				ext = true
			}
		}
	}
	return ext, true
}

// gcpTruthy is the collector's gceTruthy.
func gcpTruthy(v string) bool {
	return strings.EqualFold(v, "true") || v == "1"
}

// gcpLabels returns known labels, the collector's asset Tags.
func gcpLabels(r Resource) map[string]string {
	v, ok := r.Attrs["labels"]
	if !ok || v.Kind != "map" {
		return nil
	}
	out := make(map[string]string, len(v.Map))
	for k, lv := range v.Map {
		if lv.Kind != "string" {
			return nil
		}
		out[k] = lv.Str
	}
	return out
}
