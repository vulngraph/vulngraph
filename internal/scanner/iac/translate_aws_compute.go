package iac

import (
	"sort"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// awsNetInstance mirrors internal/collect/aws/instances.go for what a
// declaration settles:
//   - http_tokens / http_endpoint only from an explicit metadata_options
//     setting: unset, the AMI's IMDS support or the account default decides;
//   - iam_instance_profile: "" when none is attached (the collector's
//     observed-none), else the declared profile — a literal name, or the
//     address of the profile resource it references;
//   - eni_count and source_dest_check_disabled_enis only when the instance
//     creates its own primary interface and nothing attaches another one.
//
// A launch_template block can supply any of these, so it leaves every unset
// one unknown. PublicIP is never set: a public address exists only after
// launch.
func awsNetInstance(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	lts, ok := r.BlocksOf("launch_template")
	fromTemplate := !ok || len(lts) > 0

	if mos, ok := r.BlocksOf("metadata_options"); ok && len(mos) == 1 {
		awsNetIMDS(m, mos[0].Body, false)
	}

	switch v, p := r.Get("iam_instance_profile"); {
	case p == Known && v.Kind == "string":
		m["iam_instance_profile"] = v.Str
	case p == Unresolved && r.Refs["iam_instance_profile"] != "":
		m["iam_instance_profile"] = r.Refs["iam_instance_profile"]
	case p == Unset && !fromTemplate:
		m["iam_instance_profile"] = ""
	}

	attached, uncertain := ix.Attached(r, "aws_network_interface_attachment", "instance_id", "")
	nis, nisKnown := r.BlocksOf("network_interface")
	if !fromTemplate && !uncertain && nisKnown {
		primary := 1
		if len(nis) > 0 {
			primary = len(nis)
		}
		m.num("eni_count", int64(primary+len(attached)), true)
		if len(nis) == 0 && len(attached) == 0 {
			sdc, ok := r.Bool("source_dest_check", true)
			if ok && sdc {
				m["source_dest_check_disabled_enis"] = ""
			} else if ok {
				m["source_dest_check_disabled_enis"] = "primary"
			}
		}
	}
	return translation{Meta: m, Name: knownTags(r)["Name"], Tags: knownTags(r)}, true
}

// awsNetIMDS writes http_tokens and http_endpoint from a metadata_options
// block. unsetIsEmpty reads an unset http_tokens as "" — a launch template
// that imposes nothing — rather than unknown.
func awsNetIMDS(m meta, b Body, unsetIsEmpty bool) {
	if t, ok := b.Str("http_tokens", "", unsetIsEmpty); ok {
		m["http_tokens"] = t
	}
	if e, ok := b.Str("http_endpoint", "", false); ok {
		m["http_endpoint"] = e
	}
}

// awsNetLaunchTemplate mirrors launchTemplateMeta. A template imposes only
// what it sets: with no metadata_options http_tokens is "" (the launch takes
// the AMI or account default), public_ip_interfaces counts interfaces with
// associate_public_ip_address true, and unencrypted_ebs_volumes counts EBS
// mappings with encrypted explicitly false.
func awsNetLaunchTemplate(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	if mos, ok := r.BlocksOf("metadata_options"); ok {
		switch len(mos) {
		case 0:
			m["http_tokens"] = ""
		case 1:
			awsNetIMDS(m, mos[0].Body, true)
		}
	}
	if nis, ok := r.BlocksOf("network_interfaces"); ok {
		public, known := 0, true
		for _, ni := range nis {
			v, ok := ni.Bool("associate_public_ip_address", false)
			known = known && ok
			if v {
				public++
			}
		}
		m.num("public_ip_interfaces", int64(public), known)
	}
	if bds, ok := r.BlocksOf("block_device_mappings"); ok {
		unencrypted, known := 0, true
		for _, bd := range bds {
			ebs, ok := bd.BlocksOf("ebs")
			if !ok {
				known = false
				continue
			}
			for _, e := range ebs {
				if _, p := e.Get("encrypted"); p == Unset {
					continue
				}
				v, ok := e.BoolNoDefault("encrypted")
				known = known && ok
				if ok && !v {
					unencrypted++
				}
			}
		}
		m.num("unencrypted_ebs_volumes", int64(unencrypted), known)
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// awsNetLoadBalancer mirrors elb.go and elb_detail.go for an ELBv2 balancer:
// scheme, type, availability_zone_count from literal subnets, the attributes
// with the API's defaults (deletion protection off, desync mitigation
// "defensive", invalid headers kept, access logs off — the last three ALB
// only), and the listener summaries from the aws_lb_listener resources
// attached to it.
func awsNetLoadBalancer(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	internal, ok := r.Bool("internal", false)
	if ok {
		m["scheme"] = "internet-facing"
		if internal {
			m["scheme"] = "internal"
		}
		m.boolean("public", !internal, true)
	}
	lbType, typeOK := r.Str("load_balancer_type", "application", true)
	m.str("type", lbType, typeOK)

	if subnets, p := r.Get("subnets"); p == Known && subnets.Kind == "list" && len(subnets.List) == len(subnets.Items) {
		m.num("availability_zone_count", int64(len(subnets.List)), true)
	} else if maps, ok := r.BlocksOf("subnet_mapping"); ok && len(maps) > 0 && p == Unset {
		m.num("availability_zone_count", int64(len(maps)), true)
	}

	dp, ok := r.Bool("enable_deletion_protection", false)
	m.str("deletion_protection", strconv.FormatBool(dp), ok)
	if typeOK && lbType == "application" {
		desync, ok := r.Str("desync_mitigation_mode", "defensive", true)
		m.str("desync_mitigation_mode", desync, ok)
		drop, ok := r.Bool("drop_invalid_header_fields", false)
		m.str("drop_invalid_header_fields", strconv.FormatBool(drop), ok)
		if logs, ok := r.BlocksOf("access_logs"); ok {
			switch len(logs) {
			case 0:
				m["access_logs_s3_enabled"] = "false"
			case 1:
				en, ok := logs[0].Bool("enabled", false)
				m.str("access_logs_s3_enabled", strconv.FormatBool(en), ok)
			}
		}
	}
	if typeOK {
		awsNetListeners(m, r, ix, lbType)
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// awsNetListenerTypes are the listener resource types, the second the alias
// of the first.
var awsNetListenerTypes = []string{"aws_lb_listener", "aws_alb_listener"}

// awsNetListeners writes listener_count, plaintext_listeners,
// tls_listener_policies and, for an ALB, http_listeners_without_https_redirect
// and http_listeners_with_https_redirect, in listenerPosture's encoding. Any listener this cannot read — an unknown
// protocol or port, or one that may attach to this balancer — leaves all of
// them out.
func awsNetListeners(m meta, r Resource, ix *Index, lbType string) {
	type listener struct {
		port     int64
		proto    string
		policy   string
		redirect bool
		readable bool
	}
	var ls []listener
	for _, typ := range awsNetListenerTypes {
		attached, uncertain := ix.Attached(r, typ, "load_balancer_arn", "")
		if uncertain {
			return
		}
		for _, a := range attached {
			defProto := "HTTP"
			if lbType != "application" {
				defProto = ""
			}
			proto, ok := a.Str("protocol", defProto, defProto != "")
			if !ok {
				return
			}
			proto = strings.ToUpper(proto)
			port, ok := a.Num("port", 0, lbType == "gateway")
			if !ok {
				return
			}
			l := listener{port: port, proto: proto, readable: true}
			if proto == "HTTPS" || proto == "TLS" {
				pol, ok := a.Str("ssl_policy", "ELBSecurityPolicy-2016-08", true)
				if !ok {
					return
				}
				l.policy = pol
			}
			if lbType == "application" && proto == "HTTP" {
				l.redirect, l.readable = awsNetRedirectsToHTTPS(a, ix)
			}
			ls = append(ls, l)
		}
	}
	sort.SliceStable(ls, func(i, j int) bool { return ls[i].port < ls[j].port })
	var plaintext, policies, noRedirect, redirect []string
	redirectKnown := true
	for _, l := range ls {
		port := strconv.FormatInt(l.port, 10)
		switch l.proto {
		case "HTTPS", "TLS":
			policies = append(policies, l.proto+":"+port+"="+l.policy)
		case "GENEVE", "QUIC", "":
		default:
			plaintext = append(plaintext, l.proto+":"+port)
		}
		if lbType == "application" && l.proto == "HTTP" {
			redirectKnown = redirectKnown && l.readable
			if l.redirect {
				redirect = append(redirect, port)
			} else {
				noRedirect = append(noRedirect, port)
			}
		}
	}
	m["listener_count"] = strconv.Itoa(len(ls))
	m["plaintext_listeners"] = strings.Join(plaintext, ",")
	m["tls_listener_policies"] = strings.Join(policies, ",")
	if lbType == "application" && redirectKnown {
		m["http_listeners_without_https_redirect"] = portList(noRedirect)
		m["http_listeners_with_https_redirect"] = portList(redirect)
	}
}

// portList renders listener ports for the HTTPS-redirect keys: "none" for no
// port, so a read that found none is never the empty value of a key that was
// not read.
func portList(ports []string) string {
	if len(ports) == 0 {
		return "none"
	}
	return strings.Join(ports, ",")
}

// awsNetRedirectsToHTTPS is redirectsToHTTPS over an HTTP listener's
// default actions and the listener rules attached to it: a forward anywhere
// serves clear text; otherwise some action must redirect to HTTPS. readable
// is false when an action or an attached rule is not known.
func awsNetRedirectsToHTTPS(l Resource, ix *Index) (redirect, readable bool) {
	actions, ok := l.BlocksOf("default_action")
	if !ok {
		return false, false
	}
	for _, typ := range []string{"aws_lb_listener_rule", "aws_alb_listener_rule"} {
		rules, uncertain := ix.Attached(l, typ, "listener_arn", "")
		if uncertain {
			return false, false
		}
		for _, rule := range rules {
			ra, ok := rule.BlocksOf("action")
			if !ok {
				return false, false
			}
			actions = append(actions, ra...)
		}
	}
	for _, a := range actions {
		t, ok := a.Str("type", "", false)
		if !ok {
			return false, false
		}
		switch t {
		case "forward":
			return false, true
		case "redirect":
			rcs, ok := a.BlocksOf("redirect")
			if !ok {
				return false, false
			}
			for _, rc := range rcs {
				p, ok := rc.Str("protocol", "#{protocol}", true)
				if !ok {
					return false, false
				}
				if strings.EqualFold(p, "HTTPS") {
					redirect = true
				}
			}
		}
	}
	return redirect, true
}

// awsNetEKSLogTypes are the control-plane log types in the order the SDK's
// LogType.Values lists them, which eksDisabledLogTypes follows.
var awsNetEKSLogTypes = []string{"api", "audit", "authenticator", "controllerManager", "scheduler"}

// awsNetEKSCluster mirrors eksClusterAsset. The API defaults a declaration
// leaves to it: a public endpoint open to 0.0.0.0/0, no private endpoint,
// the CONFIG_MAP authentication mode, no envelope encryption and no
// control-plane logs. An unset version is whatever EKS defaults to on the
// day of the apply, so it stays unknown.
func awsNetEKSCluster(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	v, ok := r.Str("version", "", false)
	m.str("version", v, ok)

	if vpcs, ok := r.BlocksOf("vpc_config"); ok && len(vpcs) == 1 {
		vpc := vpcs[0]
		pub, pubOK := vpc.Bool("endpoint_public_access", true)
		m.boolean("endpoint_public_access", pub, pubOK)
		priv, ok := vpc.Bool("endpoint_private_access", false)
		m.boolean("endpoint_private_access", priv, ok)
		cidrs := []string{"0.0.0.0/0"}
		cidrsOK := true
		if cv, p := vpc.Get("public_access_cidrs"); p == Known && cv.Kind == "list" && len(cv.List) == len(cv.Items) {
			cidrs = cv.List
		} else if p != Unset {
			cidrsOK = false
		}
		if cidrsOK && len(cidrs) > 0 {
			m["public_access_cidrs"] = strings.Join(cidrs, ",")
		}
		if pubOK && pub && cidrsOK {
			for _, c := range cidrs {
				if c == "0.0.0.0/0" || c == "::/0" {
					m["public_access"] = asset.PublicAccessPossible
				}
			}
		}
	}

	// Only an explicit authentication mode is written. What EKS picks for a
	// cluster created without one has changed with API and console versions,
	// and the provider marks the attribute computed, so unset is unknown.
	if acs, ok := r.BlocksOf("access_config"); ok && len(acs) == 1 {
		mode, ok := acs[0].Str("authentication_mode", "", false)
		m.str("authentication_mode", mode, ok)
	}

	if ecs, ok := r.BlocksOf("encryption_config"); ok {
		enc, known := false, true
		for _, ec := range ecs {
			res, p := ec.Get("resources")
			if p != Known || res.Kind != "list" {
				known = false
				continue
			}
			providers, ok := ec.BlocksOf("provider")
			if !ok {
				known = false
				continue
			}
			hasKey := false
			for _, pr := range providers {
				if _, p := pr.Get("key_arn"); p != Unset {
					hasKey = true
				}
			}
			for _, rs := range res.List {
				if rs == "secrets" && hasKey {
					enc = true
				}
			}
		}
		m.boolean("secrets_encryption", enc, known)
	}

	if lt, p := r.Get("enabled_cluster_log_types"); p == Unset || (p == Known && lt.Kind == "list" && len(lt.List) == len(lt.Items)) {
		enabled := map[string]bool{}
		for _, t := range lt.List {
			enabled[t] = true
		}
		var disabled []string
		for _, t := range awsNetEKSLogTypes {
			if !enabled[t] {
				disabled = append(disabled, t)
			}
		}
		m.boolean("audit_logging", enabled["audit"], true)
		m["logging_disabled_types"] = strings.Join(disabled, ",")
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// awsNetLambdaFunction mirrors collect/aws/lambda.go for what a declaration
// settles: the runtime ("" for a container image), vpc_id "" for a function
// outside any VPC (a VPC function's VPC follows from its subnets, known only
// after apply), and url_auth_type from the aws_lambda_function_url resources
// that name it — "" when none does. The resource policy (public_access) is
// built from permissions this does not evaluate, so it stays unknown.
func awsNetLambdaFunction(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	pkg, pkgOK := r.Str("package_type", "Zip", true)
	if pkgOK && pkg == "Image" {
		m["runtime"] = ""
	} else if pkgOK {
		rt, ok := r.Str("runtime", "", false)
		m.str("runtime", rt, ok)
	}

	if vpcs, ok := r.BlocksOf("vpc_config"); ok {
		switch len(vpcs) {
		case 0:
			m["vpc_id"] = ""
		case 1:
			if sn, p := vpcs[0].Get("subnet_ids"); p == Known && sn.Kind == "list" && len(sn.Items) == 0 {
				m["vpc_id"] = ""
			}
		}
	}

	urls, uncertain := ix.Attached(r, "aws_lambda_function_url", "function_name", "function_name")
	if !uncertain {
		switch len(urls) {
		case 0:
			m["url_auth_type"] = ""
		case 1:
			if q, p := urls[0].Get("qualifier"); p == Unset || (p == Known && q.Str == "") {
				at, ok := urls[0].Str("authorization_type", "", false)
				m.str("url_auth_type", at, ok)
			}
		}
	}
	return translation{Meta: m, Name: name(r, "function_name"), Tags: knownTags(r)}, true
}
