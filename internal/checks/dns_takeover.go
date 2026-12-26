package checks

import (
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A subdomain takeover needs a record that points at something another party
// can claim. Some targets can be joined to the inventory: a public IP an
// Elastic IP or an instance holds, an AWS load balancer, an S3 bucket, a
// CloudFront distribution. For those the inventory decides, not the host name:
// a target that still exists is safe, one that is gone is the risk. The sync
// worker reads the inventory, and StampDNSTakeoverTargets writes the verdict
// on every dns_record before the checks run (metaTakeoverTarget).

// The kinds of target a record value is joined on.
const (
	TargetIP           = "ip"
	TargetLoadBalancer = "load_balancer"
	TargetBucket       = "s3_bucket"
	TargetCloudFront   = "cloudfront_distribution"
)

// DNSTarget is one inventory resource a record value names. Key is the IP
// (canonical form), the lower-case host name (load balancer, CloudFront) or
// the bucket name.
type DNSTarget struct{ Kind, Key string }

// Holding is what the inventory says about one target.
type Holding int

const (
	// HoldingUnseen: no inventory resource holds the target or is known to
	// have held it.
	HoldingUnseen Holding = iota
	// HoldingLive: a resource that still exists holds it.
	HoldingLive
	// HoldingGone: a resource in an account Vulngraph reads held it, and a
	// complete read since shows it deleted or no longer holding it.
	HoldingGone
	// HoldingUnknown: a resource held it, and nothing current says whether it
	// still does (its connector's latest read was partial, stale or failed).
	HoldingUnknown
)

// The verdict StampDNSTakeoverTargets writes under metaTakeoverTarget, and the
// targets it found gone under metaTakeoverMissing. The checks spell the
// strings out: keyscan derives RequiredKeys and probes from literals.
const (
	metaTakeoverTarget  = "takeover_target"
	metaTakeoverMissing = "takeover_missing"
	takeoverLive        = "live"
	takeoverMissing     = "missing"
	takeoverUnknown     = "unknown"
	// takeoverNone: no value joins the inventory; only the hostname pattern
	// (knownTakeoverServices) can judge the record.
	takeoverNone = "none"
)

var (
	cloudFrontHost = regexp.MustCompile(`^[a-z0-9-]+\.cloudfront\.net$`)
	// An Application or Classic load balancer is <name>.<region>.elb.amazonaws.com,
	// a Network one <name>.elb.<region>.amazonaws.com.
	elbHost = regexp.MustCompile(`^[a-z0-9.-]+\.elb\.(?:[a-z0-9-]+\.)?amazonaws\.com(?:\.cn)?$`)
	// Every S3 endpoint a record can name: global and regional, dash and dot
	// region forms, dual-stack, and the website endpoints. The optional prefix
	// is the bucket. Access points and other s3-* services do not match.
	s3Host = regexp.MustCompile(`^(?:(.+)\.)?s3(?:-website)?(?:\.dualstack)?(?:[.-](?:[a-z]{2}(?:-[a-z]+)+-\d+|external-1))?\.amazonaws\.com(?:\.cn)?$`)
	// An instance's public DNS name spells out the address it resolves to.
	ec2Host = regexp.MustCompile(`^ec2-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\.(?:[a-z0-9-]+\.)?compute(?:-1)?\.amazonaws\.com(?:\.cn)?$`)
	// cgnat is shared address space (RFC 6598): not routable on the internet,
	// so no one outside can claim it.
	cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
)

// DNSRecordTargets returns the inventory targets a dns_record points at: the
// public IPs of an A or AAAA record, and the load balancers, buckets,
// CloudFront distributions and instance addresses a CNAME or alias names.
// Private and shared addresses are not targets; nobody outside can claim one.
func DNSRecordTargets(a asset.Asset) []DNSTarget {
	if a.Type != "dns_record" {
		return nil
	}
	var out []DNSTarget
	for _, v := range strings.Split(a.Metadata["values"], ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		switch a.Metadata["type"] {
		case "A", "AAAA":
			if ip := publicIP(v); ip != "" {
				out = append(out, DNSTarget{Kind: TargetIP, Key: ip})
			}
		case "CNAME", "ALIAS":
			if t, ok := hostTarget(v, a.Name); ok {
				out = append(out, t)
			}
		}
	}
	slices.SortFunc(out, func(x, y DNSTarget) int { return strings.Compare(x.Kind+"\x00"+x.Key, y.Kind+"\x00"+y.Key) })
	return slices.Compact(out)
}

// publicIP is v in canonical form when it is an address someone on the
// internet could be handed, "" otherwise.
func publicIP(v string) string {
	ip := net.ParseIP(v)
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
		return ""
	}
	return ip.String()
}

// hostTarget joins a CNAME or alias value to a target kind. A bucket named by
// an endpoint without one (an alias to s3-website-<region>.amazonaws.com) is
// the record's own name: S3 serves the bucket the Host header names.
func hostTarget(value, recordName string) (DNSTarget, bool) {
	host := normalizeHost(value)
	switch {
	case cloudFrontHost.MatchString(host):
		return DNSTarget{Kind: TargetCloudFront, Key: host}, true
	case elbHost.MatchString(host):
		return DNSTarget{Kind: TargetLoadBalancer, Key: host}, true
	}
	if m := s3Host.FindStringSubmatch(host); m != nil {
		bucket := m[1]
		if bucket == "" {
			bucket = normalizeHost(recordName)
		}
		return DNSTarget{Kind: TargetBucket, Key: bucket}, bucket != ""
	}
	if m := ec2Host.FindStringSubmatch(host); m != nil {
		if ip := publicIP(strings.Join(m[1:5], ".")); ip != "" {
			return DNSTarget{Kind: TargetIP, Key: ip}, true
		}
	}
	return DNSTarget{}, false
}

// normalizeHost lower-cases a DNS name and drops the trailing dot and the
// dual-stack prefix Route 53 puts on load balancer aliases.
func normalizeHost(name string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")), "dualstack.")
}

// StampDNSTakeoverTargets writes on every dns_record what its targets' state
// is (metaTakeoverTarget), and which targets are gone (metaTakeoverMissing).
// holding answers for one target; nil means the inventory could not be read,
// and every record with a target is then unknown.
//
// A record in a zone that was read in part (asset.MetaZoneRead) is unknown
// whatever it points at. An IP no inventory resource ever held is unknown too:
// it may belong to an account Vulngraph does not read, and that is not clean.
// A load balancer, bucket or distribution no inventory resource holds is
// missing: each is an AWS resource whose name anyone can try to claim.
func StampDNSTakeoverTargets(assets []asset.Asset, holding func(DNSTarget) Holding) {
	for i := range assets {
		a := &assets[i]
		if a.Type != "dns_record" {
			continue
		}
		verdict, missing := takeoverVerdict(*a, holding)
		md := maps.Clone(a.Metadata)
		if md == nil {
			md = map[string]string{}
		}
		md[metaTakeoverTarget] = verdict
		delete(md, metaTakeoverMissing)
		if len(missing) > 0 {
			md[metaTakeoverMissing] = strings.Join(missing, ",")
		}
		a.Metadata = md
	}
}

func takeoverVerdict(a asset.Asset, holding func(DNSTarget) Holding) (string, []string) {
	if a.Metadata[asset.MetaZoneRead] == asset.RecordsReadPartial {
		return takeoverUnknown, nil
	}
	targets := DNSRecordTargets(a)
	if len(targets) == 0 {
		return takeoverNone, nil
	}
	if holding == nil {
		return takeoverUnknown, nil
	}
	var missing []string
	unknown := false
	for _, t := range targets {
		switch holding(t) {
		case HoldingLive:
		case HoldingGone:
			missing = append(missing, t.Key)
		case HoldingUnseen:
			if t.Kind == TargetIP {
				unknown = true
			} else {
				missing = append(missing, t.Key)
			}
		default:
			unknown = true
		}
	}
	switch {
	case len(missing) > 0:
		return takeoverMissing, missing
	case unknown:
		return takeoverUnknown, nil
	}
	return takeoverLive, nil
}
