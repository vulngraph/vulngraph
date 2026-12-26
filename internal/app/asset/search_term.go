package asset

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// SearchKind is what an Assets page search looks like, which decides the
// columns it is matched against and how (an IP against the address columns
// through their index, free text as a substring of every searched column).
type SearchKind string

const (
	SearchNone        SearchKind = ""
	SearchText        SearchKind = "text"
	SearchIP          SearchKind = "ip"
	SearchCIDR        SearchKind = "cidr"
	SearchARN         SearchKind = "arn"
	SearchCloudID     SearchKind = "cloud_id"     // an AWS short id: i-…, sg-…, vpc-…, eipalloc-…
	SearchImageDigest SearchKind = "image_digest" // sha256:<64 hex>, or a reference pinned by one
	SearchImageRef    SearchKind = "image_ref"    // repository:tag
	SearchPackage     SearchKind = "package"      // name@version
	SearchRepo        SearchKind = "repo"         // org/name
	SearchHostname    SearchKind = "hostname"     // a DNS name, or the host of a URL
)

// SearchTerm is a parsed search. Value is the normalised form matched (an
// address in its canonical text, a lower-cased host, a digest without its
// "sha256:" prefix's case variance). Name and Version are set for a package
// and an image reference; Prefix for a CIDR.
type SearchTerm struct {
	Raw     string
	Kind    SearchKind
	Value   string
	Prefix  netip.Prefix
	Name    string
	Version string
}

// minIPv4SearchBits and minIPv6SearchBits bound how wide a CIDR search may be.
// An IPv4 range is matched through the address-prefix index, whose coarsest
// token is the first octet, so a /7 or wider would need hundreds of tokens; an
// IPv6 range is matched by scanning the address columns, so it must at least
// be narrower than a whole allocation.
const (
	minIPv4SearchBits = 8
	minIPv6SearchBits = 16
)

// ErrSearchTooBroad is returned for a CIDR wider than the search supports.
var ErrSearchTooBroad = errors.New("asset: search range too broad")

var (
	cloudIDPattern = regexp.MustCompile(`^(i|sg|vpc|subnet|eni|eipalloc|eipassoc|ami|vol|snap|igw|nat|rtb|acl|lt|tgw|pcx|vpce|fs|db)-[0-9a-f]{8,17}$`)
	digestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	repoPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.][A-Za-z0-9_.-]*$`)
	imagePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(:[0-9]+)?(/[a-z0-9][a-z0-9._-]*)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	versionPattern = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+~:_-]*$`)
	hostPattern    = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9_-]*[a-z][a-z0-9_-]*$`)
)

// ParseSearch classifies a search. The order matters: an address and a range
// are tried before anything textual, so 10.1.0.0/16 is a CIDR and never an
// org/name repository, and 1.2.3.4 is an IP and never a hostname. Anything
// that matches no shape is free text. A CIDR wider than the supported bound is
// ErrSearchTooBroad, never a silent full scan.
func ParseSearch(raw string) (SearchTerm, error) {
	s := strings.TrimSpace(raw)
	t := SearchTerm{Raw: s}
	if s == "" {
		return t, nil
	}
	t.Kind, t.Value = SearchText, s
	if strings.ContainsAny(s, " \t\n") {
		return t, nil
	}
	lower := strings.ToLower(s)
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap().WithZone("")
		t.Kind, t.Value = SearchIP, addr.String()
		return t, nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		// An address with a port is the address: a listener on it.
		t.Kind, t.Value = SearchIP, ap.Addr().Unmap().WithZone("").String()
		return t, nil
	}
	if host, port, ok := strings.Cut(lower, ":"); ok && host == "localhost" && allDigits(port) {
		t.Kind, t.Value = SearchHostname, host
		return t, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p)).Masked()
		minBits := minIPv4SearchBits
		if p.Addr().Is6() {
			minBits = minIPv6SearchBits
		}
		if p.Bits() < minBits {
			return SearchTerm{}, fmt.Errorf("%w: %s is wider than /%d", ErrSearchTooBroad, s, minBits)
		}
		t.Kind, t.Value, t.Prefix = SearchCIDR, p.String(), p
		return t, nil
	}
	switch {
	case strings.HasPrefix(lower, "arn:"):
		t.Kind = SearchARN
		return t, nil
	case cloudIDPattern.MatchString(lower):
		t.Kind, t.Value = SearchCloudID, lower
		return t, nil
	}
	if d, ok := imageDigest(lower); ok {
		t.Kind, t.Value = SearchImageDigest, d
		return t, nil
	}
	if strings.HasPrefix(lower, "sha256:") {
		return t, nil // part of a digest: a substring of the image ids
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			t.Kind, t.Value = SearchHostname, strings.ToLower(u.Hostname())
			return t, nil
		}
		return t, nil
	}
	if name, version, ok := packageCoords(s); ok {
		t.Kind, t.Name, t.Version = SearchPackage, name, version
		return t, nil
	}
	if imagePattern.MatchString(s) {
		i := strings.LastIndex(s, ":")
		host, port := lower[:i], s[i+1:]
		// A DNS name with a numeric suffix is a listener (host:port), not an
		// image; redis:7 is an image, its repository being no DNS name.
		if !strings.Contains(host, "/") && allDigits(port) && hostPattern.MatchString(host) {
			t.Kind, t.Value = SearchHostname, host
			return t, nil
		}
		t.Kind, t.Name, t.Version = SearchImageRef, s[:i], s[i+1:]
		return t, nil
	}
	if repoPattern.MatchString(s) {
		t.Kind = SearchRepo
		return t, nil
	}
	if host := strings.TrimSuffix(lower, "."); hostPattern.MatchString(host) {
		t.Kind, t.Value = SearchHostname, host
		return t, nil
	}
	return t, nil
}

func allDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// unmapBits is how many prefix bits an IPv4-mapped IPv6 prefix loses when
// unmapped: ::ffff:10.0.0.0/104 is 10.0.0.0/8.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return 96
	}
	return 0
}

// imageDigest reads a bare digest, an image asset id ("image/sha256:…") or a
// reference pinned by digest ("repo@sha256:…"), returning "sha256:<hex>".
func imageDigest(lower string) (string, bool) {
	s := strings.TrimPrefix(lower, "image/")
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	return s, digestPattern.MatchString(s)
}

// packageCoords splits name@version, the form a package is written in by
// every ecosystem's tooling. The version must start with a digit (or v and a
// digit), so an e-mail address or "@scope/name" alone is not a package; an npm
// scope's leading @ stays in the name.
func packageCoords(s string) (name, version string, ok bool) {
	i := strings.LastIndex(s, "@")
	if i <= 0 {
		return "", "", false
	}
	name, version = s[:i], s[i+1:]
	if strings.Contains(name, "@") && !strings.HasPrefix(name, "@") {
		return "", "", false
	}
	if name == "@" || strings.ContainsAny(name, ":") || !versionPattern.MatchString(version) {
		return "", "", false
	}
	return name, version, true
}

// arnServiceAccount returns an ARN's service and account fields
// (arn:partition:service:region:account:resource); either may be empty.
func arnServiceAccount(arn string) (service, account string) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 {
		return "", ""
	}
	return strings.ToLower(parts[2]), parts[4]
}

// ARNResourceID returns the resource id at the end of an ARN, the form some
// collectors key an asset by (an EC2 instance is keyed "i-…", not by its ARN):
// arn:aws:ec2:eu-west-1:123:instance/i-0abc → i-0abc. ok is false when the ARN
// has no resource part.
func ARNResourceID(arn string) (string, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[5] == "" {
		return "", false
	}
	res := parts[5]
	if strings.EqualFold(parts[2], "s3") && parts[3] == "" && parts[4] == "" {
		// A bucket or object ARN (arn:aws:s3:::bucket[/key]) names its
		// bucket, never a bucket called after the object's file name. An
		// access point or a Batch Operations job carries a region and an
		// account and is not a bucket.
		bucket, _, _ := strings.Cut(res, "/")
		return bucket, bucket != ""
	}
	if i := strings.LastIndexAny(res, "/:"); i >= 0 {
		res = res[i+1:]
	}
	return res, res != ""
}
