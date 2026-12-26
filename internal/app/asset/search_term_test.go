package asset

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every shape a search can take, and the near-misses that must fall through
// to the next shape or to free text. The order of the checks in ParseSearch
// is what these pin: an address before a hostname, a range before a
// repository, a package before an image.
func TestParseSearch(t *testing.T) {
	for _, tc := range []struct {
		in      string
		kind    SearchKind
		value   string
		name    string
		version string
	}{
		// empty and whitespace
		{"", SearchNone, "", "", ""},
		{"   ", SearchNone, "", "", ""},
		// IPv4 / IPv6 addresses
		{"10.1.2.3", SearchIP, "10.1.2.3", "", ""},
		{" 10.1.2.3 ", SearchIP, "10.1.2.3", "", ""},
		{"54.210.17.34", SearchIP, "54.210.17.34", "", ""},
		{"0.0.0.0", SearchIP, "0.0.0.0", "", ""},
		{"2001:db8::1", SearchIP, "2001:db8::1", "", ""},
		{"2001:DB8::1", SearchIP, "2001:db8::1", "", ""},
		{"::ffff:10.1.2.3", SearchIP, "10.1.2.3", "", ""},
		{"fe80::1%eth0", SearchIP, "fe80::1", "", ""},
		{"1.2.0.1", SearchIP, "1.2.0.1", "", ""},
		// not addresses
		{"10.1.2", SearchText, "10.1.2", "", ""},
		{"10.1.2.256", SearchText, "10.1.2.256", "", ""},
		{"10.1.2.3.4", SearchText, "10.1.2.3.4", "", ""},
		// CIDR ranges, masked
		{"10.1.0.0/16", SearchCIDR, "10.1.0.0/16", "", ""},
		{"10.1.2.3/16", SearchCIDR, "10.1.0.0/16", "", ""},
		{"10.0.0.0/8", SearchCIDR, "10.0.0.0/8", "", ""},
		{"10.1.2.3/32", SearchCIDR, "10.1.2.3/32", "", ""},
		{"192.168.1.0/24", SearchCIDR, "192.168.1.0/24", "", ""},
		{"172.16.0.0/12", SearchCIDR, "172.16.0.0/12", "", ""},
		{"2001:db8::/32", SearchCIDR, "2001:db8::/32", "", ""},
		{"::ffff:10.0.0.0/104", SearchCIDR, "10.0.0.0/8", "", ""},
		// ARNs and AWS ids
		{"arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc1234", SearchARN, "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc1234", "", ""},
		{"ARN:aws:s3:::bucket", SearchARN, "ARN:aws:s3:::bucket", "", ""},
		{"i-0abc1234", SearchCloudID, "i-0abc1234", "", ""},
		{"i-0123456789abcdef0", SearchCloudID, "i-0123456789abcdef0", "", ""},
		{"I-0ABC1234", SearchCloudID, "i-0abc1234", "", ""},
		{"sg-0abc1234", SearchCloudID, "sg-0abc1234", "", ""},
		{"eipalloc-0abc1234", SearchCloudID, "eipalloc-0abc1234", "", ""},
		{"eni-0abc1234", SearchCloudID, "eni-0abc1234", "", ""},
		{"vpc-0abc1234", SearchCloudID, "vpc-0abc1234", "", ""},
		{"i-abc", SearchText, "i-abc", "", ""},
		{"i-0abcxyz1", SearchText, "i-0abcxyz1", "", ""},
		// image digests
		{"sha256:" + hex64, SearchImageDigest, "sha256:" + hex64, "", ""},
		{"SHA256:" + hex64, SearchImageDigest, "sha256:" + hex64, "", ""},
		{"image/sha256:" + hex64, SearchImageDigest, "sha256:" + hex64, "", ""},
		{"registry.example/app@sha256:" + hex64, SearchImageDigest, "sha256:" + hex64, "", ""},
		{"sha256:abc", SearchText, "sha256:abc", "", ""},
		{"sha256:0123abcd", SearchText, "sha256:0123abcd", "", ""},
		// URLs: their host
		{"https://abc123.lambda-url.us-east-1.on.aws/", SearchHostname, "abc123.lambda-url.us-east-1.on.aws", "", ""},
		{"http://Example.COM:8080/path", SearchHostname, "example.com", "", ""},
		// packages
		{"openssl@3.5.6-1~deb13u1", SearchPackage, "openssl@3.5.6-1~deb13u1", "openssl", "3.5.6-1~deb13u1"},
		{"brotlicffi@1.2.0.1", SearchPackage, "brotlicffi@1.2.0.1", "brotlicffi", "1.2.0.1"},
		{"@types/node@20.1.0", SearchPackage, "@types/node@20.1.0", "@types/node", "20.1.0"},
		{"golang.org/x/net@v0.17.0", SearchPackage, "golang.org/x/net@v0.17.0", "golang.org/x/net", "v0.17.0"},
		{"user@example.com", SearchText, "user@example.com", "", ""},
		{"@types/node", SearchText, "@types/node", "", ""},
		{"pkg@", SearchText, "pkg@", "", ""},
		{"@1.0", SearchText, "@1.0", "", ""},
		// image references with a tag
		{"nginx:1.25", SearchImageRef, "nginx:1.25", "nginx", "1.25"},
		{"redis:7", SearchImageRef, "redis:7", "redis", "7"},
		{"library/nginx:latest", SearchImageRef, "library/nginx:latest", "library/nginx", "latest"},
		{"123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:v1.2", SearchImageRef, "123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:v1.2", "123456789012.dkr.ecr.eu-west-1.amazonaws.com/app", "v1.2"},
		{"localhost:5000/app:dev", SearchImageRef, "localhost:5000/app:dev", "localhost:5000/app", "dev"},
		// host:port is a listener, not an image
		{"db.internal.example:5432", SearchHostname, "db.internal.example", "", ""},
		{"localhost:8080", SearchHostname, "localhost", "", ""},
		{"10.1.2.3:443", SearchIP, "10.1.2.3", "", ""},
		{"[2001:db8::1]:443", SearchIP, "2001:db8::1", "", ""},
		{"fs-0abc1234", SearchCloudID, "fs-0abc1234", "", ""},
		// repositories
		{"vulngraph/vulngraph", SearchRepo, "vulngraph/vulngraph", "", ""},
		{"Org-1/repo.name_x", SearchRepo, "Org-1/repo.name_x", "", ""},
		{"a/b/c", SearchText, "a/b/c", "", ""},
		{"/etc", SearchText, "/etc", "", ""},
		// hostnames
		{"api.example.com", SearchHostname, "api.example.com", "", ""},
		{"API.Example.com.", SearchHostname, "api.example.com", "", ""},
		{"my-lb-123.us-east-1.elb.amazonaws.com", SearchHostname, "my-lb-123.us-east-1.elb.amazonaws.com", "", ""},
		{"_dmarc.example.com", SearchHostname, "_dmarc.example.com", "", ""},
		// free text
		{"prod", SearchText, "prod", "", ""},
		{"web-01", SearchText, "web-01", "", ""},
		{"payments api", SearchText, "payments api", "", ""},
		{"chromium", SearchText, "chromium", "", ""},
		{"10.1.0.0/16 extra", SearchText, "10.1.0.0/16 extra", "", ""},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseSearch(tc.in)
			require.NoError(t, err)
			require.Equal(t, tc.kind, got.Kind, "%q", tc.in)
			if tc.kind == SearchNone {
				return
			}
			switch tc.kind {
			case SearchPackage, SearchImageRef:
				require.Equal(t, tc.name, got.Name)
				require.Equal(t, tc.version, got.Version)
			case SearchRepo, SearchARN:
				require.Equal(t, tc.value, got.Raw)
			default:
				require.Equal(t, tc.value, got.Value)
			}
			if tc.kind == SearchCIDR {
				require.Equal(t, netip.MustParsePrefix(tc.value), got.Prefix)
			}
		})
	}
}

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// A range wider than the index serves is refused, never a full scan.
func TestParseSearch_TooBroad(t *testing.T) {
	for _, in := range []string{"10.0.0.0/7", "0.0.0.0/0", "128.0.0.0/1", "2001::/15", "::/0", "::ffff:0:0/90"} {
		_, err := ParseSearch(in)
		require.ErrorIs(t, err, ErrSearchTooBroad, in)
	}
}

func TestARNResourceID(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:ec2:eu-west-1:123:instance/i-0abc":   "i-0abc",
		"arn:aws:lambda:eu-west-1:123:function:my-fn": "my-fn",
		"arn:aws:iam::123:role/path/to/Admin":         "Admin",
		"arn:aws:s3:::my-bucket":                      "my-bucket",
		"arn:aws:s3:::my-bucket/logs/report.csv":      "my-bucket",
		// An access point or a job is not a bucket.
		"arn:aws:s3:us-east-1:123:accesspoint/my-ap":            "my-ap",
		"arn:aws:s3:us-east-1:123:job/job-1":                    "job-1",
		"arn:aws:elasticloadbalancing:r:1:loadbalancer/app/x/y": "y",
	} {
		got, ok := ARNResourceID(arn)
		require.True(t, ok, arn)
		require.Equal(t, want, got, arn)
	}
	_, ok := ARNResourceID("arn:aws:ec2")
	require.False(t, ok)
}
