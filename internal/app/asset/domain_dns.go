package asset

import "time"

// MetaRecordsRead on a dns_zone says whether the collector listed every
// record set of the zone (RecordsReadComplete) or stopped part way
// (RecordsReadPartial). MetaZoneRead carries RecordsReadPartial on each record
// of such a zone: the record was read, but not everything beside it, so the
// subdomain-takeover checks leave it unknown rather than judge it.
const (
	MetaRecordsRead     = "records_read"
	MetaZoneRead        = "zone_read"
	RecordsReadComplete = "complete"
	RecordsReadPartial  = "partial"
)

// The asset types a DNS record's value is joined against by the takeover
// checks: types that hold a public IP, types whose Domain is the host name a
// record points at, and buckets, whose id is their name.
var (
	DNSTargetIPTypes     = []string{"elastic_ip", "ec2_instance", "gce_instance", "gcp_forwarding_rule", "azure_public_ip", "azure_vm", "cloudsql_instance", "k8s_service"}
	DNSTargetDomainTypes = []string{"load_balancer", "cloudfront_distribution"}
)

// DNSTargetBucketType is the bucket type a takeover target is joined against.
const DNSTargetBucketType = "s3_bucket"

// DNSTargetQuery is the set of values DNS records point at: public IPs, host
// names (lower case, no trailing dot) and bucket names.
type DNSTargetQuery struct {
	IPs     []string
	Domains []string
	Buckets []string
}

// Empty reports whether the query asks for nothing.
func (q DNSTargetQuery) Empty() bool {
	return len(q.IPs)+len(q.Domains)+len(q.Buckets) == 0
}

// DNSTargetHolder is one inventory resource whose rows hold, or once held, a
// value of a DNSTargetQuery. PublicIP and Domain are its latest version's;
// PastPublicIPs is every public_ip value a stored version that matched carried,
// so an address in it but not in PublicIP is one the resource let go. LastSeen
// is when a sync last saw it and ConnectorID the connector that did.
type DNSTargetHolder struct {
	ID            string
	Type          string
	AccountID     string
	Region        string
	ConnectorID   string
	PublicIP      string
	PastPublicIPs []string
	Domain        string
	LastSeen      time.Time
}
