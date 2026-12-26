package costdata

import (
	"regexp"
	"strconv"
	"strings"
)

// billingRegions maps the region prefix AWS puts on usage types
// ("USE1-BoxUsage:m5.large") to the region code. The codes are the billing
// codes AWS lists in its Cost and Usage Report documentation and the
// price-list API's usagetype attribute. A prefix not listed here gives an
// unknown region, never a guess: a newer region simply reads as unknown until
// it is added.
var billingRegions = map[string]string{
	"USE1": "us-east-1",
	"USE2": "us-east-2",
	"USW1": "us-west-1",
	"USW2": "us-west-2",
	"UGW1": "us-gov-west-1",
	"UGE1": "us-gov-east-1",
	"CAN1": "ca-central-1",
	"CAN2": "ca-west-1",
	"SAE1": "sa-east-1",
	"EUC1": "eu-central-1",
	"EUC2": "eu-central-2",
	"EUW1": "eu-west-1",
	"EUW2": "eu-west-2",
	"EUW3": "eu-west-3",
	"EUN1": "eu-north-1",
	"EUS1": "eu-south-1",
	"EUS2": "eu-south-2",
	"APE1": "ap-east-1",
	"APN1": "ap-northeast-1",
	"APN2": "ap-northeast-2",
	"APN3": "ap-northeast-3",
	"APS1": "ap-southeast-1",
	"APS2": "ap-southeast-2",
	"APS3": "ap-south-1",
	"APS4": "ap-southeast-3",
	"APS5": "ap-south-2",
	"APS6": "ap-southeast-4",
	"APS7": "ap-southeast-5",
	"APS9": "ap-southeast-7",
	"APE2": "ap-east-2",
	"MXC1": "mx-central-1",
	"MES1": "me-south-1",
	"MEC1": "me-central-1",
	"AFS1": "af-south-1",
	"ILC1": "il-central-1",
}

// regionPrefix is the shape of a billing region code: two to four capital
// letters, usually with a digit ("USE1", "APS6", the legacy "EU"). A prefix of
// this shape is always read as a region code, known or not, so an unlisted one
// is never mistaken for an unprefixed (us-east-1) EC2 usage type.
var regionPrefix = regexp.MustCompile(`^[A-Z]{2,4}[0-9]?$`)

// UsageType is what a Cost Explorer usage type says: the region it was billed
// in and, for EC2 instance usage, the instance type.
type UsageType struct {
	Raw string
	// RegionCode is the billing prefix ("USE1"); "" when the usage type has
	// none. Region is set only when RegionKnown.
	RegionCode  string
	Region      string
	RegionKnown bool
	// InstanceType ("p4d.24xlarge"), its family ("p4d") and class letters
	// ("p") are set for EC2 instance usage (BoxUsage, SpotUsage,
	// DedicatedUsage, HostUsage) that names a type; "" otherwise.
	InstanceType   string
	InstanceFamily string
	InstanceClass  string
	// Large is a 16xlarge-or-bigger or bare-metal size.
	Large bool
}

// instanceOps are the EC2 usage-type operations that name the instance type
// after a colon ("BoxUsage:m5.large", "HostUsage:p3"). A host operation names
// the family alone.
var instanceOps = []string{"BoxUsage", "SpotUsage", "DedicatedUsage", "HostUsage", "HostBoxUsage", "ReservedHostUsage", "UnusedBox", "UnusedDed"}

// largeXL is the smallest NxLarge size counted as large.
const largeXL = 16

// ParseUsageType reads a usage type of a usage family. AWS documents that an
// EC2 usage type with no region prefix is us-east-1; for any other family a
// missing prefix is an unknown region.
func ParseUsageType(family, raw string) UsageType {
	ut := UsageType{Raw: raw}
	rest := raw
	if code, after, ok := strings.Cut(raw, "-"); ok && regionPrefix.MatchString(code) {
		ut.RegionCode, rest = code, after
		ut.Region, ut.RegionKnown = billingRegions[code]
	} else if family == UsageFamilyEC2 {
		ut.Region, ut.RegionKnown = "us-east-1", true
	}
	if family != UsageFamilyEC2 {
		return ut
	}
	op, typ, ok := strings.Cut(rest, ":")
	if !ok || typ == "" || !isInstanceOp(op) {
		return ut
	}
	ut.InstanceType = typ
	ut.InstanceFamily, ut.Large = splitInstanceType(typ)
	ut.InstanceClass = instanceClass(ut.InstanceFamily)
	return ut
}

func isInstanceOp(op string) bool {
	for _, o := range instanceOps {
		if op == o {
			return true
		}
	}
	return false
}

// splitInstanceType returns an instance type's family ("p4d" of
// "p4d.24xlarge") and whether its size is large. A family alone (a host's
// "p3") is not large.
func splitInstanceType(typ string) (family string, large bool) {
	family, size, ok := strings.Cut(typ, ".")
	if !ok {
		return typ, false
	}
	if strings.HasPrefix(size, "metal") {
		return family, true
	}
	if n, found := strings.CutSuffix(size, "xlarge"); found && n != "" {
		if v, err := strconv.Atoi(n); err == nil && v >= largeXL {
			return family, true
		}
	}
	return family, false
}

// instanceClass is a family's leading letters: "p" of "p4d", "inf" of
// "inf2", "u" of "u-6tb1".
func instanceClass(family string) string {
	for i, r := range family {
		if r < 'a' || r > 'z' {
			return family[:i]
		}
	}
	return family
}
