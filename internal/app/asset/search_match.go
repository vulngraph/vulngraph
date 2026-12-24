package asset

import (
	"net/netip"
	"strings"
)

// MatchedOn says which of an asset's fields a search hit, for the row's
// "matched private IP 10.1.2.3". It reads the hydrated row, so it names what
// the current version holds; "" means no shown field holds the term (the
// search matched a field the row does not display), never a guess.
func MatchedOn(t SearchTerm, a Asset) string {
	switch t.Kind {
	case SearchNone:
		return ""
	case SearchIP:
		return ipMatch(a, func(ip string) bool { return strings.EqualFold(ip, t.Value) }, "")
	case SearchCIDR:
		return ipMatch(a, func(ip string) bool {
			addr, err := netip.ParseAddr(ip)
			return err == nil && t.Prefix.Contains(addr.Unmap())
		}, " in "+t.Value)
	case SearchARN, SearchCloudID:
		if strings.EqualFold(a.ID, t.Value) {
			return "matched ID " + a.ID
		}
		if lid := strings.ToLower(a.ID); t.Kind == SearchCloudID &&
			(strings.HasSuffix(lid, "/"+t.Value) || strings.HasSuffix(lid, ":"+t.Value)) {
			return "matched ID " + t.Value + " in " + a.ID
		}
		if id, ok := ARNResourceID(t.Value); ok && strings.EqualFold(a.ID, id) {
			return "matched ID " + a.ID + " (the ARN's resource)"
		}
	case SearchImageDigest:
		if strings.Contains(strings.ToLower(a.ID), t.Value) || strings.EqualFold(a.Metadata["image_id"], t.Value) {
			return "matched image digest " + shortDigest(t.Value)
		}
	case SearchImageRef:
		if strings.Contains(strings.ToLower(a.Name), strings.ToLower(t.Raw)) {
			return "matched image " + a.Name
		}
	case SearchPackage:
		if strings.EqualFold(a.Name, t.Name) {
			return "matched package " + a.Name + "@" + t.Version
		}
	case SearchRepo:
		if strings.EqualFold(a.Name, t.Raw) || strings.EqualFold(a.ID, t.Raw) {
			if a.Type == "github_repo" {
				return "matched repository " + a.Name
			}
			return "matched name " + a.Name
		}
	}
	return textMatch(a, t.Value)
}

// ipMatch names the address field holding a matching address. An Elastic IP
// says what it is attached to, since the address is usually typed to find
// that instance.
func ipMatch(a Asset, match func(string) bool, suffix string) string {
	var out string
	switch {
	case a.PrivateIP != "" && match(a.PrivateIP):
		out = "matched private IP " + a.PrivateIP + suffix
	case a.PublicIP != "" && match(a.PublicIP):
		out = "matched public IP " + a.PublicIP + suffix
	default:
		return ""
	}
	if a.Type == "elastic_ip" {
		if inst := a.Metadata["instance_id"]; inst != "" {
			return out + " (Elastic IP attached to " + inst + ")"
		}
		if eni := a.Metadata["network_interface_id"]; eni != "" {
			return out + " (Elastic IP attached to " + eni + ")"
		}
		return out + " (Elastic IP)"
	}
	return out
}

// textMatch names the first searched field that contains the text, in the
// order assetSearchFields matches them.
func textMatch(a Asset, text string) string {
	if text == "" {
		return ""
	}
	fields := []struct{ label, value string }{
		{"name", a.Name}, {"ID", a.ID}, {"private IP", a.PrivateIP}, {"public IP", a.PublicIP},
		{"DNS name", a.Domain}, {"endpoint", a.Endpoint},
	}
	want := strings.ToLower(text)
	for _, f := range fields {
		if f.value != "" && strings.Contains(strings.ToLower(f.value), want) {
			return "matched " + f.label + " " + f.value
		}
	}
	return ""
}

func shortDigest(d string) string {
	if len(d) > len("sha256:")+12 {
		return d[:len("sha256:")+12] + "…"
	}
	return d
}
