package correlate

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// publicEC2 is an instance with a public IP behind a world-open SG; inSubnet
// is the collector's in_public_subnet fact ("" leaves the key absent).
func publicEC2(id, inSubnet string) asset.Asset {
	meta := map[string]string{"security_groups": "sg-open"}
	if inSubnet != "" {
		meta["in_public_subnet"] = inSubnet
	}
	return asset.Asset{ID: id, Type: "ec2_instance", PublicIP: "1.2.3.4", Metadata: meta}
}

func publicRDS(id, inSubnet string) asset.Asset {
	meta := map[string]string{"publicly_accessible": "true"}
	if inSubnet != "" {
		meta["in_public_subnet"] = inSubnet
	}
	return asset.Asset{ID: id, Type: "rds_instance", Metadata: meta}
}

func TestInternetReachability_SubnetRoutingGatesPublicIPExposure(t *testing.T) {
	g := NewGraph([]asset.Asset{
		sg("sg-open", `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`),
		publicEC2("i-routed", "true"),
		publicEC2("i-private", "false"),
		publicEC2("i-unknown", ""),
		publicRDS("db-routed", "true"),
		publicRDS("db-private", "false"),
		publicRDS("db-unknown", ""),
		// An internet-facing LB fronting a private-subnet target keeps its own
		// edge: the target's subnet never governs exposure through the LB.
		{ID: "lb-1", Type: "load_balancer", Metadata: map[string]string{"public": "true"}},
	})

	r := InternetReachability{}
	basis := map[string]string{}
	for _, e := range r.Correlate(g) {
		basis[e.SrcID] = e.Properties["exposure_basis"]
	}
	require.Equal(t, map[string]string{
		"i-routed":  basisRouteConfirmed,
		"i-unknown": basisRouteUnknown,
		"db-routed": basisRouteConfirmed,
		// Unknown routing keeps the exposure exactly as before routes were collected.
		"db-unknown": basisRouteUnknown,
		"lb-1":       "",
	}, basis)

	require.ElementsMatch(t, []Demotion{
		{AssetID: "i-private", AssetType: "ec2_instance", Reason: demotedPrivateSubnet},
		{AssetID: "db-private", AssetType: "rds_instance", Reason: demotedPrivateSubnet},
	}, r.Demotions(g), "every withheld exposure is reported, never dropped silently")
}

func TestInternetReachability_PrivateSubnetWithoutOpenSGIsNotADemotion(t *testing.T) {
	// No world-open SG means no exposure to begin with — nothing was demoted.
	g := NewGraph([]asset.Asset{
		sg("sg-open", `[{"protocol":"tcp","from_port":443,"to_port":443,"sg_refs":["sg-lb"]}]`),
		publicEC2("i-private", "false"),
	})
	require.Empty(t, InternetReachability{}.Correlate(g))
	require.Empty(t, InternetReachability{}.Demotions(g))
}

func TestLogDemotions_OneLinePerReasonWithBoundedSample(t *testing.T) {
	var buf bytes.Buffer
	logger := zerolog.New(&buf)
	var demoted []Demotion
	for i := 0; i < demotionLogSample+5; i++ {
		demoted = append(demoted, Demotion{AssetID: "i-" + string(rune('a'+i)), AssetType: "ec2_instance", Reason: demotedPrivateSubnet})
	}
	logDemotions(&logger, "internet_reachability", demoted)

	var line struct {
		Rule    string   `json:"rule"`
		Reason  string   `json:"reason"`
		Demoted int      `json:"demoted"`
		Sample  []string `json:"sample_asset_ids"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &line))
	require.Equal(t, "internet_reachability", line.Rule)
	require.Equal(t, demotedPrivateSubnet, line.Reason)
	require.Equal(t, demotionLogSample+5, line.Demoted)
	require.Len(t, line.Sample, demotionLogSample)

	buf.Reset()
	logDemotions(&logger, "internet_reachability", nil)
	require.Empty(t, buf.String())
}

// A managed prefix list's entries are not read, so a rule sourced from one may
// admit the internet: it is neither proof of exposure nor proof of none.
func TestInternetReachability_AWSPrefixListSourceIsPossible(t *testing.T) {
	const (
		prefixOnly  = `[{"protocol":"tcp","from_port":22,"to_port":22,"prefix_lists":["pl-123"]}]`
		privateOnly = `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["10.0.0.0/8"]}]`
		icmpPrefix  = `[{"protocol":"icmp","from_port":-1,"to_port":-1,"prefix_lists":["pl-123"]}]`
		worldAndPL  = `[{"protocol":"tcp","from_port":22,"to_port":22,"prefix_lists":["pl-123"]},{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`
	)
	tests := []struct {
		name, ingress, route string
		tier, via, ports     string
	}{
		{"prefix list only", prefixOnly, "true", asset.PublicAccessPossible, "aws_sg_prefix_list_unread", "tcp:22"},
		{"prefix list only, unread route", prefixOnly, "", asset.PublicAccessPossible, "aws_sg_prefix_list_unread", "tcp:22"},
		{"prefix list only, private subnet", prefixOnly, "false", "", "", ""},
		{"private CIDRs only", privateOnly, "true", "", "", ""},
		{"icmp from a prefix list opens no port", icmpPrefix, "true", "", "", ""},
		{"world-open rule in the same group stays confirmed", worldAndPL, "true", asset.PublicAccessConfirmed, "aws_sg_world_open", "tcp:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			edges := InternetReachability{}.Correlate(NewGraph([]asset.Asset{publicEC2("i-1", tt.route), sg("sg-open", tt.ingress)}))
			if tt.tier == "" {
				require.Empty(t, edges)
				return
			}
			require.Len(t, edges, 1)
			props := edges[0].Properties
			require.Equal(t, tt.tier, props[asset.EdgePropPublicAccess])
			require.Equal(t, tt.via, props["via"])
			require.Equal(t, tt.ports, props["ports"])
			if tt.via == "aws_sg_prefix_list_unread" {
				require.Equal(t, "pl-123", props["prefix_lists"])
				require.Equal(t, "sg-open", props["security_group"])
			}
		})
	}
}

// A confirmed world-open group wins over a prefix-list group wherever it sits
// in the instance's group list.
func TestInternetReachability_AWSPrefixListDoesNotMaskConfirmed(t *testing.T) {
	for _, order := range []string{"sg-pl,sg-world", "sg-world,sg-pl"} {
		inst := publicEC2("i-1", "true")
		inst.Metadata["security_groups"] = order
		edges := InternetReachability{}.Correlate(NewGraph([]asset.Asset{
			inst,
			sg("sg-pl", `[{"protocol":"tcp","from_port":22,"to_port":22,"prefix_lists":["pl-123"]}]`),
			sg("sg-world", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`),
		}))
		require.Len(t, edges, 1, order)
		require.Equal(t, asset.PublicAccessConfirmed, edges[0].Properties[asset.EdgePropPublicAccess], order)
		require.Equal(t, "aws_sg_world_open", edges[0].Properties["via"], order)
	}
}
