package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const opensshClientPurl = "pkg:deb/debian/openssh-client@1:9.2p1-2+deb12u3?arch=amd64&distro=debian-12"

// kevPkg is a supply-chain package finding on openssh-client for an OpenSSH
// CVE, with the given KEV flag and advisory metadata.
func kevPkg(kev bool, meta map[string]string) finding.Finding {
	return finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: opensshClientPurl,
		ResourceName: "openssh-client", CheckID: "CVE-2024-6387", KnownExploited: kev, Metadata: meta}
}

// kevFleet is the per-fleet vm_vuln copy of kevPkg, on a VM.
func kevFleet(kev bool, meta map[string]string) finding.Finding {
	m := map[string]string{"purl": opensshClientPurl}
	for k, v := range meta {
		m[k] = v
	}
	return finding.Finding{Source: "vm_vuln", Type: "vulnerable_package", CheckID: "CVE-2024-6387",
		ResourceType: "ec2_instance", ResourceID: "i-1", KnownExploited: kev, Metadata: m}
}

func unimportant() map[string]string {
	return map[string]string{finding.DistroSeverityKey: "unimportant", finding.DistroRatedPackageKey: "openssh"}
}

func TestKEVDistroDownrated(t *testing.T) {
	for _, tc := range []struct {
		name   string
		f      finding.Finding
		reason string // "" = not downrated
	}{
		{"KEV and Debian unimportant", kevPkg(true, unimportant()),
			"KEV, but Debian rates it unimportant for source package openssh"},
		{"KEV and Ubuntu negligible",
			finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:deb/ubuntu/libc6@2.35-0ubuntu3",
				KnownExploited: true, Metadata: map[string]string{finding.DistroSeverityKey: "negligible"}},
			"KEV, but Ubuntu rates it negligible for the source package of libc6"},
		{"the per-fleet copy names the package from its purl", kevFleet(true, unimportant()),
			"KEV, but Debian rates it unimportant for source package openssh"},
		{"a namespace Vulngraph does not know names no distribution",
			finding.Finding{Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:deb/acme/openssh-client@1",
				KnownExploited: true, Metadata: unimportant()},
			"KEV, but the distribution rates it unimportant for source package openssh"},
		{"an advisory written before the rated package was recorded", finding.Finding{Source: "supply_chain", ResourceType: "package",
			ResourceID: opensshClientPurl, KnownExploited: true, Metadata: map[string]string{finding.DistroSeverityKey: "unimportant"}},
			"KEV, but Debian rates it unimportant for the source package of openssh-client"},
		{"no purl and no rated package", finding.Finding{Source: "vm_vuln", KnownExploited: true,
			Metadata: map[string]string{finding.DistroSeverityKey: "unimportant"}},
			"KEV, but the distribution rates it unimportant for its source package (name not recorded)"},
		{"no purl, the rated package recorded", finding.Finding{Source: "vm_vuln", KnownExploited: true, Metadata: unimportant()},
			"KEV, but the distribution rates it unimportant for source package openssh"},
		{"plain KEV", kevPkg(true, nil), ""},
		{"KEV and a low rating", kevPkg(true, map[string]string{finding.DistroSeverityKey: "low"}), ""},
		{"KEV and DISPUTED: exploitation outranks the dispute", kevPkg(true, map[string]string{finding.DisputedKey: "true"}), ""},
		{"unimportant without KEV is advisoryDownrated's", kevPkg(false, unimportant()), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason, ok := kevDistroDownrated(tc.f)
			require.Equal(t, tc.reason != "", ok)
			require.Equal(t, tc.reason, reason)
		})
	}
}

// An OpenSSH CVE on openssh-client: KEV, Debian rates it unimportant for openssh. It stays
// above the actionable bands but never pages, however much else it scores; a
// plain KEV still pages.
func TestKEV_DistroDownratedHeldBelowPage(t *testing.T) {
	heavy := Factor{Source: "exposure", Points: 100}
	for _, tc := range []struct {
		name     string
		f        finding.Finding
		wantBand Band
	}{
		{"plain KEV pages", kevPkg(true, nil), BandPage},
		{"KEV and DISPUTED pages", kevPkg(true, map[string]string{finding.DisputedKey: "true"}), BandPage},
		{"KEV and Debian unimportant is high", kevPkg(true, unimportant()), BandHigh},
		{"the fleet copy agrees", kevFleet(true, unimportant()), BandHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factor, applied, err := KEV{Deploy: fakeDeployState{state: asset.DeployDeployed}}.Evaluate(context.Background(), tc.f)
			require.NoError(t, err)
			require.True(t, applied)
			alone := Aggregate([]Factor{factor})
			loaded := Aggregate([]Factor{factor, heavy})
			require.Equal(t, tc.wantBand, alone.Band, "KEV alone")
			require.Equal(t, tc.wantBand, loaded.Band, "KEV with 100 more points")
			if tc.wantBand == BandHigh {
				require.Contains(t, factor.Detail, "Debian rates it unimportant for source package openssh")
			}
		})
	}
}

// The must-fix class of a KEV CVE the distribution downrates is elevated, not
// must_fix and not routine, and says why, on both copies of the finding. A
// plain KEV is unchanged.
func TestAssessMustFix_KEVDistroDownratedStaysElevated(t *testing.T) {
	seed := asset.Asset{ID: "i-1", Type: "ec2_instance", LastSeen: time.Now()}
	reachable := fakeReach{hops: 1, ok: true}
	exposed := fakeSupplyChainReach{anyDeployed: true, anyExposed: true}
	host := func(f finding.Finding) (string, string) {
		return assessMustFix(context.Background(), f, seed, reachable, fakeCounter{count: 50}, nil, nil, nil, time.Now())
	}
	pkg := func(f finding.Finding) (string, string) {
		return assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, exposed, nil, nil, time.Now())
	}
	const why = "KEV, but Debian rates it unimportant for source package openssh"
	for _, tc := range []struct {
		name   string
		assess func(finding.Finding) (string, string)
		f      finding.Finding
		class  string
		reason string // substring; "" = not the downrate reason
	}{
		{"host copy: plain KEV is must_fix", host, kevFleet(true, nil), MustFix, ""},
		{"host copy: downrated KEV is elevated", host, kevFleet(true, unimportant()), MustFixElevated, why},
		{"package copy: plain KEV is elevated on exposure", pkg, kevPkg(true, nil), MustFixElevated, ""},
		{"package copy: downrated KEV says why", pkg, kevPkg(true, unimportant()), MustFixElevated, why},
		{"package copy: unimportant without KEV is routine", pkg, kevPkg(false, unimportant()), MustFixRoutine, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			class, reason := tc.assess(tc.f)
			require.Equal(t, tc.class, class, reason)
			if tc.reason != "" {
				require.Equal(t, tc.reason, reason)
			} else {
				require.NotContains(t, reason, "KEV, but")
			}
		})
	}
}
