package ciem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func trustNaming(principal, condition string) map[string]string {
	return map[string]string{"trust_policy": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"` + condition + `}]}`}
}

// The live shape: staging-web holds sts:AssumeRole on one role whose own
// privilege tier is unknown. An assume-chain path is proven when a principal it
// can reach is known to be of a higher tier and, for sts:AssumeRole, its trust
// admits the holder without a Condition. It is refuted, and raises no finding,
// when every principal it reaches is read, in the holder's account, has no path
// of its own and grants nothing the holder lacks (or refuses the holder).
// Everything else is unknown, and the detail names what was not measured: a
// target that can lead further (its own AssumeRole into an admin that refuses
// the holder directly), an unread target, a policy variable.
func TestAnalyze_AssumeChainEscalationVerdict(t *testing.T) {
	const acct, noSCP = "111111111111", "333333333333"
	arn := func(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	stmt := func(action, resource string) string {
		return `{\"Effect\":\"Allow\",\"Action\":\"` + action + `\",\"Resource\":\"` + resource + `\"}`
	}
	assume := func(target string, more ...string) string {
		return identityPolicy(stmt("sts:AssumeRole", target) + joinStatements(more))
	}
	rewrite := func(target string) string { return identityPolicy(stmt("iam:UpdateAssumeRolePolicy", target)) }
	allowAll := identityPolicy(stmt("*", "*"))
	readS3 := stmt("s3:GetObject", "*")
	accountRoot := trustNaming("arn:aws:iam::"+acct+":root", "")
	fixtures := func() []asset.Asset {
		gateway := roleAsset(arn(acct, "external-gateway"), accountRoot, "")
		delete(gateway.Metadata, "policies") // the target's permission set was not read
		// The live GraphReadOnly shape: policies unread, a trust that names one
		// worker only.
		locked := roleAsset(arn(acct, "locked"), trustNaming(arn(acct, "worker"), ""), "")
		delete(locked.Metadata, "policies")
		in := []asset.Asset{
			locked,
			roleAsset(arn(acct, "admin"), trustNaming(arn(acct, "hopper"), ""), allowAll),
			roleAsset(arn(acct, "admin-for-ci"), trustNaming(arn(acct, "ci"), ""), allowAll),
			roleAsset(arn(acct, "admin-gated"), trustNaming(arn(acct, "hopper-gated"), `,"Condition":{"StringEquals":{"sts:ExternalId":"x"}}`), allowAll),
			roleAsset(arn(acct, "admin-session"), trustNaming("arn:aws:sts::"+acct+":assumed-role/pivot/session", ""), allowAll),
			roleAsset(arn(acct, "reader"), accountRoot, identityPolicy(readS3)),
			// A pivot: H can assume it, and it can assume admin-for-pivot, which
			// trusts only the pivot. Contained in nothing H lacks, yet H→pivot→admin.
			roleAsset(arn(acct, "pivot"), trustNaming(arn(acct, "h"), ""), assume(arn(acct, "admin-for-pivot"))),
			roleAsset(arn(acct, "admin-for-pivot"), trustNaming(arn(acct, "pivot"), ""), allowAll),
			gateway,
		}
		for i := range in {
			in[i].AccountID = acct
		}
		// Policies read, SCP coverage unread: an upper bound, not a measurement.
		r := roleAsset(arn(noSCP, "admin"), trustNaming("*", ""), allowAll)
		r.AccountID = noSCP
		far := roleAsset(arn(noSCP, "locked-far"), trustNaming(arn(acct, "worker"), ""), allowAll)
		far.AccountID = noSCP
		return append(in, r, far)
	}
	w15, w16 := proofDetails["aws-privesc-15"], proofDetails["aws-privesc-16"]

	tests := []struct {
		name   string
		source asset.Asset
		rule   string
		want   string
		detail string
	}{
		{"assume a role whose tier is unknown (live staging-web)", roleAsset(arn(acct, "staging-web"), nil, assume(arn(acct, "external-gateway"))), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: " + arn(acct, "external-gateway") + ": its policies were not read"},
		{"assume an admin role that trusts it", roleAsset(arn(acct, "hopper"), nil, assume(arn(acct, "admin"))), "aws-privesc-15", EscalationProven, w15.proven},
		{"assume a role whose grants it already holds", roleAsset(arn(acct, "hopper-superset"), nil, assume(arn(acct, "reader"), readS3)), "aws-privesc-15", refuted, ""},
		{"assume a role granting more than it holds", roleAsset(arn(acct, "hopper-subset"), nil, assume(arn(acct, "reader"))), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: " + arn(acct, "reader") + " grants permissions this principal does not hold"},
		{"pivot through a target that can reach an admin", roleAsset(arn(acct, "h"), nil, assume(arn(acct, "pivot"), stmt("sts:AssumeRole", arn(acct, "admin-for-pivot")))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume an admin whose trust does not admit it", roleAsset(arn(acct, "outsider"), nil, assume(arn(acct, "admin-for-ci"))), "aws-privesc-15", refuted, ""},
		// A read trust that refuses the holder refutes the target however
		// little else of it was read, and in any account.
		{"assume an unread role whose trust refuses it (live GraphReadOnly)", roleAsset(arn(acct, "serve"), nil, assume(arn(acct, "locked"))), "aws-privesc-15", refuted, ""},
		{"assume a role in another account whose trust refuses it", roleAsset(arn(acct, "serve-far"), nil, assume(arn(noSCP, "locked-far"))), "aws-privesc-15", refuted, ""},
		{"assume an unread role whose trust admits it", roleAsset(arn(acct, "worker"), nil, assume(arn(acct, "locked"))), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: " + arn(acct, "locked") + ": its policies were not read"},
		{"assume an admin whose trust admits it only under a Condition", roleAsset(arn(acct, "hopper-gated"), nil, assume(arn(acct, "admin-gated"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume an admin whose trust names a session principal", roleAsset(arn(acct, "pivot-2"), nil, assume(arn(acct, "admin-session"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume an admin whose SCP coverage was not read", roleAsset(arn(acct, "hopper-noscp-admin"), nil, assume(arn(noSCP, "admin"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a role outside the sweep", roleAsset(arn(acct, "hopper-far"), nil, assume("arn:aws:iam::999999999999:role/vendor")), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: arn:aws:iam::999999999999:role/vendor was not read"},
		{"assume a role in another inventoried account", roleAsset(arn(acct, "hopper-cross"), nil, assume(arn(noSCP, "admin"))), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: " + arn(noSCP, "admin") + " is in another account, under other service control policies"},
		{"assume a role named by a policy variable", roleAsset(arn(acct, "hopper-var"), nil, assume(arn(acct, "${aws:username}"))), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: the grant on " + arn(acct, "${aws:username}") + " resolves only at request time"},
		{"assume any role in accounts the sweep does not hold", roleAsset(arn(acct, "hopper-wide"), nil, assume("arn:aws:iam::*:role/ingest-*")), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: the grant on arn:aws:iam::*:role/ingest-* reaches roles in accounts whose roles were not listed in full"},
		{"assume any role, and an admin's trust admits it", roleAsset(arn(acct, "ci"), nil, assume("*")), "aws-privesc-15", EscalationProven, ""},
		{"assume any role, only a conditional admin trust admits it", roleAsset(arn(acct, "hopper-gated"), nil, assume("*")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume any role, no admin's trust admits it", roleAsset(arn(acct, "hopper-any"), nil, assume("*")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a pattern covering an admitting admin", roleAsset(arn(acct, "ci"), nil, assume(arn(acct, "admin-*"))), "aws-privesc-15", EscalationProven, ""},
		// Allow * on *: nothing in its own account is more, but sts:AssumeRole
		// on * also reaches every other account, which nobody listed.
		{"admin holder reports only the chain out of its account", roleAsset(arn(acct, "root-like"), nil, allowAll), "aws-privesc-15", EscalationUnknown,
			w15.unknown + "; not measured: the grant on * reaches roles in accounts whose roles were not listed in full; " +
				arn(noSCP, "admin") + " is in another account, under other service control policies"},
		{"rewrite any trust in an account holding an admin", roleAsset(arn(acct, "trust-writer"), nil, rewrite("*")), "aws-privesc-16", EscalationProven, w16.proven},
		{"rewrite the trust of an unread role", roleAsset(arn(acct, "trust-writer-one"), nil, rewrite(arn(acct, "external-gateway"))), "aws-privesc-16", EscalationUnknown,
			w16.unknown + "; not measured: " + arn(acct, "external-gateway") + ": its policies were not read"},
		{"rewrite the trust of a reader", roleAsset(arn(acct, "trust-writer-two"), nil, rewrite(arn(acct, "reader"))), "aws-privesc-16", EscalationUnknown,
			w16.unknown + "; not measured: " + arn(acct, "reader") + " grants permissions this principal does not hold"},
		{"rewrite the trust of a role it already out-grants", roleAsset(arn(acct, "trust-writer-three"), nil, identityPolicy(stmt("iam:UpdateAssumeRolePolicy", arn(acct, "reader"))+","+readS3)), "aws-privesc-16", refuted, ""},
		{"a grant-writing technique is an escalation by construction", roleAsset(arn(acct, "putter-2"), nil,
			identityPolicy(stmt("iam:PutRolePolicy", "*"))), "aws-privesc-06", EscalationProven, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.source.AccountID = acct
			in := append(fixtures(), tc.source)
			for i := range in {
				in[i].Metadata["permission_boundary_complete"] = "true"
				in[i].Metadata[MetaAWSRoleListingComplete] = "true"
			}
			in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))
			res := AnalyzeIAMAssets(context.Background(), in)
			if tc.want == refuted {
				for _, f := range res.Findings {
					require.Falsef(t, f.PrincipalID == tc.source.ID && f.RuleID == tc.rule, "refuted path still reported: %s", f.EscalationDetail)
				}
				return
			}
			found := findingFor(t, res, tc.source.ID, tc.rule)
			require.Equal(t, tc.want, found.Escalation)
			if tc.detail != "" {
				require.Equal(t, tc.detail, found.EscalationDetail)
			}
			if found.Escalation == EscalationUnknown {
				require.Contains(t, found.EscalationDetail, "; not measured: ", "an unknown verdict names what was not measured")
			}
		})
	}
}

// refuted marks a test case whose path must raise no finding.
const refuted = "refuted"

func joinStatements(more []string) string {
	out := ""
	for _, m := range more {
		out += "," + m
	}
	return out
}

// Trust admission counts only an unconditional Allow of sts:AssumeRole: by
// name, by an unconditional public "*", or by account delegation. Anything it
// cannot decide — a Condition, a NotPrincipal, an assumed-role session or an
// unrecognised principal form — is unknown, never refused.
func TestTrustAdmits(t *testing.T) {
	const holder = "arn:aws:iam::111111111111:role/ci"
	role := func(meta map[string]string) asset.Asset {
		return asset.Asset{ID: "r", Type: "iam_role", Metadata: meta}
	}
	tests := []struct {
		name string
		role asset.Asset
		want admission
	}{
		{"named", role(trustNaming(holder, "")), admissionGranted},
		{"account root", role(trustNaming("arn:aws:iam::111111111111:root", "")), admissionGranted},
		{"public", role(trustNaming("*", "")), admissionGranted},
		{"public with an org condition", role(trustNaming("*", `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`)), admissionUnknown},
		{"named with ExternalId", role(trustNaming(holder, `,"Condition":{"StringEquals":{"sts:ExternalId":"x"}}`)), admissionUnknown},
		{"named with MFA", role(trustNaming(holder, `,"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`)), admissionUnknown},
		{"account root with SourceArn", role(trustNaming("arn:aws:iam::111111111111:root", `,"Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:x"}}`)), admissionUnknown},
		{"assumed-role session principal", role(trustNaming("arn:aws:sts::111111111111:assumed-role/ci/s", "")), admissionUnknown},
		{"unrecognised principal form", role(trustNaming("AIDAEXAMPLEUNIQUEID", "")), admissionUnknown},
		{"NotPrincipal", role(map[string]string{"trust_policy": `{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111111111111:role/x"},"Action":"sts:AssumeRole"}]}`}), admissionUnknown},
		{"unparseable", role(map[string]string{"trust_policy": `{not json`}), admissionUnknown},
		{"another principal", role(trustNaming("arn:aws:iam::111111111111:role/other", "")), admissionRefused},
		{"another account", role(trustNaming("arn:aws:iam::222222222222:root", "")), admissionRefused},
		{"no trust policy", role(map[string]string{}), admissionUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, trustAdmits(tc.role, holder))
		})
	}
}

// A role in another account, read and graded by that account's connector,
// can prove a cross-account assume-chain path: CIEM runs per sweep. Only an
// admin or can_escalate_to_admin grade on a role whose trust admits the
// holder proves; nothing disproves.
func TestResolveExternalTargets_UsesOtherConnectorsGrades(t *testing.T) {
	const acct = "111111111111"
	vendor := "arn:aws:iam::999999999999:role/vendor"
	holder := "arn:aws:iam::" + acct + ":role/hopper-far"
	source := roleAsset(holder, map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"}`))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})
	stored := func(tier string, trust map[string]string) asset.Asset {
		meta := map[string]string{MetaPrivilegeTier: tier, "policies": "[]", MetaAWSOrganizationComplete: "true"}
		for k, v := range trust {
			meta[k] = v
		}
		return asset.Asset{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "999999999999", Metadata: meta}
	}
	admits := trustNaming(holder, "")
	ungraded := stored(TierAdmin, admits)
	delete(ungraded.Metadata, "policies")

	tests := []struct {
		name   string
		stored []asset.Asset
		want   string
	}{
		{"graded admin, trust admits", []asset.Asset{stored(TierAdmin, admits)}, EscalationProven},
		{"graded can_escalate_to_admin, trust admits", []asset.Asset{stored(TierCanEscalateToAdmin, admits)}, EscalationProven},
		{"graded admin, trust gated", []asset.Asset{stored(TierAdmin, trustNaming(holder, `,"Condition":{"StringEquals":{"sts:ExternalId":"x"}}`))}, EscalationUnknown},
		{"graded admin, trust unread", []asset.Asset{stored(TierAdmin, nil)}, EscalationUnknown},
		{"graded standard", []asset.Asset{stored(TierStandard, admits)}, EscalationUnknown},
		{"stored but not graded", []asset.Asset{ungraded}, EscalationUnknown},
		{"not stored", nil, EscalationUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{source, org})
			require.Equal(t, EscalationUnknown, findingFor(t, res, source.ID, "aws-privesc-15").Escalation)
			require.Equal(t, []string{vendor}, res.ExternalTargetIDs())
			res.ResolveExternalTargets(tc.stored)
			require.Equal(t, tc.want, findingFor(t, res, source.ID, "aws-privesc-15").Escalation)
		})
	}
}

func findingFor(t *testing.T, res AnalysisResult, principal, rule string) PrivescFinding {
	t.Helper()
	for _, f := range res.Findings {
		if f.PrincipalID == principal && f.RuleID == rule {
			return f
		}
	}
	require.FailNow(t, "the path is still detected and reported", "%s %s", principal, rule)
	return PrivescFinding{}
}
