package ciem

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/awspolicy"
)

// AccountDelegation is one surviving Allow of a role's trust policy that names
// an AWS account itself (its root ARN, or the bare account ID) for
// sts:AssumeRole. Such a trust delegates the decision to that account: a
// principal in it may assume the role when its own identity policies allow
// sts:AssumeRole on the role. Admits answers the trust half of that for one
// principal; the identity half is the caller's.
type AccountDelegation struct {
	// Principal is the account principal as the policy writes it.
	Principal string
	// Partition is empty for the bare account ID form, which names none.
	Partition string
	AccountID string
	// Conditional reports a Condition on the Allow. Conditions are not evaluated
	// against an individual principal, so whether a given one satisfies it is
	// unknown.
	Conditional bool

	states mfaStates
	// denies reach sts:AssumeRole without covering the account as a whole: they
	// name individual principals, or exempt the account through NotPrincipal.
	denies []trustStatement
}

// AccountDelegations returns the account delegations of a trust policy, in
// statement order. A delegation that explicit Denies block for the whole
// account is omitted, exactly as EvaluateTrustPolicy omits its principal.
func AccountDelegations(doc string) []AccountDelegation {
	var allows, denies []trustStatement
	for _, st := range parseTrustStatements(doc) {
		switch {
		case strings.EqualFold(st.Effect, "Allow"):
			allows = append(allows, st.assumptionPaths()...)
		case strings.EqualFold(st.Effect, "Deny"):
			denies = append(denies, st)
		}
	}
	var out []AccountDelegation
	for _, a := range allows {
		for _, principal := range a.awsPrincipals() {
			partition, accountID, ok := accountPrincipal(principal)
			if !ok {
				continue
			}
			d := AccountDelegation{
				Principal: principal, Partition: partition, AccountID: accountID,
				Conditional: awspolicy.HasCondition(a.Condition),
				states:      a.possibleMFAStates(),
			}
			for _, deny := range denies {
				if !deny.coversActionsOf(a) {
					continue
				}
				if deny.coversPrincipalOf(a) {
					d.states &^= deny.deniedMFAStates()
					continue
				}
				d.denies = append(d.denies, deny)
			}
			if d.states != 0 {
				out = append(out, d)
			}
		}
	}
	return out
}

// Admits reports whether the trust policy lets principalARN, an IAM role or
// user of the delegated account, use this delegation: it is in the account and
// no explicit Deny that reaches it blocks every request.
func (d AccountDelegation) Admits(principalARN string) bool {
	partition, accountID, ok := iamPrincipalAccount(principalARN)
	if !ok || accountID != d.AccountID || (d.Partition != "" && partition != d.Partition) {
		return false
	}
	named := trustStatement{Principal: json.RawMessage(`{"AWS":` + strconv.Quote(principalARN) + `}`)}
	states := d.states
	for _, deny := range d.denies {
		if deny.coversPrincipalOf(named) {
			states &^= deny.deniedMFAStates()
		}
	}
	return states != 0
}

// accountPrincipal splits a trust principal that names a whole account: an
// account root ARN, or the bare 12-digit account ID AWS accepts in its place.
func accountPrincipal(principal string) (partition, accountID string, ok bool) {
	if len(principal) == 12 && strings.Trim(principal, "0123456789") == "" {
		return "", principal, true
	}
	partition, accountID, ok = iamPrincipalAccount(principal)
	if !ok || !strings.HasSuffix(principal, ":root") {
		return "", "", false
	}
	return partition, accountID, true
}

// iamPrincipalAccount returns the partition and account of an IAM ARN
// (arn:<partition>:iam::<account>:<resource>).
func iamPrincipalAccount(arn string) (partition, accountID string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || parts[1] == "" || parts[4] == "" {
		return "", "", false
	}
	return parts[1], parts[4], true
}
