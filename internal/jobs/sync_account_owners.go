package jobs

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// awsAccountsSource names the AWS accounts this deployment operates through
// its connectors (connector.Service.AWSAccountIDs).
type awsAccountsSource interface {
	AWSAccountIDs(ctx context.Context) ([]string, error)
}

// orgAccountStore reads the organization posture assets a management
// connector's sweep stored (asset.Service.ListByType).
type orgAccountStore interface {
	ListByType(ctx context.Context, assetType string, limit int) ([]asset.Asset, error)
}

// Organization posture asset types (internal/collect/aws/org_posture.go): one
// per organization, read from its management account, and one per member.
const (
	orgPostureType        = "aws_org"
	orgAccountPostureType = "aws_org_account"
	// maxOrgAccounts bounds the stored member read; AWS's default quota is
	// 10, its hard ceiling a few thousand.
	maxOrgAccounts = 20000
)

var awsAccountNumber = regexp.MustCompile(`\b[0-9]{12}\b`)

// stampTrustedAccountOwnership tells the cross-account trust check which
// accounts a role trusts are this estate's own, on each AWS role whose trust
// policy names another account. A role trusting a sibling account the
// organization or a connector already covers is not the vendor confused-deputy
// case, and the check cannot tell the two apart from one asset.
//
// Known accounts are every AWS connector's account, plus the organization's
// members when a management sweep has read them (this one, or a stored one).
// Nothing is stamped when the connector list cannot be read: the check then
// reports the ownership of every trusted account as unread, never as known.
func stampTrustedAccountOwnership(ctx context.Context, conns awsAccountsSource, stored orgAccountStore, assets []asset.Asset) {
	known, orgRead, ok := knownAWSAccounts(ctx, conns, stored, assets)
	if !ok {
		return
	}
	ownership := checks.AccountOwnershipConnectors
	if orgRead {
		ownership = checks.AccountOwnershipOrganization
	}
	for i := range assets {
		a := &assets[i]
		if a.Provider != asset.ProviderAWS || a.Type != "iam_role" {
			continue
		}
		var trusted []string
		for _, acct := range awsAccountNumber.FindAllString(a.Metadata["trust_policy"], -1) {
			if acct != a.AccountID && !slices.Contains(trusted, acct) {
				trusted = append(trusted, acct)
			}
		}
		if len(trusted) == 0 {
			continue
		}
		var ours []string
		for _, acct := range trusted {
			if known[acct] {
				ours = append(ours, acct)
			}
		}
		slices.Sort(ours)
		metadata := make(map[string]string, len(a.Metadata)+2)
		for k, v := range a.Metadata {
			metadata[k] = v
		}
		metadata[checks.MetaTrustedAccountsKnown] = strings.Join(ours, ",")
		metadata[checks.MetaAccountOwnership] = ownership
		a.Metadata = metadata
	}
}

// knownAWSAccounts is the set of accounts this estate operates. orgRead
// reports that an organization's member list is part of it; ok is false when
// the connector accounts could not be read at all.
func knownAWSAccounts(ctx context.Context, conns awsAccountsSource, stored orgAccountStore, sweep []asset.Asset) (known map[string]bool, orgRead, ok bool) {
	logger := log.FromContext(ctx)
	accounts, err := conns.AWSAccountIDs(ctx)
	if err != nil {
		logger.Warn().Err(err).Msg("sync: connector accounts unread — trusted account ownership left unknown")
		return nil, false, false
	}
	known = map[string]bool{}
	for _, acct := range accounts {
		known[acct] = true
	}
	// org adds an organization's accounts and reports whether the
	// organization itself was among them.
	org := func(assets []asset.Asset) (sawOrg bool) {
		for _, a := range assets {
			switch a.Type {
			case orgPostureType:
				sawOrg = true
				known[a.AccountID] = true
			case orgAccountPostureType:
				known[a.AccountID] = true
			}
		}
		return sawOrg
	}
	orgRead = org(sweep)
	if stored == nil {
		return known, orgRead, true
	}
	// A stored member list counts as read only when both reads completed: an
	// organization without its members would call a member a third party.
	storedOrg, storedComplete := false, true
	for _, t := range []string{orgPostureType, orgAccountPostureType} {
		got, err := stored.ListByType(ctx, t, maxOrgAccounts)
		if err != nil || len(got) >= maxOrgAccounts {
			logger.Warn().Err(err).Str("type", t).Msg("sync: stored organization accounts unread or truncated — the member list is not complete")
			storedComplete = false
			continue
		}
		storedOrg = org(got) || storedOrg
	}
	return known, orgRead || storedOrg && storedComplete, true
}
