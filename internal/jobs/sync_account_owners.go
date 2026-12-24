package jobs

import (
	"context"
	"regexp"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// awsAccountsSource names the AWS accounts this deployment reads, each with
// the connector that reads it (connector.Service.AWSConnectorAccounts).
type awsAccountsSource interface {
	AWSConnectorAccounts(ctx context.Context) (map[string]string, error)
}

// orgAccountStore reads the organization posture assets a management
// connector's sweep stored (asset.Service.ListByType).
type orgAccountStore interface {
	ListByType(ctx context.Context, assetType string, limit int) ([]asset.Asset, error)
}

// orgListFreshness is how recently a stored organization posture asset must
// have been seen to count. The by-type read has no liveness gate of its own,
// and sync never deletes asset rows: an account that left the organization
// keeps its aws_org_account row until the TTL drops it, so only rows the
// management sweep re-stamped recently describe the organization as it is.
// Two days tolerates a daily management sweep and one missed run.
const orgListFreshness = 48 * time.Hour

var awsAccountNumber = regexp.MustCompile(`\b[0-9]{12}\b`)

// stampTrustedAccountOwnership tells the cross-account trust check what the
// estate knows about each account a role trusts, on every AWS role whose trust
// policy names another account: which are members of an organization a
// management sweep read (operated, and so exempt), and which only a connector
// reads (Vulngraph sees them, which does not show who operates them). The
// check cannot learn either from one asset.
//
// Nothing is stamped when the connector accounts cannot be read: the check
// then reports every trusted account's ownership as unread, never as known.
func stampTrustedAccountOwnership(ctx context.Context, conns awsAccountsSource, stored orgAccountStore, assets []asset.Asset, now time.Time) {
	connectors, members, membersRead, ok := knownAWSAccounts(ctx, conns, stored, assets, now)
	if !ok {
		return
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
		own := checks.AccountOwnership{MembersRead: membersRead, Connectors: map[string]string{}}
		for _, acct := range trusted {
			switch {
			case members[acct]:
				own.Members = append(own.Members, acct)
			case connectors[acct] != "":
				own.Connectors[acct] = connectors[acct]
			}
		}
		slices.Sort(own.Members)
		metadata := make(map[string]string, len(a.Metadata)+1)
		for k, v := range a.Metadata {
			metadata[k] = v
		}
		metadata[checks.MetaTrustedAccountOwnership] = own.Encode()
		a.Metadata = metadata
	}
}

// knownAWSAccounts returns the accounts a connector reads (account → connector
// id) and the members of every organization a management sweep read recently
// (its management account included). membersRead reports that such a member
// list is complete: this sweep read the organization, or a stored read of both
// the organization and its members completed, untruncated and fresh. ok is
// false when the connector accounts could not be read at all.
func knownAWSAccounts(ctx context.Context, conns awsAccountsSource, stored orgAccountStore, sweep []asset.Asset, now time.Time) (connectors map[string]string, members map[string]bool, membersRead, ok bool) {
	logger := log.FromContext(ctx)
	connectors, err := conns.AWSConnectorAccounts(ctx)
	if err != nil {
		logger.Warn().Err(err).Msg("sync: connector accounts unread — trusted account ownership left unknown")
		return nil, nil, false, false
	}
	members = map[string]bool{}
	// org adds the organization accounts seen since cutoff and reports whether
	// an organization itself was among them.
	org := func(assets []asset.Asset, cutoff time.Time) (sawOrg bool) {
		for _, a := range assets {
			if a.LastSeen.Before(cutoff) {
				continue
			}
			switch a.Type {
			case asset.TypeAWSOrganization:
				sawOrg = true
				members[a.AccountID] = true
			case asset.TypeAWSOrgAccount:
				members[a.AccountID] = true
			}
		}
		return sawOrg
	}
	// This sweep's own organization read is current by construction.
	membersRead = org(sweep, time.Time{})
	if stored == nil {
		return connectors, members, membersRead, true
	}
	// A stored member list counts as read only when both reads completed: an
	// organization without its members would call a member a third party.
	storedOrg, storedComplete := false, true
	for _, t := range []string{asset.TypeAWSOrganization, asset.TypeAWSOrgAccount} {
		got, err := stored.ListByType(ctx, t, asset.TypeListingLimit)
		if err != nil || len(got) >= asset.TypeListingLimit {
			logger.Warn().Err(err).Str("type", t).Msg("sync: stored organization accounts unread or truncated — the member list is not complete")
			storedComplete = false
			continue
		}
		storedOrg = org(got, now.Add(-orgListFreshness)) || storedOrg
	}
	return connectors, members, membersRead || storedOrg && storedComplete, true
}
