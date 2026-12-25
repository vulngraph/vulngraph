package aws

import (
	"context"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

// An IAM user also holds what its groups' policies grant (and deny). They are
// read per user here, kept under the user's group_policies key apart from its
// own "policies" (posture checks read those as direct grants), and merged by
// CIEM into the user's effective permissions. The reads are List and Get
// calls on IAM, which SecurityAudit grants.

// groupPolicies is one group's policy documents, or ok false when any of them
// could not be read.
type groupPolicies struct {
	docs []policyDoc
	ok   bool
}

// groupPolicyCache reads each group's policies once per sweep, however many
// users are in it. Users are read concurrently, so each group's read runs
// once under its own sync.Once: two users of one group that both miss the
// cache wait for the one read instead of each making it.
type groupPolicyCache struct {
	mu     sync.Mutex
	groups map[string]*groupRead
}

type groupRead struct {
	once sync.Once
	gp   groupPolicies
}

func newGroupPolicyCache() *groupPolicyCache {
	return &groupPolicyCache{groups: map[string]*groupRead{}}
}

// userGroupPolicies reads the groups user is in and every policy of each.
// complete is false when a membership page or any group policy could not be
// read: the documents are then a subset, and the caller must not publish them
// as the user's group grants.
func userGroupPolicies(ctx context.Context, c iamAPI, cache *managedPolicyCache, groups *groupPolicyCache, user string) (docs []policyDoc, complete bool) {
	var names []string
	for marker := (*string)(nil); ; {
		out, err := c.ListGroupsForUser(ctx, &iam.ListGroupsForUserInput{UserName: &user, Marker: marker})
		if err != nil || out == nil {
			return nil, false
		}
		for _, g := range out.Groups {
			names = append(names, awssdk.ToString(g.GroupName))
		}
		if !out.IsTruncated {
			break
		}
		if err := checkTruncatedAdvance(marker, out.Marker); err != nil {
			return nil, false
		}
		marker = out.Marker
	}
	complete = true
	for _, name := range names {
		gp := groups.read(ctx, c, cache, name)
		complete = complete && gp.ok
		docs = append(docs, gp.docs...)
	}
	return docs, complete
}

func (g *groupPolicyCache) read(ctx context.Context, c iamAPI, cache *managedPolicyCache, name string) groupPolicies {
	g.mu.Lock()
	r, seen := g.groups[name]
	if !seen {
		r = &groupRead{}
		g.groups[name] = r
	}
	g.mu.Unlock()
	r.once.Do(func() { r.gp = readGroupPolicies(ctx, c, cache, name) })
	return r.gp
}

// readGroupPolicies lists one group's attached managed and inline policies,
// every page. Each document is named for its group, so a user's merged list
// says where a grant came from.
func readGroupPolicies(ctx context.Context, c iamAPI, cache *managedPolicyCache, group string) groupPolicies {
	gp := groupPolicies{ok: true}
	prefix := "group " + group + ": "
	for marker := (*string)(nil); ; {
		att, err := c.ListAttachedGroupPolicies(ctx, &iam.ListAttachedGroupPoliciesInput{GroupName: &group, Marker: marker})
		if err != nil || att == nil {
			return groupPolicies{}
		}
		for _, ap := range att.AttachedPolicies {
			doc, ok := cache.document(ctx, awssdk.ToString(ap.PolicyArn))
			if !ok {
				return groupPolicies{}
			}
			gp.docs = append(gp.docs, policyDoc{Name: prefix + awssdk.ToString(ap.PolicyName), Type: "identity", Managed: true, Document: doc})
		}
		if !att.IsTruncated {
			break
		}
		if err := checkTruncatedAdvance(marker, att.Marker); err != nil {
			return groupPolicies{}
		}
		marker = att.Marker
	}
	for marker := (*string)(nil); ; {
		inl, err := c.ListGroupPolicies(ctx, &iam.ListGroupPoliciesInput{GroupName: &group, Marker: marker})
		if err != nil || inl == nil {
			return groupPolicies{}
		}
		for _, name := range inl.PolicyNames {
			out, err := c.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{GroupName: &group, PolicyName: &name})
			if err != nil || out == nil {
				return groupPolicies{}
			}
			gp.docs = append(gp.docs, policyDoc{Name: prefix + name, Type: "identity", Document: decodePolicyDocument(awssdk.ToString(out.PolicyDocument))})
		}
		if !inl.IsTruncated {
			break
		}
		if err := checkTruncatedAdvance(marker, inl.Marker); err != nil {
			return groupPolicies{}
		}
		marker = inl.Marker
	}
	return gp
}
