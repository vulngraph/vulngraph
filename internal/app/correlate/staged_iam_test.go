package correlate

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// iamEstate is an AWS estate whose principals carry full identity policy
// documents, the shape the collector stores. At 3,500 roles and 1,000 users
// the principals alone are over the default 16 MiB context budget, which is
// what failed every correlate sweep in production.
func iamEstate(roles, users int) []asset.Asset {
	accounts := []string{"100000000001", "100000000002", "100000000003", "100000000004"}
	// ~150 read-only actions per principal: the bulk an attached managed
	// policy contributes to a real row.
	var readOnly []string
	for i := range 150 {
		readOnly = append(readOnly, fmt.Sprintf("service%03d:Describe%03dResources", i, i))
	}
	statement := func(effect string, actions any, resource string) map[string]any {
		return map[string]any{"Effect": effect, "Action": actions, "Resource": resource}
	}
	policies := func(trust string, statements ...map[string]any) string {
		identity, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": append([]map[string]any{statement("Allow", readOnly, "*")}, statements...)})
		list := []map[string]string{{"name": "ReadOnly", "type": "identity", "document": string(identity)}}
		if trust != "" {
			list = append(list, map[string]string{"name": "trust", "type": "trust", "document": trust})
		}
		out, _ := json.Marshal(list)
		return string(out)
	}
	trustDoc := func(principal map[string]any) string {
		out, _ := json.Marshal(map[string]any{"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal}}})
		return string(out)
	}
	var rows []asset.Asset
	for _, account := range accounts {
		scp, _ := json.Marshal(map[string]any{"Statement": []any{statement("Allow", "*", "*")}})
		rows = append(rows, asset.Asset{ID: "scp:" + account, Type: "aws_scp_set", AccountID: account,
			Metadata: map[string]string{"organization_policies": `[{"name":"FullAWSAccess","type":"scp","document":` + strconv.Quote(string(scp)) + `}]`}})
	}
	userID := func(i int) string { return fmt.Sprintf("arn:aws:iam::%s:user/u-%04d", accounts[i%len(accounts)], i) }
	for i := range users {
		var extra []map[string]any
		if i%25 == 0 {
			extra = append(extra, statement("Allow", "sts:AssumeRole", "*"))
		}
		rows = append(rows, asset.Asset{ID: userID(i), Type: "iam_user", AccountID: accounts[i%len(accounts)],
			Metadata: map[string]string{"policies": policies("", extra...), "access_key_ids": fmt.Sprintf("AKIA%012d", i)}})
	}
	for i := range roles {
		account := accounts[i%len(accounts)]
		id := fmt.Sprintf("arn:aws:iam::%s:role/r-%04d", account, i)
		var trust string
		switch i % 3 {
		case 0:
			trust = trustDoc(map[string]any{"AWS": "arn:aws:iam::" + account + ":root"})
		case 1:
			trust = trustDoc(map[string]any{"AWS": userID(i % users)})
		default:
			trust = trustDoc(map[string]any{"Service": "ec2.amazonaws.com"})
		}
		var extra []map[string]any
		if i%50 == 0 {
			extra = append(extra, statement("Allow", "sts:AssumeRole", "*"))
		}
		if i%40 == 0 {
			extra = append(extra, statement("Allow", "secretsmanager:GetSecretValue", "*"))
		}
		rows = append(rows, asset.Asset{ID: id, Type: "iam_role", AccountID: account,
			Metadata: map[string]string{"trust_policy": trust, "policies": policies(trust, extra...)}})
		if i%2 == 0 {
			rows = append(rows, asset.Asset{ID: fmt.Sprintf("i-%05d", i), Type: "ec2_instance", AccountID: account,
				Metadata: map[string]string{"iam_role_arn": id}})
		}
		if i%7 == 0 {
			rows = append(rows, declaredIdentity("org/infra", fmt.Sprintf("iam/r-%04d.tf", i), kindIamRole, id))
		}
	}
	for i := range 40 {
		rows = append(rows, smSecret(fmt.Sprintf("arn:aws:secretsmanager:us-east-1:%s:secret:s-%03d", accounts[i%len(accounts)], i)))
	}
	return append(rows, repoAsset("org/infra"))
}

func edgeSet(t *testing.T, edges []asset.Edge) map[string]string {
	t.Helper()
	out := make(map[string]string, len(edges))
	for _, e := range edges {
		props, err := json.Marshal(e.Properties)
		require.NoError(t, err)
		key := e.SrcID + "|" + e.SrcType + "|" + e.EdgeType + "|" + e.DstID + "|" + e.DstType
		if _, dup := out[key]; dup {
			t.Fatalf("edge %s published twice", key)
		}
		out[key] = string(props)
	}
	return out
}

// The production failure: the IAM rules held every principal, identity
// policies included, as one context and refused the sweep. They must now
// complete under the default budgets and publish exactly the edges the
// unstaged path derives from the same rows.
func TestStagedIAMRulesCompleteAtProductionScale(t *testing.T) {
	rows := iamEstate(3500, 1000)
	var principalBytes int64
	for _, a := range rows {
		if a.Type == "iam_role" || a.Type == "iam_user" {
			n, err := sourceRowBytes(a, a.Metadata)
			require.NoError(t, err)
			principalBytes += n
		}
	}
	limits := DefaultStagedViewLimits()
	require.Greater(t, principalBytes, limits.ContextBytes, "the fixture must exceed the budget the old single-context shape needed")

	// Every rule, so each that pages or holds principals without reading their
	// identity policies (ExecutesAs and SharedSecurityGroup page them) is
	// compared with the unstaged derivation, which reads every row whole.
	expected := &fakeWriter{}
	_, err := NewService(fakeLoader{assets: rows}, expected, freshRules()).Correlate(context.Background())
	require.NoError(t, err)
	got := &fakeWriter{}
	observer := &stagedCostObserver{}
	loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
	_, err = NewService(loader, got, freshRules()).WithViewMetrics(observer).WithStagedViews(limits).Correlate(context.Background())
	require.NoError(t, err)

	want, have := edgeSet(t, expected.got), edgeSet(t, got.got)
	require.Equal(t, len(want), len(have))
	require.True(t, maps.Equal(want, have), "staged edges differ from the unstaged derivation")
	byRule := map[string]int{}
	for _, e := range got.got {
		byRule[e.Properties["rule"]]++
	}
	require.Positive(t, byRule["can_assume"])
	require.Positive(t, byRule["ec2_instance_profile"])
	require.Positive(t, byRule["declared_identity_ownership"])
	require.Positive(t, byRule["secret_access"])
	require.Len(t, observer.costs, 1)
	cost := observer.costs[0]
	require.True(t, cost.PublicationComplete)

	// The identity policies are read by the three passes that evaluate them,
	// IAMCanAssume's grant index, IAMEffectivePermissions and SecretAccess,
	// each reading every principal once, and by no other replay.
	var policyBytes int64
	for _, kind := range []string{"iam_role", "iam_user"} {
		for _, refs := range loader.snapshot.groups[kind] {
			for _, ref := range refs {
				policyBytes += ref.policies.size
			}
		}
	}
	require.Positive(t, policyBytes)
	require.Equal(t, 3*policyBytes, cost.ReplayPolicyBytes)
	require.Less(t, cost.ReplayBytes, 3*policyBytes+cost.SpoolBytes*int64(len(freshRules())), "every other replay reads frame heads")
}

// freshRules is allRules with fresh state for each service.
func freshRules() []Rule {
	rules := slices.Clone(allRules)
	for i, rule := range rules {
		if _, ok := rule.(*CIAccess); ok {
			rules[i] = &CIAccess{}
		}
	}
	return rules
}

// A complete context drops identity policy documents and is charged for what
// it holds; a page row keeps them.
func TestContextProjectionDropsIdentityPoliciesOnly(t *testing.T) {
	trust := `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::1:user/dev"}}]}`
	big := strings.Repeat("x", 4096)
	rows := []asset.Asset{
		{ID: "role", Type: "iam_role", Metadata: map[string]string{"trust_policy": trust, "policies": big}},
		{ID: "legacy-role", Type: "iam_role", Metadata: map[string]string{"policies": big}},
		{ID: "user", Type: "iam_user", Metadata: map[string]string{"policies": big, "access_key_ids": "AKIA1"}},
		{ID: "sa", Type: "gcp_service_account", Metadata: map[string]string{"policies": big}},
	}
	s, err := newStagedFile(DefaultStagedViewLimits())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	for _, a := range rows {
		require.NoError(t, s.appendInput(s.input, a))
	}
	types := []string{"iam_role", "iam_user", "gcp_service_account"}
	var paged, held []asset.Asset
	require.NoError(t, s.Read(t.Context(), types, nil, 10, 1<<20, func(page []asset.Asset) error { paged = append(paged, page...); return nil }))
	require.NoError(t, s.ReadProjected(t.Context(), types, nil, 10, 1<<20, true, func(page []asset.Asset) error { held = append(held, page...); return nil }))
	byID := func(list []asset.Asset) map[string]asset.Asset {
		out := map[string]asset.Asset{}
		for _, a := range list {
			out[a.ID] = a
		}
		return out
	}
	page, context := byID(paged), byID(held)
	for _, id := range []string{"role", "legacy-role", "user", "sa"} {
		require.Equal(t, big, page[id].Metadata["policies"], "a page row keeps %s's policies", id)
	}
	require.NotContains(t, context["role"].Metadata, "policies")
	require.Equal(t, trust, context["role"].Metadata["trust_policy"])
	require.NotContains(t, context["user"].Metadata, "policies")
	require.Equal(t, "AKIA1", context["user"].Metadata["access_key_ids"])
	require.Equal(t, big, context["legacy-role"].Metadata["policies"], "trustPolicies falls back to it")
	require.Equal(t, big, context["sa"].Metadata["policies"])

	require.NoError(t, s.CheckContext([]string{"iam_role"}, nil, 10, 4096+512, true), "the trust-only role is charged as projected")
	err = s.CheckContext([]string{"iam_role", "iam_user", "gcp_service_account"}, nil, 10, 4096, true)
	require.ErrorIs(t, err, ErrStagedBudget)
	require.ErrorContains(t, err, "over the 4096 budget", "a refusal names its measured size")

	_, read := principalPolicySet(context["role"], nil)
	require.False(t, read, "a projected principal reads as unread, never as powerless")
}

// A partial run sees the same can_assume edges for its changed principals as
// the unstaged path, including account delegations re-resolved because a
// principal of the delegated account changed.
func TestStagedCanAssumePartialMatchesUnstaged(t *testing.T) {
	rows := iamEstate(60, 20)
	var changed []string
	for _, a := range rows {
		if a.Type == "iam_user" && strings.HasSuffix(a.ID, "u-0000") || a.Type == "iam_role" && strings.HasSuffix(a.ID, "r-0003") {
			changed = append(changed, a.ID)
		}
	}
	require.Len(t, changed, 2)
	expected := &fakeWriter{}
	_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, expected, []Rule{IAMCanAssume{}}).PartialCorrelate(context.Background(), changed)
	require.NoError(t, err)
	got := &fakeWriter{}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 7
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, got, []Rule{IAMCanAssume{}}).WithStagedViews(limits).PartialCorrelate(context.Background(), changed)
	require.NoError(t, err)
	require.NotEmpty(t, got.got)
	require.Equal(t, edgeSet(t, expected.got), edgeSet(t, got.got))
}

// A partial run of every rule over principals with identity policies, paged
// small, agrees with the unstaged full sweep (as TestStagedPartialAgreesWithFullSweep
// defines it), whether a rule read its principals whole or as frame heads only.
func TestStagedPartialProjectionAgreesWithUnstaged(t *testing.T) {
	rows := append(iamEstate(60, 20), stagedFixture()...)
	// No changed user: a role that names one keeps its stored can_assume edge
	// when only the user changed (canAssumeEdges), which a full sweep re-derives.
	var changed []string
	for _, a := range rows {
		switch {
		case a.Type == "iam_role" && (strings.HasSuffix(a.ID, "r-0000") || strings.HasSuffix(a.ID, "r-0004")),
			a.ID == "i-00000", a.ID == "vm-01":
			changed = append(changed, a.ID)
		}
	}
	require.Len(t, changed, 4)
	full := &fakeWriter{}
	_, err := NewService(fakeLoader{assets: rows}, full, freshRules()).Correlate(context.Background())
	require.NoError(t, err)
	want := edgeSet(t, full.got)
	got := &fakeWriter{}
	observer := &stagedCostObserver{}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 7
	_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, got, freshRules()).WithViewMetrics(observer).WithStagedViews(limits).PartialCorrelate(context.Background(), changed)
	require.NoError(t, err)
	have := edgeSet(t, got.got)
	require.NotEmpty(t, have)
	for key, props := range have {
		require.Equal(t, want[key], props, "partial edge %s differs from the full derivation", key)
	}
	for _, e := range full.got {
		if slices.Contains(changed, e.SrcID) || slices.Contains(changed, e.DstID) {
			key := e.SrcID + "|" + e.SrcType + "|" + e.EdgeType + "|" + e.DstID + "|" + e.DstType
			require.Contains(t, have, key, "partial run missed an edge of a changed asset")
		}
	}
	require.Len(t, observer.costs, 1)
	require.Positive(t, observer.costs[0].ReplayPolicyBytes)
	require.Less(t, observer.costs[0].ReplayPolicyBytes, observer.costs[0].ReplayBytes)
}

// The grant index is charged to the context budget: an estate whose grants
// alone exceed it fails the pass instead of dropping principals.
func TestStagedCanAssumeGrantIndexIsBudgeted(t *testing.T) {
	limits := DefaultStagedViewLimits()
	limits.ContextBytes = 2 << 10
	writer := &fakeWriter{}
	_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: iamEstate(1000, 400)}}, writer, []Rule{IAMCanAssume{}}).WithStagedViews(limits).Correlate(context.Background())
	require.ErrorIs(t, err, ErrStagedBudget)
	require.ErrorContains(t, err, "grant index")
	require.Empty(t, writer.got)
}

// policyEvaluatingRules are the rules whose evaluation reaches a principal's
// identity policies. Each must read principals as pages, never as a complete
// context, which drops those policies (staged_context.go).
var policyEvaluatingRules = map[string]bool{"IAMCanAssume": true, "IAMEffectivePermissions": true, "SecretAccess": true}

// identityPolicyReaders are the functions that read Metadata["policies"] for
// a principal's permissions.
var identityPolicyReaders = []string{"principalPolicySet"}

// policyKeyReadersExempt read Metadata["policies"] for something else.
var policyKeyReadersExempt = map[string]string{
	"trustPolicies":           "reads the trust entry, which a context keeps for a role without trust_policy",
	"projectsContextPolicies": "tests the key's presence to project it",
	"appendStagedSourceFrame": "stores the key apart, so a projected read never reads it",
	"decodeFrame":             "restores the key from a whole frame",
}

func TestPolicyEvaluatingRulesPagePrincipals(t *testing.T) {
	calls := packageCallGraph(t)
	var readers []string
	for name, body := range calls {
		if _, exempt := policyKeyReadersExempt[name]; body.readsPolicies && !exempt {
			readers = append(readers, name)
		}
	}
	require.ElementsMatch(t, identityPolicyReaders, readers, "a new reader of identity policies must be added here, and the rules reaching it to policyEvaluatingRules")

	reaching := map[string]bool{}
	for _, rule := range allRules {
		name := reflect.Indirect(reflect.ValueOf(rule)).Type().Name()
		seen := map[string]bool{}
		var walk func(string)
		walk = func(fn string) {
			if seen[fn] {
				return
			}
			seen[fn] = true
			if slices.Contains(identityPolicyReaders, fn) {
				reaching[name] = true
			}
			for callee := range calls[fn].calls {
				walk(callee)
			}
		}
		for _, method := range []string{"Edges", "Correlate", "Annotations", "Withdrawals", "Demotions"} {
			walk(name + "." + method)
		}
	}
	require.Equal(t, policyEvaluatingRules, reaching)
	for _, rule := range allRules {
		name := reflect.Indirect(reflect.ValueOf(rule)).Type().Name()
		require.Equal(t, policyEvaluatingRules[name], evaluatesIdentityPolicies(rule), "%s: evaluatesIdentityPolicies disagrees with the source", name)
	}

	for _, rule := range allRules {
		name := reflect.Indirect(reflect.ValueOf(rule)).Type().Name()
		if !policyEvaluatingRules[name] {
			continue
		}
		if _, ok := rule.(IAMCanAssume); ok {
			continue // runStagedCanAssume pages the principals itself.
		}
		_, contextTypes, _ := stagedRuleInput(rule)
		require.NotNil(t, contextTypes, "%s would hold its principals as a complete context", name)
		require.NotContains(t, contextTypes, "iam_role", name)
		require.NotContains(t, contextTypes, "iam_user", name)
	}
}

type callGraphNode struct {
	calls         map[string]bool
	readsPolicies bool
}

// packageCallGraph maps each function ("name", or "Type.name" for a method) of
// the package to the functions it names. A call through the receiver resolves
// to the receiver's type; any other selector to every method of that name,
// which over-approximates.
func packageCallGraph(t *testing.T) map[string]callGraphNode {
	t.Helper()
	files := parsePackage(t)
	methods := map[string][]string{}
	funcs := map[string]bool{}
	var decls []*ast.FuncDecl
	key := func(fn *ast.FuncDecl) (string, string) {
		if fn.Recv == nil || len(fn.Recv.List) != 1 {
			return fn.Name.Name, ""
		}
		recv := fn.Recv.List[0]
		typ := recv.Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		id, _ := typ.(*ast.Ident)
		var recvName string
		if len(recv.Names) == 1 {
			recvName = recv.Names[0].Name
		}
		return id.Name + "." + fn.Name.Name, recvName
	}
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			decls = append(decls, fn)
			k, _ := key(fn)
			if fn.Recv == nil {
				funcs[k] = true
			} else {
				methods[fn.Name.Name] = append(methods[fn.Name.Name], k)
			}
		}
	}
	out := map[string]callGraphNode{}
	for _, fn := range decls {
		k, recvName := key(fn)
		node := callGraphNode{calls: map[string]bool{}}
		typeName, _, _ := strings.Cut(k, ".")
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && recvName != "" && x.Name == recvName {
					node.calls[typeName+"."+n.Sel.Name] = true
					return false
				}
				x := n.X
				if paren, ok := x.(*ast.ParenExpr); ok {
					x = paren.X
				}
				if lit, ok := x.(*ast.CompositeLit); ok {
					if typ, ok := lit.Type.(*ast.Ident); ok {
						node.calls[typ.Name+"."+n.Sel.Name] = true
						return true
					}
				}
				for _, m := range methods[n.Sel.Name] {
					node.calls[m] = true
				}
			case *ast.Ident:
				if funcs[n.Name] {
					node.calls[n.Name] = true
				}
			case *ast.IndexExpr:
				if lit, ok := n.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING && (lit.Value == `"policies"` || lit.Value == `"group_policies"`) {
					if sel, ok := n.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Metadata" {
						node.readsPolicies = true
					}
				}
			}
			return true
		})
		out[k] = node
	}
	return out
}
