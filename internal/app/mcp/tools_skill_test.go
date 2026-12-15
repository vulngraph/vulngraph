package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/skill"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

// stubSkillRepo serves a fixed set of estate skills to a real skill.Service.
type stubSkillRepo struct {
	rows []skill.Record
	err  error
}

func (s stubSkillRepo) Latest(context.Context) ([]skill.Record, error) { return s.rows, s.err }
func (s stubSkillRepo) Get(_ context.Context, name string) (skill.Record, error) {
	for _, r := range s.rows {
		if r.Name == name {
			return r, nil
		}
	}
	return skill.Record{}, skill.ErrNotFound
}
func (stubSkillRepo) Versions(context.Context, string) ([]skill.Record, error) { return nil, nil }
func (stubSkillRepo) Insert(context.Context, skill.Record) (skill.Record, error) {
	return skill.Record{}, errors.New("not used")
}
func (stubSkillRepo) SetFlags(context.Context, string, *bool, *bool) (skill.Record, error) {
	return skill.Record{}, errors.New("not used")
}
func (stubSkillRepo) Delete(context.Context, string) error { return errors.New("not used") }

func skillRecord(name string, enabled bool, appliesTo string) skill.Record {
	content := "---\nname: " + name + "\ndescription: Procedure " + name + ".\nversion: 1.0.0\n" + appliesTo +
		"requires_tools: [get_asset_context, execute_action]\n---\nStep one of " + name + ".\n"
	return skill.Record{Name: name, Revision: 1, Version: "1.0.0", Digest: skill.Digest(content), Content: content, Enabled: enabled}
}

func skillHandler(t *testing.T, repo stubSkillRepo) *Handler {
	t.Helper()
	builtins, err := skill.Builtins()
	require.NoError(t, err)
	return newHandler().WithSkills(skill.NewService(repo, builtins))
}

func callTool(t *testing.T, ctx context.Context, h *Handler, name string, args map[string]any) rpcResponse {
	t.Helper()
	return rpcCtx(t, ctx, h, toolCall(t, name, args))
}

// decodeFenced reads the JSON payload of a fenced tool result.
func decodeFenced(t *testing.T, resp rpcResponse) map[string]any {
	t.Helper()
	require.Nil(t, resp.Error)
	text := resultText(t, resp)
	require.True(t, strings.HasPrefix(text, promptfence.Open) && strings.HasSuffix(text, promptfence.Close), "the result is fenced")
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(text, promptfence.Open), promptfence.Close)), &out))
	return out
}

func skillNames(t *testing.T, out map[string]any) []string {
	t.Helper()
	var names []string
	for _, s := range out["skills"].([]any) {
		names = append(names, s.(map[string]any)["name"].(string))
	}
	return names
}

// A skill is guidance, so every tool it names must be one this server serves:
// a built-in that sends an agent to a tool that does not exist is a bug in the release.
func TestBuiltinSkillsRequireOnlyRegisteredTools(t *testing.T) {
	registered := map[string]bool{}
	for _, n := range registeredToolNames(t) {
		registered[n] = true
	}
	builtins, err := skill.Builtins()
	require.NoError(t, err)
	require.NotEmpty(t, builtins)
	for _, b := range builtins {
		require.NotEmpty(t, b.RequiresTools, "%s lists the tools it uses", b.Name)
		for _, tl := range b.RequiresTools {
			assert.True(t, registered[tl], "built-in skill %s requires %s, which no MCP tool registers", b.Name, tl)
		}
		// A tool the body names in backticks must be in requires_tools.
		for n := range registered {
			if strings.Contains(b.Body, "`"+n+"`") {
				assert.Contains(t, b.RequiresTools, n, "built-in skill %s uses %s in its body but does not list it in requires_tools", b.Name, n)
			}
		}
	}
}

func TestListSkills_ListsOnlyEnabledSkills(t *testing.T) {
	h := skillHandler(t, stubSkillRepo{rows: []skill.Record{
		skillRecord("on-skill", true, ""), skillRecord("off-skill", false, ""),
	}})
	out := decodeFenced(t, callTool(t, viewerCtx(), h, toolListSkills, nil))
	require.Equal(t, []string{"find-fix-location", "on-skill"}, skillNames(t, out))
	require.EqualValues(t, 2, out["count"])

	first := out["skills"].([]any)[0].(map[string]any)
	for _, k := range []string{"name", "description", "source", "version", "digest", "required", "applies_to", "requires_tools", "usable"} {
		require.Contains(t, first, k)
	}
	require.NotContains(t, first, "body", "the index carries no body")
	require.Equal(t, "builtin", first["source"])
}

func TestListSkills_SaysWhenARequiredToolIsNotAvailable(t *testing.T) {
	h := skillHandler(t, stubSkillRepo{rows: []skill.Record{skillRecord("needs-exec", true, "")}})
	ctx := limitedCtx(auth.CredentialLimits{Tools: []string{toolListSkills, "get_asset_context"}})
	out := decodeFenced(t, callTool(t, ctx, h, toolListSkills, nil))
	for _, s := range out["skills"].([]any) {
		m := s.(map[string]any)
		if m["name"] == "needs-exec" {
			require.Equal(t, false, m["usable"])
			require.Equal(t, []any{"execute_action"}, m["missing_tools"])
		}
	}
}

func TestGetSkill_ReturnsTheBodyInsideTheFence(t *testing.T) {
	rec := skillRecord("on-skill", true, "")
	h := skillHandler(t, stubSkillRepo{rows: []skill.Record{rec}})
	out := decodeFenced(t, callTool(t, viewerCtx(), h, toolGetSkill, map[string]any{"name": "on-skill"}))
	require.Equal(t, "on-skill", out["name"])
	require.Equal(t, rec.Digest, out["digest"])
	require.Contains(t, out["body"], "Step one of on-skill.")

	pinned := decodeFenced(t, callTool(t, viewerCtx(), h, toolGetSkill, map[string]any{"name": "on-skill", "digest": rec.Digest}))
	require.Equal(t, rec.Digest, pinned["digest"])

	resp := callTool(t, viewerCtx(), h, toolGetSkill, map[string]any{"name": "on-skill", "digest": strings.Repeat("0", 64)})
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code, "a skill that changed since it was reviewed is refused")
}

// An unknown skill, a disabled one and one the credential may not load are
// one error, so a credential cannot probe for what exists.
func TestGetSkill_UnknownDisabledAndForbiddenAreTheSameError(t *testing.T) {
	h := skillHandler(t, stubSkillRepo{rows: []skill.Record{
		skillRecord("allowed", true, ""), skillRecord("secret", true, ""), skillRecord("off", false, ""),
	}})
	ctx := limitedCtx(auth.CredentialLimits{Skills: []string{"allowed", "off", "ghost"}})

	ok := callTool(t, ctx, h, toolGetSkill, map[string]any{"name": "allowed"})
	require.Nil(t, ok.Error)

	var msgs []string
	for _, name := range []string{"secret", "off", "ghost", "missing"} {
		resp := callTool(t, ctx, h, toolGetSkill, map[string]any{"name": name})
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeInvalidParams, resp.Error.Code, name)
		msgs = append(msgs, strings.ReplaceAll(resp.Error.Message, name, "NAME"))
	}
	for _, m := range msgs[1:] {
		require.Equal(t, msgs[0], m)
	}
}

func TestSkillAllowlist_NarrowsTheIndexAndTheCallerCannotWidenIt(t *testing.T) {
	h := skillHandler(t, stubSkillRepo{rows: []skill.Record{skillRecord("a-skill", true, ""), skillRecord("b-skill", true, "")}})

	all := decodeFenced(t, callTool(t, limitedCtx(auth.CredentialLimits{Tools: []string{toolListSkills}}), h, toolListSkills, nil))
	require.Equal(t, []string{"a-skill", "b-skill", "find-fix-location"}, skillNames(t, all), "a nil skill allowlist is every enabled skill")

	one := decodeFenced(t, callTool(t, limitedCtx(auth.CredentialLimits{Skills: []string{"b-skill"}}), h, toolListSkills, nil))
	require.Equal(t, []string{"b-skill"}, skillNames(t, one))

	none := decodeFenced(t, callTool(t, limitedCtx(auth.CredentialLimits{Skills: []string{"never-installed"}}), h, toolListSkills, nil))
	require.Empty(t, skillNames(t, none))
}

// Skills hold no estate data, so an account-limited credential may use them.
func TestSkillTools_AreAvailableToAnAccountLimitedCredential(t *testing.T) {
	h := skillHandler(t, stubSkillRepo{rows: []skill.Record{skillRecord("a-skill", true, ""), skillRecord("b-skill", true, "")}})
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}, Skills: []string{"a-skill"}})

	assert.Contains(t, listedTools(t, ctx, h), toolGetSkill)
	assert.Contains(t, listedTools(t, ctx, h), toolListSkills)
	out := decodeFenced(t, callTool(t, ctx, h, toolListSkills, nil))
	require.Equal(t, []string{"a-skill"}, skillNames(t, out))
	require.Nil(t, callTool(t, ctx, h, toolGetSkill, map[string]any{"name": "a-skill"}).Error)
	require.NotNil(t, callTool(t, ctx, h, toolGetSkill, map[string]any{"name": "b-skill"}).Error)

	open := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	require.Nil(t, callTool(t, open, h, toolGetSkill, map[string]any{"name": "b-skill"}).Error, "no skill allowlist: every enabled skill")
}

func investigationHandler(t *testing.T, repo stubSkillRepo) *Handler {
	t.Helper()
	a := asset.Asset{ID: "bucket-1", Name: "logs", Type: "s3_bucket"}
	findings := &filterAwareFindings{byKey: map[string][]finding.Finding{
		"bucket-1|": {{ID: "f1", CheckID: "s3-public-read", Source: "cspm", ResourceID: "bucket-1"}},
	}}
	return skillHandler(t, repo).WithResourceResolver(fakeResolver{a: a, id: "bucket-1"}, assetctx.NewService(fixedAsset{a: a}, findings))
}

func investigateHints(t *testing.T, ctx context.Context, h *Handler) map[string]any {
	t.Helper()
	return decodeFenced(t, callTool(t, ctx, h, "investigate_resource", map[string]any{"identifier": "bucket-1"}))
}

func TestInvestigateResource_HintsMatchingSkillNamesOnly(t *testing.T) {
	h := investigationHandler(t, stubSkillRepo{rows: []skill.Record{
		skillRecord("bucket-skill", true, "applies_to:\n  asset_types: [s3_bucket]\n"),
		skillRecord("check-skill", true, "applies_to:\n  check_ids: [\"s3-public-*\"]\n"),
		skillRecord("vm-skill", true, "applies_to:\n  asset_types: [ec2_instance]\n"),
		skillRecord("off-skill", false, "applies_to:\n  asset_types: [s3_bucket]\n"),
	}})
	out := investigateHints(t, viewerCtx(), h)
	require.Equal(t, []any{"bucket-skill", "check-skill", "find-fix-location"}, out["skills"], "names only: specific before general, none disabled or elsewhere")
	require.NotContains(t, out, "skills_known")

	allowed := investigateHints(t, limitedCtx(auth.CredentialLimits{Skills: []string{"check-skill"}}), h)
	require.Equal(t, []any{"check-skill"}, allowed["skills"], "the allowlist narrows the hint")
}

func TestInvestigateResource_HintsAreBoundedToFive(t *testing.T) {
	var rows []skill.Record
	for i := range 8 {
		rows = append(rows, skillRecord(fmt.Sprintf("s%d-skill", i), true, "applies_to:\n  asset_types: [s3_bucket]\n"))
	}
	out := investigateHints(t, viewerCtx(), investigationHandler(t, stubSkillRepo{rows: rows}))
	require.Len(t, out["skills"], skill.MaxHints)
}

func TestInvestigateResource_NoHintWithoutGetSkill(t *testing.T) {
	h := investigationHandler(t, stubSkillRepo{})
	out := investigateHints(t, limitedCtx(auth.CredentialLimits{Tools: []string{"investigate_resource"}}), h)
	require.NotContains(t, out, "skills", "a credential that cannot call get_skill is not pointed at it")
	require.NotContains(t, out, "skills_known")
}

func TestInvestigateResource_UnreadableSkillsAreNotNoSkills(t *testing.T) {
	h := investigationHandler(t, stubSkillRepo{err: errors.New("postgres down")})
	out := investigateHints(t, viewerCtx(), h)
	require.NotContains(t, out, "skills")
	require.Equal(t, false, out["skills_known"], "a failed read says so, it does not read as 'no skill applies'")
}

func TestInvestigateResource_WithoutSkillsWiredIsUnchanged(t *testing.T) {
	a := asset.Asset{ID: "bucket-1", Type: "s3_bucket"}
	h := investigateHandler(fakeResolver{a: a, id: "bucket-1"}, fixedAsset{a: a}, &filterAwareFindings{})
	out := decodeFenced(t, callTool(t, viewerCtx(), h, "investigate_resource", map[string]any{"identifier": "bucket-1"}))
	require.NotContains(t, out, "skills")
	require.NotContains(t, out, "skills_known")
}

func TestGetFindingContext_HintsByCheckAndResourceType(t *testing.T) {
	f := finding.Finding{ID: "f1", CheckID: "s3-public-read", ResourceType: "s3_bucket"}
	builtins, err := skill.Builtins()
	require.NoError(t, err)
	repo := stubSkillRepo{rows: []skill.Record{
		skillRecord("check-skill", true, "applies_to:\n  check_ids: [\"s3-public-*\"]\n"),
		skillRecord("type-skill", true, "applies_to:\n  asset_types: [s3_bucket]\n"),
		skillRecord("vm-skill", true, "applies_to:\n  asset_types: [ec2_instance]\n"),
	}}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{f: f}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithSkills(skill.NewService(repo, builtins))
	out := decodeFenced(t, callTool(t, viewerCtx(), h, "get_finding_context", map[string]any{"finding_id": "f1"}))
	require.Equal(t, []any{"check-skill", "type-skill", "find-fix-location"}, out["skills"])
	require.Contains(t, out, "Finding", "the rest of the context is unchanged")

	plain := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{f: f}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	out = decodeFenced(t, callTool(t, viewerCtx(), plain, "get_finding_context", map[string]any{"finding_id": "f1"}))
	require.NotContains(t, out, "skills")
}

func TestServerInstructionsExplainSkills(t *testing.T) {
	for _, want := range []string{toolListSkills, toolGetSkill, "never grants permission", "person's approval"} {
		require.Contains(t, serverInstructions, want)
	}
	h := skillHandler(t, stubSkillRepo{})
	require.Contains(t, h.tools[toolGetSkill].Description, "grants no permission")
	require.Contains(t, h.tools[toolGetSkill].Description, "same error")
}

var _ = alertctx.ErrUnresolved
