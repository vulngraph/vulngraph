package mcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/compliance"
)

// maxRequirementsPage bounds limit on the framework form of get_compliance.
const maxRequirementsPage = 500

// frameworkPage is one framework's response with one page of its
// requirements. The counts (total, passing, ...) are the whole framework's;
// next_cursor, present when requirements remain, is the cursor for the next
// page.
type frameworkPage struct {
	compliance.FrameworkResponse
	NextCursor string `json:"next_cursor,omitempty"`
}

// pageRequirements keeps the requirements from cursor (an offset this tool
// issued for this framework, "" for the start), at most limit of them (0 for
// every remaining one), in the framework's own order.
func pageRequirements(resp compliance.FrameworkResponse, cursor string, limit int) (frameworkPage, error) {
	start := 0
	if cursor != "" {
		n, ok := requirementsOffset(cursor, resp.ID)
		if !ok || n > len(resp.Requirements) {
			return frameworkPage{}, fmt.Errorf("%w: invalid cursor (pass the next_cursor of a page of this framework)", errInvalidParams)
		}
		start = n
	}
	end := len(resp.Requirements)
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	page := frameworkPage{FrameworkResponse: resp}
	page.Requirements = resp.Requirements[start:end]
	if end < len(resp.Requirements) {
		page.NextCursor = requirementsCursor(resp.ID, end)
	}
	return page, nil
}

// requirementsCursor is "<framework>:<offset>": bound to its framework, so a
// cursor from one framework's pages cannot silently skip into another's.
func requirementsCursor(framework string, offset int) string {
	return framework + ":" + strconv.Itoa(offset)
}

// requirementsOffset reads a cursor requirementsCursor issued for framework;
// false for any other cursor, including one issued for another framework.
func requirementsOffset(cursor, framework string) (int, bool) {
	i := strings.LastIndexByte(cursor, ':')
	if i < 0 || cursor[:i] != framework {
		return 0, false
	}
	n, err := strconv.Atoi(cursor[i+1:])
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// complianceNarrow is get_compliance's truncation advice: the framework form
// pages its requirements; the other forms are summaries that do not page.
func complianceNarrow(args map[string]any) string {
	if id, _ := args["framework"].(string); id != "" {
		return "page the requirements with a smaller limit and cursor (next_cursor of the previous page) until next_cursor is absent"
	}
	return "this form does not page; framework=<id> with limit and cursor pages one framework's requirements"
}

// optionalString reads an optional string argument: "" when absent, an
// invalid-params error when present but not a string.
func optionalString(args map[string]any, key string) (string, error) {
	switch v := args[key].(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	}
	return "", fmt.Errorf("%w: %s must be a string", errInvalidParams, key)
}

// optionalBool reads an optional boolean argument: false when absent, an
// invalid-params error when present but not a boolean.
func optionalBool(args map[string]any, key string) (bool, error) {
	switch v := args[key].(type) {
	case nil:
		return false, nil
	case bool:
		return v, nil
	}
	return false, fmt.Errorf("%w: %s must be a boolean", errInvalidParams, key)
}

// registerCompliance registers get_compliance. With no argument it answers as it always
// did, in the shape of GET /api/compliance (the same keys, with an empty list
// where there used to be null); framework and list_frameworks return the shapes
// of GET /api/compliance/frameworks/{id} and /frameworks.
func (h *Handler) registerCompliance(comp ComplianceComputer) {
	h.register(tool{
		Name:        "get_compliance",
		Annotations: annRead,
		pages:       "requirements",
		// Only the framework form pages; the summaries take no cursor or limit.
		pagedWhen: func(args map[string]any) bool { id, _ := args["framework"].(string); return id != "" },
		narrow:    complianceNarrow,
		Description: "Current CIS control coverage, with a per-framework passing/total rollup and each cloud's evidence health (clouds); " +
			"frameworks are CIS and SOC2, plus PCI-DSS and HIPAA only where the deployment's COMPLIANCE_FRAMEWORKS enables them; " +
			"a control whose cloud evidence is stale never passes: with no failing finding it reads partial or not_assessed and names the cloud in stale_clouds, and one failing on a live finding reads failing; each cloud names the connectors that make it stale in stale_connectors. " +
			"Only live evidence fails a control: declared_checks are checks with an open IaC finding (declared in code, no live evidence), " +
			"never a failure, and a cloud with no connector or inventory stays out of scope whatever code declares: a control whose every check reads such a cloud reads out_of_scope (counted in out_of_scope, never passing or not_assessed). " +
			"A failing control lists failing_checks (check_id, title, severity, remediation, resources: distinct live resources, null when its findings name none, and up to 50 resource_ids) and failing_resources (null when any failing check's count is unknown). " +
			"exceptions are resources a signed-in admin marked intentionally out of the control's requirement, with a reason and expiry: until it expires the control does not fail on that resource (intended_resources counts them); this tool cannot create or change one. " +
			"framework=<id> returns that framework's requirement-level status (each requirement's state, failing, declared and " +
			"unevaluated checks, gaps, and the evidence age per cloud), every requirement unless paged: limit (1-" + strconv.Itoa(maxRequirementsPage) +
			") requirements from cursor (next_cursor of the previous page, present while more remain); the counts are always the whole framework's. " +
			"list_frameworks=true lists every framework with " +
			"its requirement counts (total, passing, failing, unknown, manual). unknown means the evidence is incomplete, never passing. " +
			"Computed over the whole estate, so a credential limited to some accounts cannot call it.",
		InputSchema: objSchema(map[string]any{
			"framework":       strProp("framework id from list_frameworks; returns that framework's requirements"),
			"list_frameworks": map[string]any{"type": "boolean", "description": "list every framework with its requirement counts"},
			"limit":           intProp(fmt.Sprintf("with framework: requirements per page (1-%d; default every remaining one)", maxRequirementsPage)),
			"cursor":          strProp("with framework: next_cursor of the previous page"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			id, err := optionalString(args, "framework")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			list, err := optionalBool(args, "list_frameworks")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			limit, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			cursor, err := optionalString(args, "cursor")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			switch {
			case id != "" && list:
				return nil, fmt.Errorf("get_compliance: %w: pass framework or list_frameworks, not both", errInvalidParams)
			case id == "" && (args["limit"] != nil || cursor != ""):
				return nil, fmt.Errorf("get_compliance: %w: limit and cursor page a framework's requirements; pass framework", errInvalidParams)
			case args["limit"] != nil && (limit < 1 || limit > maxRequirementsPage):
				return nil, fmt.Errorf("get_compliance: %w: limit must be 1-%d", errInvalidParams, maxRequirementsPage)
			case id != "":
				fs, err := comp.Framework(ctx, id)
				if errors.Is(err, compliance.ErrFrameworkNotFound) {
					return nil, errNotFound("compliance framework", id)
				}
				if err != nil {
					return nil, fmt.Errorf("get_compliance: %w", err)
				}
				page, err := pageRequirements(compliance.NewFrameworkResponse(fs), cursor, limit)
				if err != nil {
					return nil, fmt.Errorf("get_compliance: %w", err)
				}
				return page, nil
			case list:
				fws, err := comp.Frameworks(ctx)
				if err != nil {
					return nil, fmt.Errorf("get_compliance: %w", err)
				}
				return compliance.NewFrameworkListResponse(fws), nil
			}
			cov, err := comp.Compute(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			return compliance.NewCoverageResponse(cov), nil
		},
	})
}
