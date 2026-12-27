package mcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/compliance"
)

// maxRequirementsPage bounds limit on the framework form of get_compliance:
// the REST read's bound, since both page with compliance.PageRequirements.
const maxRequirementsPage = compliance.MaxRequirementsPage

// complianceNarrow is get_compliance's truncation advice: the framework form
// pages its requirements and the control form a check's resources; the other
// forms are summaries that do not page.
func complianceNarrow(args map[string]any) string {
	if id, _ := args["framework"].(string); id != "" {
		return "page the requirements with a smaller limit and cursor (next_cursor of the previous page) until next_cursor is absent"
	}
	if control, _ := args["control"].(string); control != "" {
		return "page the check's resources with a smaller limit and cursor (next_cursor of the previous page) until next_cursor is absent"
	}
	return "this form does not page; framework=<id> with limit and cursor pages one framework's requirements, and control=<id> with check_id pages one failing check's resources"
}

// compliancePages names the list a get_compliance call pages: a framework's
// requirements or a failing check's resources (items). The summaries do not
// page.
func compliancePages(args map[string]any) string {
	if id, _ := args["framework"].(string); id != "" {
		return "requirements"
	}
	if control, _ := args["control"].(string); control != "" {
		return "items"
	}
	return ""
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
		pagesFor:    compliancePages,
		narrow:      complianceNarrow,
		Description: "Current CIS control coverage, with a passing/total rollup of the controls by the framework tag each carries (frameworks) and each cloud's evidence health (clouds); " +
			"the rollup's tags are CIS and SOC2, plus PCI-DSS and HIPAA only where the deployment's COMPLIANCE_FRAMEWORKS enables them; they group controls and have no requirement view, so they are not framework ids. " +
			"a control whose cloud evidence is stale never passes: with no failing finding it reads partial or not_assessed and names the cloud in stale_clouds, and one failing on a live finding reads failing; each cloud names the connectors that make it stale in stale_connectors. " +
			"Only live evidence fails a control: declared_checks are checks with an open IaC finding (declared in code, no live evidence), " +
			"never a failure, and a cloud with no connector or inventory stays out of scope whatever code declares: a control whose every check reads such a cloud reads out_of_scope (counted in out_of_scope, never passing or not_assessed). " +
			"A failing control lists failing_checks (check_id, title, catalog_severity: the check's default severity from the catalog, never how its findings were graded (severity is the same value under its old name, deprecated and removed after one release); graded: the findings' distribution by graded severity (by_severity), by score band (by_score_band, with unscored for findings not scored yet) and their max_severity, null when not measured; remediation, resources: distinct live resources, null when its findings name none) and failing_resources (null when any failing check's count is unknown). Rank and report a failing check by graded, not catalog_severity. " +
			"A control that is not_assessed or partial lists unassessed_checks: per check, reason (no_assets, missing_evidence with the evidence_keys a live asset lacks, how many assets lack them and asset_ids naming up to 10, stale_cloud, unknown_check, unread_regions when every asset the check grades sits in a region its connector leaves out, with those regions and the assets and asset_ids), cloud and resource_type; answer why a control is not assessed from these reasons, not from the cloud being stale: stale_cloud is the only reason that is staleness. An asset row its connector's latest successful sync did not see (a deleted resource) is not inventory and never makes a check unassessed; a stale cloud's stale_connectors carry the connector's sync note (what it could not read, e.g. a region or a missing permission), and latest_sync_failed with last_attempt_at when its latest sync failed: then note is that error, and last_success_at an older sync, never the latest. " +
			"control=<id> with check_id=<one of its failing_checks> returns that check's failing resources, most urgent first (score order), limit (1-100, default 25) from cursor: per resource finding_id, severity, score, score_band, must_fix_class and reason, resource name, type, account_id, region, environment, owner_team, owner_source and owner_confidence, evidence (the finding's facts and the inventory values the check judged), description, remediation, fix_target and fix_in_code, and intended (an exception, or null). " +
			"exceptions are (check_id, resource_id) pairs a signed-in admin marked intentionally out of what that check requires for the control, with a reason and expiry: until it expires that check does not fail the control on that resource, while the same resource failing another check still does; intended_resources and each failing check's intended count them, and resources leaves them out; who made one is not shown here, and this tool cannot create or change one. " +
			"framework=<id> (an id from list_frameworks, such as nist-800-53-r5: the requirement-level catalogues, a namespace apart from the rollup's tags) returns that framework's requirement-level status (each requirement's state, failing, declared and " +
			"unevaluated checks, gaps, and the evidence age per cloud), every requirement unless paged: limit (1-" + strconv.Itoa(maxRequirementsPage) +
			") requirements from cursor (next_cursor of the previous page, present while more remain), in the framework's order or, with order=failing_first, failing then unknown, passing and manual; the counts are always the whole framework's. " +
			"list_frameworks=true lists every requirement-level framework with " +
			"its requirement counts (total, passing, failing, unknown, manual). unknown means the evidence is incomplete, never passing. " +
			"Computed over the whole estate, so a credential limited to some accounts cannot call it.",
		InputSchema: objSchema(map[string]any{
			"framework":       strProp("framework id from list_frameworks; returns that framework's requirements"),
			"list_frameworks": map[string]any{"type": "boolean", "description": "list every framework with its requirement counts"},
			"control":         strProp("control id from controls; with check_id, returns that failing check's resources"),
			"check_id":        strProp("with control: one of the control's failing_checks"),
			"limit":           intProp(fmt.Sprintf("with framework: requirements per page (1-%d; default every remaining one); with control: resources per page (1-%d; default %d)", maxRequirementsPage, compliance.MaxResourcesPage, compliance.DefaultResourcesPage)),
			"cursor":          strProp("with framework or control: next_cursor of the previous page"),
			"order":           strProp("with framework: failing_first lists failing requirements first; absent keeps the framework's order"),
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
			order, err := optionalString(args, "order")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			if order != "" && id == "" {
				return nil, fmt.Errorf("get_compliance: %w: order sorts a framework's requirements; pass framework", errInvalidParams)
			}
			control, err := optionalString(args, "control")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			check, err := optionalString(args, "check_id")
			if err != nil {
				return nil, fmt.Errorf("get_compliance: %w", err)
			}
			if control != "" || check != "" {
				return controlResources(ctx, comp, args, control, check, cursor, limit)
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
					return nil, unknownFramework(ctx, comp, id)
				}
				if err != nil {
					return nil, fmt.Errorf("get_compliance: %w", err)
				}
				page, err := compliance.PageRequirements(compliance.NewFrameworkResponse(fs), order, cursor, limit)
				if errors.Is(err, compliance.ErrInvalidPage) {
					return nil, fmt.Errorf("get_compliance: %w: %w", errInvalidParams, err)
				}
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
			return compliance.NewCoverageResponse(cov, false), nil
		},
	})
}

// rollupFrameworks are the framework tags the default answer's frameworks
// rollup groups controls by. They name no requirement-level catalogue.
var rollupFrameworks = []string{compliance.FrameworkCIS, compliance.FrameworkSOC2, compliance.FrameworkPCIDSS, compliance.FrameworkHIPAA}

// unknownFramework is the framework form's refusal of an id: it names the
// ids framework= takes, and says so when the id is one of the rollup's
// control tags, which share the word "framework" but not the namespace.
func unknownFramework(ctx context.Context, comp ComplianceComputer, id string) error {
	msg := fmt.Sprintf("no requirement-level compliance framework %q", id)
	for _, tag := range rollupFrameworks {
		if strings.EqualFold(tag, id) {
			msg += fmt.Sprintf("; %s is a control tag of the default answer's frameworks rollup (controls[].frameworks), which has no requirement view: read its controls from the default answer", tag)
			break
		}
	}
	if fws, err := comp.Frameworks(ctx); err == nil {
		ids := make([]string, len(fws))
		for i, f := range fws {
			ids[i] = f.ID
		}
		msg += "; framework ids (list_frameworks): " + strings.Join(ids, ", ")
	} else {
		msg += "; list_frameworks=true names the framework ids"
	}
	return fmt.Errorf("%w: %s", errInvalidParams, msg)
}

// controlResources is get_compliance's control form: one page of a failing
// check's resources, in the shape of GET /api/compliance/controls/{id}/resources.
func controlResources(ctx context.Context, comp ComplianceComputer, args map[string]any, control, check, cursor string, limit int) (any, error) {
	switch {
	case control == "" || check == "":
		return nil, fmt.Errorf("get_compliance: %w: control and check_id go together", errInvalidParams)
	case args["framework"] != nil || args["list_frameworks"] != nil:
		return nil, fmt.Errorf("get_compliance: %w: pass control or framework or list_frameworks, not more than one", errInvalidParams)
	case args["limit"] != nil && (limit < 1 || limit > compliance.MaxResourcesPage):
		return nil, fmt.Errorf("get_compliance: %w: limit must be 1-%d", errInvalidParams, compliance.MaxResourcesPage)
	}
	page, err := comp.ControlResources(ctx, control, check, cursor, limit)
	switch {
	case errors.Is(err, compliance.ErrUnknownControl):
		return nil, errNotFound("compliance control", control)
	case errors.Is(err, compliance.ErrCheckNotInControl), errors.Is(err, compliance.ErrInvalidPage):
		return nil, fmt.Errorf("get_compliance: %w: %w", errInvalidParams, err)
	case err != nil:
		return nil, fmt.Errorf("get_compliance: %w", err)
	}
	return compliance.NewResourcePageResponse(page, false), nil
}
