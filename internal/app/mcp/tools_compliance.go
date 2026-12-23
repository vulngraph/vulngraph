package mcp

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/compliance"
)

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
		Name: "get_compliance",
		Description: "Current CIS control coverage, with a per-framework passing/total rollup and each cloud's evidence health (clouds); " +
			"a control whose cloud evidence is stale reads not_assessed, never passing, and names the cloud in stale_clouds. " +
			"framework=<id> returns that framework's requirement-level status (each requirement's state, failing and " +
			"unevaluated checks, gaps, and the evidence age per cloud); list_frameworks=true lists every framework with " +
			"its requirement counts (total, passing, failing, unknown, manual). unknown means the evidence is incomplete, never passing. " +
			"Computed over the whole estate, so a credential limited to some accounts cannot call it.",
		InputSchema: objSchema(map[string]any{
			"framework":       strProp("framework id from list_frameworks; returns that framework's requirements"),
			"list_frameworks": map[string]any{"type": "boolean", "description": "list every framework with its requirement counts"},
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
			switch {
			case id != "" && list:
				return nil, fmt.Errorf("get_compliance: %w: pass framework or list_frameworks, not both", errInvalidParams)
			case id != "":
				fs, err := comp.Framework(ctx, id)
				if errors.Is(err, compliance.ErrFrameworkNotFound) {
					return nil, errNotFound("compliance framework", id)
				}
				if err != nil {
					return nil, fmt.Errorf("get_compliance: %w", err)
				}
				return compliance.NewFrameworkResponse(fs), nil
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
