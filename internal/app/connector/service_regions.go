package connector

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ConfigKeyExcludedRegions is an AWS connector's optional list (csv) of
// regions an admin dropped from its collection on purpose. The collector does
// not read them, and the connector and Posture name them as a coverage gap.
const ConfigKeyExcludedRegions = "excluded_regions"

// awsRegionPattern is the shape of an AWS region name: us-east-1,
// us-gov-west-1, cn-north-1, eusc-de-east-1.
var awsRegionPattern = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]{1,2}$`)

// ExcludedRegionList is the regions cfg excludes, trimmed, deduplicated and
// sorted.
func ExcludedRegionList(cfg map[string]string) []string {
	out := splitList(cfg[ConfigKeyExcludedRegions])
	slices.Sort(out)
	return slices.Compact(out)
}

// validateExcludedRegions refuses an excluded_regions value that names
// something other than AWS regions, on a connector that is not AWS, or that
// excludes every region an explicit regions list names, which would leave the
// connector nothing to read.
func validateExcludedRegions(typ Type, cfg map[string]string) error {
	if strings.TrimSpace(cfg[ConfigKeyExcludedRegions]) == "" {
		return nil
	}
	if typ != TypeAWS {
		return fmt.Errorf("%w: %s applies only to aws connectors", ErrInvalidConfig, ConfigKeyExcludedRegions)
	}
	excluded := ExcludedRegionList(cfg)
	for _, r := range excluded {
		if !awsRegionPattern.MatchString(r) {
			return fmt.Errorf("%w: %s: %q is not an AWS region name", ErrInvalidConfig, ConfigKeyExcludedRegions, r)
		}
	}
	if listed := splitList(cfg[OrgKeyRegions]); len(listed) > 0 && !slices.ContainsFunc(listed, func(r string) bool {
		return !slices.Contains(excluded, r)
	}) {
		return fmt.Errorf("%w: %s excludes every region in regions, leaving nothing to read", ErrInvalidConfig, ConfigKeyExcludedRegions)
	}
	return nil
}

// SetExcludedRegions stores the regions the connector's last successful sync
// left out as a known coverage gap: excluded by an admin, and excluded as
// unreachable. See Connector.ExcludedRegions.
func (s *Service) SetExcludedRegions(ctx context.Context, id string, excluded, unreachable []string) error {
	if err := s.repo.SetExcludedRegions(ctx, id, excluded, unreachable); err != nil {
		return fmt.Errorf("SetExcludedRegions: %w", err)
	}
	return nil
}
