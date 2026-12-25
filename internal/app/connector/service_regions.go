package connector

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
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
// something other than AWS regions, on a connector that is not AWS (an
// aws_org connector takes it for every account it manages), or that
// excludes every region an explicit regions list names, which would leave the
// connector nothing to read.
func validateExcludedRegions(typ Type, cfg map[string]string) error {
	if strings.TrimSpace(cfg[ConfigKeyExcludedRegions]) == "" {
		return nil
	}
	if typ != TypeAWS && typ != TypeAWSOrg {
		return fmt.Errorf("%w: %s applies only to aws and aws_org connectors", ErrInvalidConfig, ConfigKeyExcludedRegions)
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

// SetNotOffered stores the reads the connector's collector found not offered
// where it looked (Connector.NotOffered).
func (s *Service) SetNotOffered(ctx context.Context, id string, notOffered []NotOffered) error {
	if err := s.repo.SetNotOffered(ctx, id, notOffered); err != nil {
		return fmt.Errorf("SetNotOffered: %w", err)
	}
	return nil
}

// encodeNotOffered is the stored form of notOffered, "<region>/<what>" each
// (a region name holds no "/"), sorted and deduplicated.
func encodeNotOffered(notOffered []NotOffered) []string {
	out := make([]string, 0, len(notOffered))
	for _, n := range notOffered {
		out = append(out, n.Region+"/"+n.What)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// decodeNotOffered reads encodeNotOffered's form back; an entry with no
// region is dropped, as nothing can be said about where it applies.
func decodeNotOffered(stored []string) []NotOffered {
	var out []NotOffered
	for _, s := range stored {
		if region, what, ok := strings.Cut(s, "/"); ok && region != "" && what != "" {
			out = append(out, NotOffered{Region: region, What: what})
		}
	}
	return out
}

// UnreachableScopes returns since when each of connectorID's scopes has been
// unreachable on every sweep; a scope reached since is absent.
func (s *Service) UnreachableScopes(ctx context.Context, connectorID string) (map[string]time.Time, error) {
	since, err := s.repo.UnreachableScopes(ctx, connectorID)
	if err != nil {
		return nil, fmt.Errorf("UnreachableScopes: %w", err)
	}
	return since, nil
}

// RecordUnreachableScopes records a sweep's reach: the scopes it found
// unreachable keep (or start) their run at at, and the scopes it reached end
// theirs.
func (s *Service) RecordUnreachableScopes(ctx context.Context, connectorID string, unreachable, reached []string, at time.Time) error {
	if err := s.repo.RecordUnreachableScopes(ctx, connectorID, unreachable, reached, at); err != nil {
		return fmt.Errorf("RecordUnreachableScopes: %w", err)
	}
	return nil
}
